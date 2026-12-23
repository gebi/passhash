package main

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const maxBcryptPassword = 72

var errMismatch = errors.New("password doesn't match")

// $2x$ is left out: it marks hashes made by a buggy implementation
var bcryptHash = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)

type parsedHash struct {
	mac  string // empty without the final keyed hash step
	kd   string
	p    params
	salt []byte
	dk   []byte
}

func parseHash(s string) (parsedHash, error) {
	var h parsedHash
	rest, ok := strings.CutPrefix(s, "$")
	if !ok {
		// "$argon2id" in double quotes is an empty shell variable
		return h, usagef("invalid hash: it must start with $, put it in single quotes")
	}
	if name, r, _ := strings.Cut(rest, "$"); isMAC(name) {
		h.mac, rest = name, r
	}
	name, rest, _ := strings.Cut(rest, "$")
	fields := strings.Split(rest, "$")

	// Sscanf is lenient, comparing the result with the input below is not
	var err error
	decode := base64.RawStdEncoding.DecodeString
	switch name {
	case "argon2id", "argon2i", "argon2d":
		h.kd = name
		var version int
		if len(fields) == 4 {
			_, err = fmt.Sscanf(fields[0]+" "+fields[1], "v=%d m=%d,t=%d,p=%d", &version, &h.p.memory, &h.p.time, &h.p.parallel)
			if err == nil && version != argon2.Version {
				return h, usagef("unsupported argon2 version %d", version)
			}
		}
	case "scrypt":
		h.kd = name
		var ln, r uint8
		_, err = fmt.Sscanf(fields[0], "ln=%d,r=%d,p=%d", &ln, &r, &h.p.parallel)
		if err == nil && r != scryptR {
			return h, usagef("unsupported scrypt block size r=%d, only %d is supported", r, scryptR)
		}
		h.p.memory = 1 << ln
	case "y":
		h.kd = "yescrypt"
		decode = decodeCrypt64
		if h.p.memory, err = parseYescryptMemory(fields[0]); err != nil {
			return h, err
		}
	default:
		if h.p.hash, ok = strings.CutPrefix(name, "pbkdf2-"); !ok {
			return h, usagef("unsupported hash type %q", name)
		}
		h.kd = "pbkdf2"
		_, err = fmt.Sscanf(fields[0], "i=%d", &h.p.time)
	}
	if err != nil {
		return h, usagef("invalid hash parameters: %w", err)
	}
	if len(fields) >= 2 {
		var saltErr, dkErr error
		h.salt, saltErr = decode(fields[len(fields)-2])
		h.dk, dkErr = decode(fields[len(fields)-1])
		if err := errors.Join(saltErr, dkErr); err != nil {
			return h, usagef("invalid hash: %w", err)
		}
	}
	if err := validate(h.kd, h.p); err != nil {
		return h, err
	}
	if h.format() != s {
		return h, usagef("invalid hash: not in the format printed by passhash")
	}
	return h, nil
}

func (h parsedHash) format() string {
	mac := ""
	if h.mac != "" {
		mac = "$" + h.mac
	}
	encode := encodeB64
	if h.kd == "yescrypt" {
		encode = encodeCrypt64
	}
	return mac + prefix(h.kd, h.p) + "$" + encode(h.salt) + "$" + encode(h.dk)
}

// verify returns errMismatch if the password is wrong.
func verify(o options, readPW func() ([]byte, error)) error {
	if strings.HasPrefix(o.verify, "$2") {
		if o.useMAC() {
			return usagef("bcrypt doesn't support the final keyed hash step")
		}
		if !bcryptHash.MatchString(o.verify) {
			return usagef("invalid bcrypt hash")
		}
		pw, err := readPW()
		if err != nil {
			return err
		}
		// the library ignores all bytes after the limit
		if len(pw) > maxBcryptPassword {
			return bcrypt.ErrPasswordTooLong
		}
		err = bcrypt.CompareHashAndPassword([]byte(o.verify), pw)
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return errMismatch
		}
		return err
	}

	h, err := parseHash(o.verify)
	if err != nil {
		return err
	}
	if h.mac == "" && o.useMAC() {
		return usagef("the hash was made without a mac key")
	}
	if h.mac != "" && !o.useMAC() {
		return usagef("the hash needs --mac-key-file or --mac-raw-key-file")
	}
	final, err := o.finalStep(h.mac)
	if err != nil {
		return err
	}
	pw, err := readPW()
	if err != nil {
		return err
	}
	dk, err := derive(h.kd, h.p, pw, h.salt)
	if err != nil {
		return fmt.Errorf("%s: %w", h.kd, err)
	}
	dk = final(dk)
	if len(dk) != len(h.dk) {
		return usagef("unsupported hash length of %d bytes, expected %d", len(h.dk), len(dk))
	}
	if subtle.ConstantTimeCompare(dk, h.dk) != 1 {
		return errMismatch
	}
	return nil
}
