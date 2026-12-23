// passhash creates password hashes with argon2, scrypt, bcrypt or pbkdf2.
package main

import (
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"

	flag "github.com/spf13/pflag"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/scrypt"
)

var version = "dev"

const (
	keyLen     = 32
	saltLen    = 16
	minSaltLen = 8
	// With r=8 a scrypt block is 1 KiB, so N equals the memory in KiB
	scryptR = 8
)

var hashes = map[string]func() hash.Hash{
	"md4":      md4.New,
	"md5":      md5.New,
	"sha1":     sha1.New,
	"sha224":   sha256.New224,
	"sha256":   sha256.New,
	"sha384":   sha512.New384,
	"sha512":   sha512.New,
	"sha3-224": func() hash.Hash { return sha3.New224() },
	"sha3-256": func() hash.Hash { return sha3.New256() },
	"sha3-384": func() hash.Hash { return sha3.New384() },
	"sha3-512": func() hash.Hash { return sha3.New512() },
}

// pbkdf2Time are the OWASP recommendations, other hashes have none.
var pbkdf2Time = map[string]uint32{
	"sha1":   1_400_000,
	"sha256": 600_000,
	"sha512": 220_000,
}

// params are the generic cost parameters; a zero value doesn't apply to the kdf.
type params struct {
	time     uint32
	memory   uint32 // KiB
	parallel uint8
	hash     string
}

// defaults also define which parameters a kdf supports: the non-zero ones.
var defaults = map[string]params{
	// second recommended option of RFC 9106
	"argon2id": {time: 3, memory: 64 * 1024, parallel: 4},
	"argon2i":  {time: 3, memory: 64 * 1024, parallel: 4},
	"argon2d":  {time: 3, memory: 64 * 1024, parallel: 4},
	// OWASP
	"scrypt": {memory: 128 * 1024, parallel: 1},
	"bcrypt": {time: 14},
	"pbkdf2": {time: pbkdf2Time["sha256"], hash: "sha256"},
}

// kib is a flag value in KiB that accepts the binary suffixes K, M and G.
type kib uint32

func (k *kib) String() string { return strconv.FormatUint(uint64(*k), 10) }
func (k *kib) Type() string   { return "size" }

func (k *kib) Set(s string) error {
	num, factor := s, uint64(1)
	if s != "" {
		switch num = s[:len(s)-1]; s[len(s)-1] {
		case 'k', 'K':
		case 'm', 'M':
			factor = 1 << 10
		case 'g', 'G':
			factor = 1 << 20
		default:
			num = s
		}
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return errors.New("need a number of KiB, optionally with suffix K, M or G")
	}
	if n *= factor; n > math.MaxUint32 {
		return errors.New("size is too large")
	}
	*k = kib(n)
	return nil
}

// usageError marks errors caused by invalid arguments.
type usageError struct{ error }

func usagef(format string, a ...any) error {
	return usageError{fmt.Errorf(format, a...)}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("passhash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.SortFlags = false
	fs.Usage = func() {
		fmt.Fprint(stderr, `usage: passhash [flags] [--] <password> [salt]

Creates a password hash. The salt is base64 encoded, default is a random one.

Flags:
`)
		fs.PrintDefaults()
		fmt.Fprintf(stderr, `
Defaults per key derivation function (- is not supported):
  kd                         time     memory  parallel  hash
  argon2id, argon2i, argon2d 3        64M     4         -
  scrypt                     -        128M    1         -
  bcrypt                     14       -       -         -
  pbkdf2                     600000   -       -         sha256
                             220000   -       -         sha512
                             1400000  -       -         sha1
                             required -       -         all others

Hashes: %s
`, strings.Join(slices.Sorted(maps.Keys(hashes)), " "))
	}
	var (
		p                params
		kd, mac, keyFile string
		rawKeyFile       string
		showVersion      bool
	)
	fs.StringVar(&kd, "kd", "argon2id", "key derivation function: argon2id, argon2i, argon2d, scrypt, bcrypt or pbkdf2")
	fs.Uint32VarP(&p.time, "time", "t", 0, "time cost: argon2 passes, pbkdf2 iterations, bcrypt cost (log2)")
	fs.VarP((*kib)(&p.memory), "memory", "m", "memory cost in KiB or with suffix K, M or G (eg. 64M), a power of two for scrypt")
	fs.Uint8VarP(&p.parallel, "parallel", "p", 0, "parallelism")
	fs.StringVar(&p.hash, "hash", "", "hash function for pbkdf2")
	fs.StringVar(&mac, "mac", "hmac-sha256", "keyed hash for the final step: hmac-<hash> or kmac256 (native SHA-3)")
	fs.StringVar(&keyFile, "mac-key-file", "", "run the final keyed hash step with the base64 encoded key in this file")
	fs.StringVar(&rawKeyFile, "mac-raw-key-file", "", "like --mac-key-file, but use the bytes of the file as key without decoding")
	fs.BoolVarP(&showVersion, "version", "V", false, "show the version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "passhash:", err)
		return 2
	}
	if showVersion {
		fmt.Fprintln(stdout, "passhash", version)
		return 0
	}

	out, err := passhash(fs, kd, p, mac, keyFile, rawKeyFile)
	if err != nil {
		fmt.Fprintln(stderr, "passhash:", err)
		if _, ok := errors.AsType[usageError](err); ok {
			return 2
		}
		return 1
	}
	if _, err := fmt.Fprintln(stdout, out); err != nil {
		fmt.Fprintln(stderr, "passhash:", err)
		return 1
	}
	return 0
}

func passhash(fs *flag.FlagSet, kd string, p params, mac, keyFile, rawKeyFile string) (string, error) {
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return "", usagef("need a password and optionally a salt, got %d arguments, see --help", fs.NArg())
	}
	p, err := resolve(fs, kd, p)
	if err != nil {
		return "", err
	}
	rawKey := fs.Changed("mac-raw-key-file")
	if rawKey && fs.Changed("mac-key-file") {
		return "", usagef("give either --mac-key-file or --mac-raw-key-file, not both")
	}
	useMAC := rawKey || fs.Changed("mac-key-file")
	if fs.Changed("mac") && !useMAC {
		return "", usagef("--mac needs --mac-key-file or --mac-raw-key-file")
	}

	pw := []byte(fs.Arg(0))
	if kd == "bcrypt" {
		if fs.NArg() == 2 {
			return "", usagef("bcrypt doesn't support a user provided salt")
		}
		// verifiers need the original bcrypt string, which a MAC destroys
		if useMAC {
			return "", usagef("bcrypt doesn't support the final keyed hash step")
		}
		out, err := bcrypt.GenerateFromPassword(pw, int(p.time))
		return string(out), err
	}

	var macFn func(key, msg []byte) []byte
	var macKey []byte
	if useMAC {
		if macFn, err = newMAC(mac); err != nil {
			return "", err
		}
		if rawKey {
			keyFile = rawKeyFile
		}
		if macKey, err = readKey(keyFile, rawKey); err != nil {
			return "", err
		}
	}

	salt := make([]byte, saltLen)
	if fs.NArg() == 2 {
		if salt, err = decodeB64(fs.Arg(1)); err != nil {
			return "", usagef("decoding salt: %w", err)
		}
		if len(salt) < minSaltLen {
			return "", usagef("salt has %d bytes, need at least %d", len(salt), minSaltLen)
		}
	} else {
		rand.Read(salt) // never returns an error
	}

	prefix, dk, err := derive(kd, p, pw, salt)
	if err != nil {
		return "", fmt.Errorf("%s: %w", kd, err)
	}
	if useMAC {
		prefix = "$" + mac + prefix
		dk = macFn(macKey, dk)
	}
	return prefix + "$" + encodeB64(salt) + "$" + encodeB64(dk), nil
}

// resolve fills in the defaults and rejects parameters the kdf doesn't support.
func resolve(fs *flag.FlagSet, kd string, p params) (params, error) {
	def, ok := defaults[kd]
	if !ok {
		return p, usagef("unknown key derivation function %q", kd)
	}
	for _, f := range []struct {
		name      string
		supported bool
		zero      bool
	}{
		{"time", def.time != 0, p.time == 0},
		{"memory", def.memory != 0, p.memory == 0},
		{"parallel", def.parallel != 0, p.parallel == 0},
		{"hash", def.hash != "", p.hash == ""},
	} {
		if !fs.Changed(f.name) {
			continue
		}
		if !f.supported {
			return p, usagef("%s doesn't support --%s", kd, f.name)
		}
		if f.zero {
			return p, usagef("--%s must not be empty or 0", f.name)
		}
	}
	if p.hash == "" {
		p.hash = def.hash
	}
	if kd == "pbkdf2" {
		if hashes[p.hash] == nil {
			return p, usagef("unknown hash %q", p.hash)
		}
		def.time = pbkdf2Time[p.hash]
		if p.time == 0 && def.time == 0 {
			return p, usagef("there is no recommended default for pbkdf2 with %s, set --time", p.hash)
		}
	}
	if p.time == 0 {
		p.time = def.time
	}
	if p.memory == 0 {
		p.memory = def.memory
	}
	if p.parallel == 0 {
		p.parallel = def.parallel
	}

	switch kd {
	case "argon2id", "argon2i", "argon2d":
		// the library silently raises smaller values
		if p.memory < 8*uint32(p.parallel) {
			return p, usagef("argon2 needs at least 8 KiB memory per parallelism, got %d KiB for %d", p.memory, p.parallel)
		}
	case "scrypt":
		if p.memory < 2 || bits.OnesCount32(p.memory) != 1 {
			return p, usagef("scrypt needs a power of two as memory, got %d KiB", p.memory)
		}
	case "bcrypt":
		// the library silently replaces smaller values with its default
		if p.time < uint32(bcrypt.MinCost) || p.time > uint32(bcrypt.MaxCost) {
			return p, usagef("bcrypt time must be between %d and %d, got %d", bcrypt.MinCost, bcrypt.MaxCost, p.time)
		}
	}
	return p, nil
}

// derive returns the PHC string up to the salt, and the derived key.
func derive(kd string, p params, pw, salt []byte) (prefix string, dk []byte, err error) {
	switch kd {
	case "argon2id", "argon2i", "argon2d":
		prefix = fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d", kd, argon2.Version, p.memory, p.time, p.parallel)
		switch kd {
		case "argon2id":
			dk = argon2.IDKey(pw, salt, p.time, p.memory, p.parallel, keyLen)
		case "argon2i":
			dk = argon2.Key(pw, salt, p.time, p.memory, p.parallel, keyLen)
		case "argon2d":
			dk = argon2dKey(pw, salt, p.time, p.memory, p.parallel, keyLen)
		}
	case "scrypt":
		prefix = fmt.Sprintf("$scrypt$ln=%d,r=%d,p=%d", bits.TrailingZeros32(p.memory), scryptR, p.parallel)
		dk, err = scrypt.Key(pw, salt, int(p.memory), scryptR, int(p.parallel), keyLen)
	case "pbkdf2":
		h := hashes[p.hash]
		prefix = fmt.Sprintf("$pbkdf2-%s$i=%d", p.hash, p.time)
		dk, err = pbkdf2.Key(h, string(pw), salt, int(p.time), h().Size())
	default:
		err = errors.New("not implemented")
	}
	return prefix, dk, err
}

// PHC strings use standard base64 without padding.
func encodeB64(b []byte) string {
	return base64.RawStdEncoding.EncodeToString(b)
}

// decodeB64 accepts the standard and the url safe alphabet, with or without padding.
func decodeB64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	return base64.RawStdEncoding.Strict().DecodeString(s)
}
