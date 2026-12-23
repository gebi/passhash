package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	asconmac "github.com/gebi/ascon-mac-go"
	"golang.org/x/crypto/blake2b"
)

// minKeyLen keeps the key itself from being brute forced
const minKeyLen = 16

func isMAC(name string) bool {
	return name == "kmac256" || name == "blake2b-512" || name == "ascon-mac" || strings.HasPrefix(name, "hmac-")
}

func newMAC(name string, key []byte) (func(msg []byte) []byte, error) {
	switch name {
	case "kmac256":
		return func(msg []byte) []byte { return kmac256(key, msg) }, nil
	case "ascon-mac":
		if len(key) != asconmac.KeySize {
			return nil, usagef("%s needs a key of exactly %d bytes, got %d", name, asconmac.KeySize, len(key))
		}
		return func(msg []byte) []byte {
			tag, err := asconmac.Sum(key, msg)
			if err != nil {
				panic(err) // only fails for the key length checked above
			}
			return tag
		}, nil
	case "blake2b-512":
		if len(key) > blake2b.Size {
			return nil, usagef("%s supports keys up to %d bytes, got %d", name, blake2b.Size, len(key))
		}
		return func(msg []byte) []byte {
			h, err := blake2b.New512(key)
			if err != nil {
				panic(err) // only fails for the key length checked above
			}
			h.Write(msg)
			return h.Sum(nil)
		}, nil
	}
	if hname, ok := strings.CutPrefix(name, "hmac-"); ok && hashes[hname] != nil {
		return func(msg []byte) []byte {
			h := hmac.New(hashes[hname], key)
			h.Write(msg)
			return h.Sum(nil)
		}, nil
	}
	return nil, usagef("unknown mac %q", name)
}

func readKey(file string, raw bool) ([]byte, error) {
	key, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading mac key: %w", err)
	}
	if !raw {
		if key, err = decodeB64(strings.TrimSpace(string(key))); err != nil {
			return nil, fmt.Errorf("decoding mac key in %s: %w", file, err)
		}
	}
	if len(key) < minKeyLen {
		return nil, fmt.Errorf("mac key in %s has %d bytes, need at least %d", file, len(key), minKeyLen)
	}
	return key, nil
}

// kmac256 is KMAC256 from NIST SP 800-185 with 512 bit output and an empty
// customization string.
func kmac256(key, msg []byte) []byte {
	const size = 64
	h := sha3.NewCSHAKE256([]byte("KMAC"), nil)

	// bytepad(encode_string(key), rate)
	block := leftEncode(uint64(h.BlockSize()))
	block = append(block, leftEncode(uint64(len(key))*8)...)
	block = append(block, key...)
	if rest := len(block) % h.BlockSize(); rest != 0 {
		block = append(block, make([]byte, h.BlockSize()-rest)...)
	}
	h.Write(block)
	h.Write(msg)
	h.Write([]byte{size * 8 >> 8, size * 8 & 0xff, 2}) // right_encode(output bits)

	out := make([]byte, size)
	h.Read(out)
	return out
}

func leftEncode(x uint64) []byte {
	b := bytes.TrimLeft(binary.BigEndian.AppendUint64(nil, x), "\x00")
	if len(b) == 0 {
		b = []byte{0}
	}
	return append([]byte{byte(len(b))}, b...)
}
