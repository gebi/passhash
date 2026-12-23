package main

import (
	"errors"
	"math/bits"
	"strings"

	"github.com/openwall/yescrypt-go"
)

const (
	yescryptMinMemory = 1 << 10 // KiB
	yescryptMaxMemory = 1 << 20
	// longer salts are not valid in the crypt format
	yescryptMaxSaltLen = 64
)

const crypt64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// yescryptCost returns log2(N) and r with the block sizes that libxcrypt uses.
func yescryptCost(memory uint32) (logN, r int) {
	r = 32
	if memory <= 2048 {
		r = 8
	}
	return bits.TrailingZeros32(memory) + 3 - bits.TrailingZeros(uint(r)), r
}

func yescryptKey(pw, salt []byte, memory uint32) ([]byte, error) {
	logN, r := yescryptCost(memory)
	return yescrypt.Key(pw, salt, 1<<logN, r, 1, keyLen)
}

func yescryptPrefix(memory uint32) string {
	logN, r := yescryptCost(memory)
	return "$y$j" + string([]byte{crypt64[logN-1], crypt64[r-1]})
}

func parseYescryptMemory(s string) (uint32, error) {
	for memory := uint32(yescryptMinMemory); memory <= yescryptMaxMemory; memory *= 2 {
		if yescryptPrefix(memory) == "$y$"+s {
			return memory, nil
		}
	}
	return 0, usagef("unsupported yescrypt parameters %q", s)
}

// crypt(3) base64 packs the bits in little endian order, unlike encoding/base64.
func encodeCrypt64(b []byte) string {
	var out strings.Builder
	value, n := uint(0), 0
	for _, c := range b {
		value |= uint(c) << n
		for n += 8; n >= 6; n -= 6 {
			out.WriteByte(crypt64[value&63])
			value >>= 6
		}
	}
	if n > 0 {
		out.WriteByte(crypt64[value])
	}
	return out.String()
}

// decodeCrypt64 ignores leftover bits, compare with encodeCrypt64 to detect them.
func decodeCrypt64(s string) ([]byte, error) {
	var out []byte
	value, n := uint(0), 0
	for i := range len(s) {
		c := strings.IndexByte(crypt64, s[i])
		if c < 0 {
			return nil, errors.New("illegal character in crypt base64")
		}
		value |= uint(c) << n
		if n += 6; n >= 8 {
			out = append(out, byte(value))
			value >>= 8
			n -= 8
		}
	}
	return out, nil
}
