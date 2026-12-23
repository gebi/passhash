package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const (
	salt = "MDEyMzQ1Njc4OWFiY2RlZg" // 0123456789abcdef
	// 00 01 .. 1f
	macKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

func writeKey(t *testing.T, content string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit code %d, stderr %q", code, stderr.String())
	}
	return strings.TrimSuffix(stdout.String(), "\n")
}

// The expected hashes are generated with openssl kdf and openssl mac.
func TestHashes(t *testing.T) {
	key := writeKey(t, macKey+"\n")
	const argon = "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$"
	for _, tc := range []struct{ args, want string }{
		{"", argon + "rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU"},
		{"--kd argon2i", "$argon2i$v=19$m=65536,t=3,p=4$" + salt + "$uju2wtyEwvSElxXzj4SGcqUuwX93mUkNtMnAV+Ysyfs"},
		{"--kd argon2d", "$argon2d$v=19$m=65536,t=3,p=4$" + salt + "$lgQJn0nLKBZnWm5luYGmmKHTwdOXiRm+ZFmG0H72YS0"},
		{"--kd scrypt", "$scrypt$ln=17,r=8,p=1$" + salt + "$7xHhkvqhFfRrLITET8BaUtxZ8dm1Psec+X6Qz4QL+hU"},
		{"--kd pbkdf2", "$pbkdf2-sha256$i=600000$" + salt + "$JsPnLONI2NEBMnm03i/aiWGTKeHw55iYrYmIZrpHo1o"},
		{"--kd pbkdf2 --hash sha512", "$pbkdf2-sha512$i=220000$" + salt + "$UyyIOZavixlHiZ1urddbxIMJbFQkiZYkN4CVLvSDzscwLpE+Ek864fpPOBDFWRra1m1lcvBgsEIULnVOWksWlw"},
		{"--kd pbkdf2 --hash sha1", "$pbkdf2-sha1$i=1400000$" + salt + "$WvYuAstfGhdS2hXP5dpCQscMFTk"},
		{"--kd pbkdf2 --hash sha3-256 -t 1000", "$pbkdf2-sha3-256$i=1000$" + salt + "$KDPPhKfPzpg1ooCtRxQgB+cScp+Zj+q/1QkSWOGyUP8"},
		{"--kd pbkdf2 --hash sha3-512 -t 1000", "$pbkdf2-sha3-512$i=1000$" + salt + "$fsqNmUR6OfhZA8eyhrzoMkfcpQ6uaPCojidVLZJQ/4Ms1i06UjMmcH6rkB+7xYjqaY12blah8vJ88FySGxyzDg"},
		{"--mac-key-file " + key, "$hmac-sha256" + argon + "/t9YUqmvMl1mDnMAVeXjgw2uMv7yGNz8bFKXTMWyo0g"},
		{"--mac hmac-sha3-256 --mac-key-file " + key, "$hmac-sha3-256" + argon + "8Awo7A2bwYieLAgpobDzg1jBqGRd+kAmLO/Hd4rRi3k"},
		{"--mac hmac-sha3-512 --mac-key-file " + key, "$hmac-sha3-512" + argon + "mEGPKmvoqfXRYvZfkeN3Aqv8M0zVvkbkDFe5ipbDBwJhIl+I2wDztcHxmQGjnTPAqEpd2jdF1TG/6IxzlPRecw"},
		{"--mac kmac256 --mac-key-file " + key, "$kmac256" + argon + "RAe5lZM0Kd0ExwMH5Fre/wD6Xb/pJZvGA7gD/qwPtgT24OMunVu4y34OtdyR9L5UrvQbBwpQVoKw8EOE+8JG1A"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			if got := runOK(t, append(strings.Fields(tc.args), "foo", salt)...); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestRawKey(t *testing.T) {
	// starts and ends with whitespace, which must be part of the key
	key := "\n \x00\xff0123456789abcdef\r\n"
	raw := writeKey(t, key)
	b64 := writeKey(t, base64.StdEncoding.EncodeToString([]byte(key)))
	args := []string{"-t", "1", "-m", "32", "--mac", "kmac256", "foo", salt}
	got := runOK(t, append(args, "--mac-raw-key-file", raw)...)
	want := runOK(t, append(args, "--mac-key-file", b64)...)
	if got != want {
		t.Errorf("raw key: %s\nbase64 key: %s", got, want)
	}
}

// Hashes in the "salt$hash" format with url safe base64 and implicit
// parameters must stay reproducible.
func TestLegacyHashes(t *testing.T) {
	key := writeKey(t, macKey)
	const (
		salt20 = "SMI22KXjdX_s6vzNIUuZIBl7BaA="
		salt32 = "CD41CIOQwUI9edSLfTrzLZMbPzcsw0wKURumS-AotvE="
	)
	for _, tc := range []struct{ args, salt, want string }{
		{"--kd pbkdf2 -t 10000 --hash sha1", salt20, "izW_dQvHLt8pCoud04kjlqc47gM="},
		{"--kd pbkdf2 -t 10000 --hash sha1 --mac hmac-sha1 --mac-key-file " + key, salt20, "EUHqBo5vtIBeO-6kOKcOeL7cC2I="},
		{"--kd scrypt -m 16384", salt32, "Yg52dwMlJh2yuKoYAaBKEskDNtv961hRxWeW6AMXrnQ="},
		{"--kd scrypt -m 16384 --mac-key-file " + key, salt32, "Gf7nhvOoXAXkhIOdyodl4kpMNSVOOHjJi9lvmBcG030="},
	} {
		got := runOK(t, append(strings.Fields(tc.args), "foo", tc.salt)...)
		tag, err := base64.RawStdEncoding.DecodeString(got[strings.LastIndex(got, "$")+1:])
		if err != nil {
			t.Fatal(err)
		}
		if enc := base64.URLEncoding.EncodeToString(tag); enc != tc.want {
			t.Errorf("%s: got %s, want %s", tc.args, enc, tc.want)
		}
	}
}

func TestBcrypt(t *testing.T) {
	got := runOK(t, "--kd", "bcrypt", "-t", "5", "foo")
	if !strings.HasPrefix(got, "$2a$05$") {
		t.Errorf("got %q", got)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(got), []byte("foo")); err != nil {
		t.Error(err)
	}
	if bcrypt.CompareHashAndPassword([]byte(got), []byte("bar")) == nil {
		t.Error("wrong password accepted")
	}
}

func TestRandomSalt(t *testing.T) {
	args := []string{"-t", "1", "-m", "32", "foo"}
	a, b := runOK(t, args...), runOK(t, args...)
	if !regexp.MustCompile(`^\$argon2id\$v=19\$m=32,t=1,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`).MatchString(a) {
		t.Errorf("unexpected format %q", a)
	}
	if a == b {
		t.Error("two runs returned the same hash")
	}
}

// RFC 9106 section 5.1; guards the linkname into x/crypto.
func TestArgon2dVector(t *testing.T) {
	r := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	got := argon2DeriveKey(argon2dMode, r(1, 32), r(2, 16), r(3, 8), r(4, 12), 3, 32, 4, 32)
	if want := "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"; hex.EncodeToString(got) != want {
		t.Errorf("got %x, want %s", got, want)
	}
}

// KMAC_samples.pdf from NIST, sample 5.
func TestKMAC256Vector(t *testing.T) {
	seq := func(from, to int) (b []byte) {
		for i := from; i <= to; i++ {
			b = append(b, byte(i))
		}
		return b
	}
	got := kmac256(seq(0x40, 0x5f), seq(0, 0xc7))
	want := "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69"
	if hex.EncodeToString(got) != want {
		t.Errorf("got %x, want %s", got, want)
	}
}

func TestMemorySuffix(t *testing.T) {
	for in, want := range map[string]kib{
		"0": 0, "1": 1, "65536": 65536, "64k": 64, "64K": 64, "64m": 65536, "64M": 65536,
		"2g": 2 << 20, "2G": 2 << 20, "4095G": 4095 << 20, "4294967295": 1<<32 - 1,
	} {
		var got kib
		if err := got.Set(in); err != nil || got != want {
			t.Errorf("%q: got %d, %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "M", "-1", "-1M", "+1M", "1.5G", "64 M", " 64M", "64MB", "64KK", "64T", "0x10",
		"4096G", "4194304M", "4294967296", "18446744073709551615G", "18446744073709551617",
	} {
		got := kib(7)
		if err := got.Set(in); err == nil || got != 7 {
			t.Errorf("%q: got %d, want an error", in, got)
		}
	}
	args := []string{"-t", "1", "foo", salt, "-m"}
	if a, b := runOK(t, append(args, "1M")...), runOK(t, append(args, "1024")...); a != b {
		t.Errorf("1M: %s\n1024: %s", a, b)
	}
}

func TestErrors(t *testing.T) {
	key := writeKey(t, macKey)
	short := writeKey(t, "Zm9v")
	invalid := writeKey(t, "secret!key")
	for _, tc := range []struct {
		args string
		code int
		want string
	}{
		{"", 2, "need a password"},
		{"foo " + salt + " bar", 2, "got 3 arguments"},
		{"--nope foo", 2, "unknown flag"},
		{"--kd nope foo", 2, "unknown key derivation function"},
		{"-t 0 foo", 2, "--time must not be"},
		{"-p 256 foo", 2, "invalid argument"},
		{"-m 64MB foo", 2, "suffix K, M or G"},
		{"-m 0M foo", 2, "--memory must not be"},
		{"-m 31 foo", 2, "at least 8 KiB"},
		{"--hash sha256 foo", 2, "argon2id doesn't support --hash"},
		{"--kd scrypt -t 1 foo", 2, "scrypt doesn't support --time"},
		{"--kd scrypt -m 1000 foo", 2, "power of two"},
		{"--kd scrypt -m 1 foo", 2, "power of two"},
		{"--kd bcrypt -t 3 foo", 2, "between 4 and 31"},
		{"--kd bcrypt -t 32 foo", 2, "between 4 and 31"},
		{"--kd bcrypt -m 1 foo", 2, "bcrypt doesn't support --memory"},
		{"--kd bcrypt foo " + salt, 2, "user provided salt"},
		{"--kd bcrypt --mac-key-file " + key + " foo", 2, "bcrypt doesn't support the final"},
		{"--kd bcrypt --mac-raw-key-file " + key + " foo", 2, "bcrypt doesn't support the final"},
		{"--mac-key-file " + key + " --mac-raw-key-file " + key + " foo", 2, "not both"},
		{"--mac-raw-key-file " + short + " foo", 1, "at least 16"},
		{"--mac-raw-key-file= foo", 1, "reading mac key"},
		{"--kd bcrypt -t 4 " + strings.Repeat("a", 73), 1, "72 bytes"},
		{"--kd pbkdf2 --hash nope foo", 2, "unknown hash"},
		{"--kd pbkdf2 --hash sha3-256 foo", 2, "set --time"},
		{"--kd pbkdf2 -p 1 foo", 2, "pbkdf2 doesn't support --parallel"},
		{"foo not!base64", 2, "decoding salt"},
		{"foo Zm9v", 2, "salt has 3 bytes"},
		{"--mac kmac256 foo", 2, "--mac needs --mac-key-file"},
		{"--mac hmac-nope --mac-key-file " + key + " foo", 2, "unknown mac"},
		{"--mac sha256 --mac-key-file " + key + " foo", 2, "unknown mac"},
		{"--mac-key-file= foo", 1, "reading mac key"},
		{"--mac-key-file " + key + ".missing foo", 1, "reading mac key"},
		{"--mac-key-file " + short + " foo", 1, "at least 16"},
		{"--mac-key-file " + invalid + " foo", 1, "decoding mac key"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(strings.Fields(tc.args), &stdout, &stderr)
			if code != tc.code || !strings.Contains(stderr.String(), tc.want) || stdout.Len() != 0 {
				t.Errorf("exit code %d, want %d\nstdout %q\nstderr %q, want %q", code, tc.code, stdout.String(), stderr.String(), tc.want)
			}
		})
	}
}
