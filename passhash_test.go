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
	// 00 01 .. 0f
	macKey16 = "AAECAwQFBgcICQoLDA0ODw=="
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
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit code %d, stderr %q", code, stderr.String())
	}
	return strings.TrimSuffix(stdout.String(), "\n")
}

// The expected hashes are generated with openssl kdf, openssl mac and, for
// yescrypt and ascon-mac, crypt(3) of libxcrypt and the ascon-c reference code.
func TestHashes(t *testing.T) {
	key := writeKey(t, macKey+"\n")
	key16 := writeKey(t, macKey16)
	const argon = "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$"
	for _, tc := range []struct{ args, want string }{
		{"", argon + "rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU"},
		{"--kd argon2i", "$argon2i$v=19$m=65536,t=3,p=4$" + salt + "$uju2wtyEwvSElxXzj4SGcqUuwX93mUkNtMnAV+Ysyfs"},
		{"--kd argon2d", "$argon2d$v=19$m=65536,t=3,p=4$" + salt + "$lgQJn0nLKBZnWm5luYGmmKHTwdOXiRm+ZFmG0H72YS0"},
		{"--kd scrypt", "$scrypt$ln=17,r=8,p=1$" + salt + "$7xHhkvqhFfRrLITET8BaUtxZ8dm1Psec+X6Qz4QL+hU"},
		{"--kd yescrypt", "$y$j9T$k2XAnEHBqQ1Ct2aMXFKNa/$kt01ej4enUZw4ReE7c4xSPr2HSrZA0SzCbYacTH6m41"},
		{"--kd yescrypt -m 64M", "$y$jBT$k2XAnEHBqQ1Ct2aMXFKNa/$p9KQkLEq2vYoqR8tvQLOCeY.Z2SbDFhNigAoTKiZO/C"},
		{"--kd yescrypt -m 1M", "$y$j75$k2XAnEHBqQ1Ct2aMXFKNa/$OED0XwcsVdywjVMeHnCn8MIGnrweUgNQJxa3bb4NCAD"},
		{"--kd yescrypt -m 2M", "$y$j85$k2XAnEHBqQ1Ct2aMXFKNa/$5KAaWZiQQxlcp8TT0atndUPUXNaCRYbWC0XjGFrEcDC"},
		{"--kd yescrypt -m 4M", "$y$j7T$k2XAnEHBqQ1Ct2aMXFKNa/$So7G5hcx46CItUHqPcf8T4tS26Qng.eh2QJ/EPj5d59"},
		{"--kd yescrypt -m 64M --mac kmac256 --mac-key-file " + key, "$kmac256$y$jBT$k2XAnEHBqQ1Ct2aMXFKNa/$oGuKXLUwf5i1uQ2oFaET2zZNnVfNZr4Y3ZSRj8JmgPEVTYKjrOsT24kHN0PAuKfYliSnxQKGlg6IVChlWtl7n1"},
		{"--kd pbkdf2", "$pbkdf2-sha256$i=600000$" + salt + "$JsPnLONI2NEBMnm03i/aiWGTKeHw55iYrYmIZrpHo1o"},
		{"--kd pbkdf2 --hash sha512", "$pbkdf2-sha512$i=220000$" + salt + "$UyyIOZavixlHiZ1urddbxIMJbFQkiZYkN4CVLvSDzscwLpE+Ek864fpPOBDFWRra1m1lcvBgsEIULnVOWksWlw"},
		{"--kd pbkdf2 --hash sha1", "$pbkdf2-sha1$i=1400000$" + salt + "$WvYuAstfGhdS2hXP5dpCQscMFTk"},
		{"--kd pbkdf2 --hash sha3-256 -t 1000", "$pbkdf2-sha3-256$i=1000$" + salt + "$KDPPhKfPzpg1ooCtRxQgB+cScp+Zj+q/1QkSWOGyUP8"},
		{"--kd pbkdf2 --hash sha3-512 -t 1000", "$pbkdf2-sha3-512$i=1000$" + salt + "$fsqNmUR6OfhZA8eyhrzoMkfcpQ6uaPCojidVLZJQ/4Ms1i06UjMmcH6rkB+7xYjqaY12blah8vJ88FySGxyzDg"},
		{"--mac-key-file " + key, "$hmac-sha256" + argon + "/t9YUqmvMl1mDnMAVeXjgw2uMv7yGNz8bFKXTMWyo0g"},
		{"--mac hmac-sha3-256 --mac-key-file " + key, "$hmac-sha3-256" + argon + "8Awo7A2bwYieLAgpobDzg1jBqGRd+kAmLO/Hd4rRi3k"},
		{"--mac hmac-sha3-512 --mac-key-file " + key, "$hmac-sha3-512" + argon + "mEGPKmvoqfXRYvZfkeN3Aqv8M0zVvkbkDFe5ipbDBwJhIl+I2wDztcHxmQGjnTPAqEpd2jdF1TG/6IxzlPRecw"},
		{"--mac kmac256 --mac-key-file " + key, "$kmac256" + argon + "RAe5lZM0Kd0ExwMH5Fre/wD6Xb/pJZvGA7gD/qwPtgT24OMunVu4y34OtdyR9L5UrvQbBwpQVoKw8EOE+8JG1A"},
		{"--mac ascon-mac --mac-key-file " + key16, "$ascon-mac" + argon + "j4eiVp7PnvH6gC+LxkLcLw"},
		{"--mac blake2b-512 --mac-key-file " + key, "$blake2b-512" + argon + "lxsfqfx7ICXtqDrMR9vUX2E0ai9llQirZEJrENthORxlifnRsGSZvxSPMjrpaaRzHNtWRf//8sulmXKJQDXmuQ"},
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

func runStdin(stdin string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestPasswordFromStdin(t *testing.T) {
	const hash = "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU" // foo
	for _, tc := range []struct {
		stdin string
		code  int
		want  string
	}{
		{"foo", 0, "matches"},
		{"foo\n", 0, "matches"},
		{"foo\r\n", 0, "matches"},
		{"foo ", 1, "doesn't match"},
		{"foo\n\n", 1, "more than one line"},
		{"foo\nbar", 1, "more than one line"},
		{"", 1, "password is empty"},
		{"\n", 1, "password is empty"},
	} {
		code, stdout, stderr := runStdin(tc.stdin, "--verify", hash)
		if code != tc.code || !strings.Contains(stdout+stderr, tc.want) || (code == 0) != (stderr == "") {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q", tc.stdin, code, stdout, stderr)
		}
	}
	_, out, _ := runStdin("foo\n", "-t", "1", "-m", "32")
	runOK(t, "--verify", strings.TrimSpace(out), "foo")
}

func TestVerifyAscon(t *testing.T) {
	key := writeKey(t, macKey16)
	other := writeKey(t, "x"+macKey16[1:])
	hash := runOK(t, "-m", "32", "--mac", "ascon-mac", "--mac-key-file", key, "foo")
	runOK(t, "--verify", hash, "--mac-key-file", key, "foo")
	for _, args := range [][]string{{key, "bar"}, {other, "foo"}} {
		if code, _, stderr := runStdin("", "--verify", hash, "--mac-key-file", args[0], args[1]); code != 1 || !strings.Contains(stderr, "doesn't match") {
			t.Errorf("%v: exit code %d, stderr %q", args, code, stderr)
		}
	}
}

func TestVerify(t *testing.T) {
	key := writeKey(t, macKey)
	otherKey := writeKey(t, "x"+macKey[1:])
	for _, args := range []string{
		"-m 32 -t 1", "--kd argon2i -m 32", "--kd argon2d -m 32", "--kd scrypt -m 16 -p 2",
		"--kd bcrypt -t 4", "--kd pbkdf2 -t 5", "--kd yescrypt -m 1M",
		"--kd yescrypt -m 1M --mac blake2b-512 --mac-key-file " + key, "--kd pbkdf2 -t 5 --hash sha3-512",
		"-m 32 --mac blake2b-512 --mac-key-file " + key,
		"-m 32 --mac kmac256 --mac-key-file " + key, "--kd scrypt -m 16 --mac hmac-sha3-256 --mac-key-file " + key,
	} {
		t.Run(args, func(t *testing.T) {
			hash := runOK(t, append(strings.Fields(args), "foo")...)
			verify := []string{"--verify", hash}
			if strings.Contains(args, "--mac") {
				if code, _, stderr := runStdin("", append(verify, "foo")...); code != 2 || !strings.Contains(stderr, "needs --mac-key-file") {
					t.Errorf("without key: exit code %d, stderr %q", code, stderr)
				}
				if code, _, stderr := runStdin("", append(verify, "--mac-key-file", otherKey, "foo")...); code != 1 || !strings.Contains(stderr, "doesn't match") {
					t.Errorf("other key: exit code %d, stderr %q", code, stderr)
				}
				verify = append(verify, "--mac-key-file", key)
			}
			if got := runOK(t, append(verify, "foo")...); got != "password matches" {
				t.Errorf("got %q", got)
			}
			if code, stdout, stderr := runStdin("", append(verify, "bar")...); code != 1 || stdout != "" || !strings.Contains(stderr, "doesn't match") {
				t.Errorf("wrong password: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			// no truncated or extended hash may verify
			for i := range len(hash) {
				if code, _, _ := runStdin("", append(verify, "--verify", hash[:i], "foo")...); code == 0 {
					t.Errorf("truncated hash %q verified", hash[:i])
				}
			}
			for _, suffix := range []string{"=", "\n", "$", "A", "AAAA", " ", "\x00"} {
				if code, _, _ := runStdin("", append(verify, "--verify", hash+suffix, "foo")...); code == 0 {
					t.Errorf("hash with suffix %q verified", suffix)
				}
			}
		})
	}
}

func TestVerifyErrors(t *testing.T) {
	key := writeKey(t, macKey)
	const tag = "$" + salt + "$rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU"
	bcryptPW := strings.Repeat("a", 72)
	bcrypted := runOK(t, "--kd", "bcrypt", "-t", "4", bcryptPW)
	for _, tc := range []struct {
		hash, args string
		code       int
		want       string
	}{
		{"", "foo", 2, "single quotes"},
		{"=19=65536", "foo", 2, "single quotes"},
		{"$", "foo", 2, "unsupported hash type"},
		{"$nope$x" + tag, "foo", 2, "unsupported hash type"},
		{"$argon2id$v=16$m=32,t=1,p=4" + tag, "foo", 2, "unsupported argon2 version"},
		{"$argon2id$v=19$m=32,t=0,p=4" + tag, "foo", 2, "must not be 0"},
		{"$argon2id$v=19$m=32,t=1,p=0" + tag, "foo", 2, "must not be 0"},
		{"$argon2id$v=19$m=31,t=1,p=4" + tag, "foo", 2, "at least 8 KiB"},
		{"$argon2id$v=19$m=32,t=1,p=260" + tag, "foo", 2, "invalid hash parameters"},
		{"$argon2id$v=19$m=032,t=1,p=4" + tag, "foo", 2, "not in the format"},
		{"$argon2id$v=19$m=32,t=1,p=4,data=x" + tag, "foo", 2, "not in the format"},
		{"$argon2id$v=19$m=32,t=1,p=4$x" + tag, "foo", 2, "must not be 0"},
		{"$argon2id$v=19$m=32,t=1,p=4$" + salt + "$rxWIgg", "foo", 2, "unsupported hash length"},
		{"$argon2id$v=19$m=32,t=1,p=4$" + salt + "$", "foo", 2, "unsupported hash length"},
		{"$scrypt$ln=4,r=1,p=1" + tag, "foo", 2, "unsupported scrypt block size"},
		{"$scrypt$ln=0,r=8,p=1" + tag, "foo", 2, "power of two"},
		{"$scrypt$ln=32,r=8,p=1" + tag, "foo", 2, "must not be 0"},
		{"$y$jBU$k2XAnEHBqQ1Ct2aMXFKNa/$p9KQ", "foo", 2, "unsupported yescrypt parameters"},
		{"$y$", "foo", 2, "unsupported yescrypt parameters"},
		{"$y$j75", "foo", 2, "not in the format"},
		{"$y$j75$k2XAnEHBqQ1Ct2aMXFKNa/", "foo", 2, "not in the format"},
		{"$y$j75$k2XAnEHBqQ1Ct2aMXFKNa/$p9KQ", "foo", 2, "unsupported hash length"},
		{"$y$j75$k2XAnEHBqQ1Ct2aMXFKNaz$p9KQ", "foo", 2, "not in the format"},
		{"$y$j75$k2XA+EHBqQ1Ct2aMXFKNa/$p9KQ", "foo", 2, "illegal character"},
		{"$pbkdf2-nope$i=1" + tag, "foo", 2, "unknown hash"},
		{"$pbkdf2-sha256$i=0" + tag, "foo", 2, "must not be 0"},
		{"$pbkdf2-sha256$i=-1" + tag, "foo", 2, "invalid hash parameters"},
		{"$hmac-nope$pbkdf2-sha256$i=1" + tag, "--mac-key-file " + key + " foo", 2, "unknown mac"},
		{"$kmac256$kmac256$pbkdf2-sha256$i=1" + tag, "--mac-key-file " + key + " foo", 2, "unsupported hash type"},
		{"$kmac256$2a$04$x", "--mac-key-file " + key + " foo", 2, "unsupported hash type"},
		{"$pbkdf2-sha256$i=1" + tag, "--mac-key-file " + key + " foo", 2, "without a mac key"},
		{"$pbkdf2-sha256$i=1" + tag, "-t 1 foo", 2, "--time can't be used"},
		{"$pbkdf2-sha256$i=1" + tag, "--mac kmac256 foo", 2, "--mac can't be used"},
		{"$pbkdf2-sha256$i=1" + tag, "foo " + salt, 2, "at most a password"},
		{bcrypted, bcryptPW, 0, "matches"},
		{bcrypted, bcryptPW + "a", 1, "72 bytes"},
		{bcrypted, "--mac-key-file " + key + " foo", 2, "bcrypt doesn't support"},
		{"$2x" + bcrypted[3:], bcryptPW, 2, "invalid bcrypt hash"},
		{"$2y" + bcrypted[3:], bcryptPW, 0, "matches"},
		{"$2a$99" + bcrypted[6:], "foo", 1, "cost 99"},
	} {
		code, stdout, stderr := runStdin("", append([]string{"--verify", tc.hash}, strings.Fields(tc.args)...)...)
		if code != tc.code || !strings.Contains(stdout+stderr, tc.want) {
			t.Errorf("%q %s: exit code %d, want %d\nstdout %q\nstderr %q, want %q", tc.hash, tc.args, code, tc.code, stdout, stderr, tc.want)
		}
	}
}

// parseHash must never panic, and only accept what format prints.
func FuzzParseHash(f *testing.F) {
	for _, s := range []string{
		"$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$rxWIgg", "$scrypt$ln=17,r=8,p=1$" + salt + "$7xHhkg",
		"$kmac256$pbkdf2-sha3-256$i=1000$" + salt + "$KDPPhA", "$", "$$$$", "$hmac-$", "$y$jBT$k2XAnEHBqQ1Ct2aMXFKNa/$p9KQkL",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if h, err := parseHash(s); err == nil && h.format() != s {
			t.Errorf("%q parsed as %q", s, h.format())
		}
	})
}

// blake2b keyed known answer test from the reference implementation, empty input.
func TestBLAKE2bVector(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	mac, err := newMAC("blake2b-512", key)
	if err != nil {
		t.Fatal(err)
	}
	want := "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568"
	if got := hex.EncodeToString(mac(nil)); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestErrors(t *testing.T) {
	key := writeKey(t, macKey)
	short := writeKey(t, "Zm9v")
	raw64 := writeKey(t, strings.Repeat("k", 64))
	raw65 := writeKey(t, strings.Repeat("k", 65))
	invalid := writeKey(t, "secret!key")
	for _, tc := range []struct {
		args string
		code int
		want string
	}{
		{"", 1, "password is empty"},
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
		{"--kd yescrypt -t 1 foo", 2, "yescrypt doesn't support --time"},
		{"--kd yescrypt -p 1 foo", 2, "yescrypt doesn't support --parallel"},
		{"--kd yescrypt -m 512K foo", 2, "between 1M and 1G"},
		{"--kd yescrypt -m 2G foo", 2, "between 1M and 1G"},
		{"--kd yescrypt -m 3M foo", 2, "between 1M and 1G"},
		{"--kd yescrypt foo " + strings.Repeat("A", 88), 2, "at most 64"},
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
		{"--mac ascon-mac --mac-key-file " + key + " foo", 2, "exactly 16 bytes"},
		{"--mac blake2b-512 --mac-raw-key-file " + raw65 + " foo", 2, "up to 64 bytes"},
		{"--mac blake2b-512 --mac-raw-key-file " + raw64 + " -m 1 foo", 2, "at least 8 KiB"},
		{"--mac sha256 --mac-key-file " + key + " foo", 2, "unknown mac"},
		{"--mac-key-file= foo", 1, "reading mac key"},
		{"--mac-key-file " + key + ".missing foo", 1, "reading mac key"},
		{"--mac-key-file " + short + " foo", 1, "at least 16"},
		{"--mac-key-file " + invalid + " foo", 1, "decoding mac key"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(strings.Fields(tc.args), strings.NewReader(""), &stdout, &stderr)
			if code != tc.code || !strings.Contains(stderr.String(), tc.want) || stdout.Len() != 0 {
				t.Errorf("exit code %d, want %d\nstdout %q\nstderr %q, want %q", code, tc.code, stdout.String(), stderr.String(), tc.want)
			}
		})
	}
}
