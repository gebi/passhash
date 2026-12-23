# passhash
Creates and verifies password hashes with argon2, scrypt, yescrypt, bcrypt or pbkdf2. The output
contains all parameters needed to verify it.

```sh
$ passhash
Password:
Repeat password:
$argon2id$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU
```

## Installation:
use either of those options

### Release binaries:
Binaries for Linux, macOS and Windows (amd64 and arm64) are available on the
[releases page](https://github.com/gebi/passhash/releases).

### Debian package:
Download the `.deb` for your architecture from the
[releases page](https://github.com/gebi/passhash/releases) and install it:
```sh
$ sudo dpkg -i passhash_*_linux_amd64.deb
```
### mise:
```sh
$ mise use -g github:gebi/passhash
```
### Go:
```sh
$ go install github.com/gebi/passhash@latest
```

### Verifying a release
Every release artifact has a signed build provenance attestation: it proves the
file was built by this repository's release workflow from the tagged commit.
```sh
$ gh attestation verify passhash_0.9.0_linux_amd64.tar.gz -R gebi/passhash
```

## Usage:
```
passhash [flags] [--] [password [salt]]
passhash --verify <hash> [flags] [--] [password]
```
Without the password argument, passhash asks for it on a terminal, or else reads it
from stdin and removes one trailing newline:
```sh
$ pass show example | passhash
```
Prefer this over the argument, which ends up in the process list and the shell history.

The salt is base64 encoded (standard or url safe alphabet) and at least 8 bytes
long; by default 16 random bytes are used. Use `--` if the password or salt
starts with `-`.

The cost options are the same for all key derivation functions. An option the
chosen function doesn't support (`-`) is an error.

| `--kd` | `-t`, `--time` | `-m`, `--memory` | `-p`, `--parallel` | `--hash` |
|---|---|---|---|---|
| `argon2id` (default), `argon2i`, `argon2d` | 3 passes | 64M | 4 | - |
| `scrypt` (r=8) | - | 128M (N=2^17) | 1 | - |
| `yescrypt` | - | 16M | - | - |
| `bcrypt` | 14 (log2) | - | - | - |
| `pbkdf2` | 600000 iterations | - | - | `sha256` |

`--memory` is in KiB, or takes the suffix `K`, `M` or `G` (powers of 1024): `64M` is
the same as `65536`. The output always contains KiB.

The defaults, except for `yescrypt`, follow [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)
and the [OWASP recommendations](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and can be raised in any release: set the options explicitly if you depend on them.

* `argon2d` is not resistant against side channel attacks, prefer `argon2id`.
* `scrypt` and `yescrypt` need a power of two as memory, `yescrypt` between `1M` and `1G`.
* `yescrypt` uses the default of libxcrypt, the same as Debian 13 and 14. The hashes work in `/etc/shadow` on systems that use libxcrypt.
* `bcrypt` generates its own salt and supports passwords up to 72 bytes.
* `pbkdf2` defaults to 220000 iterations for `sha512` and 1400000 for `sha1`; all
  other hashes need an explicit `--time`.

Hashes: `sha224` `sha256` `sha384` `sha512` `sha3-224` `sha3-256` `sha3-384`
`sha3-512`, and for compatibility `sha1` `md5` `md4`.

### Verifying a password
```sh
$ passhash --verify '$argon2id$v=19$m=65536,t=3,p=4$MDEyMzQ1Njc4OWFiY2RlZg$rxWIgpGamqXL9K8cEu3+20clewzbBsfikVG5NNdZebU'
Password:
password matches
```
Put the hash in single quotes, otherwise the shell replaces the `$` parts. The exit
code is 0 if the password matches, 1 if it doesn't or on errors, and 2 for invalid
arguments or hashes. Only hashes in the formats below are supported. Hashes made with a
secret key need the same `--mac-key-file` or `--mac-raw-key-file`.

## Output format:
```
$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
$scrypt$ln=17,r=8,p=1$<salt>$<hash>
$pbkdf2-sha256$i=600000$<salt>$<hash>
$y$j9T$<salt>$<hash>
$2a$14$<bcrypt salt and hash>
```
Salt and hash are standard base64 without padding. yescrypt uses the base64 variant of
crypt(3) for both, also for the output of the keyed hash below, and bcrypt its own.

## Protecting the hashes with a secret key
With `--mac-key-file` the hash is replaced by a keyed hash (MAC) of it. Without the
key, passwords can't be guessed from a leaked database. The step is one-way: even
with the key, the original hashes can't be recovered from the database, but
guessing passwords becomes possible again.
```sh
$ (umask 077; openssl rand -base64 32 > key)
$ passhash --mac kmac256 --mac-key-file key foo
$kmac256$argon2id$v=19$m=65536,t=3,p=4$<salt>$<mac>
```
`--mac-raw-key-file` uses the bytes of the file as key without base64 decoding.
Every byte counts, including a trailing newline:
```sh
$ (umask 077; openssl rand 32 > key.raw)
$ passhash --mac-raw-key-file key.raw foo
```
The key must have at least 16 bytes.

| `--mac` | |
|---|---|
| `hmac-<hash>` | HMAC with any of the hashes above, default `hmac-sha256` |
| `kmac256` | the native keyed mode of SHA-3 ([NIST SP 800-185](https://doi.org/10.6028/NIST.SP.800-185)), 512 bit output |
| `blake2b-512` | the native keyed mode of BLAKE2b ([RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)), keys up to 64 bytes |
| `ascon-mac` | [Ascon-Mac](https://github.com/ascon/ascon-c) v1.3, 128 bit output, the key must have exactly 16 bytes (`openssl rand -base64 16`) |

`--verify` supports these hashes too. To verify in your own code, compute the hash with the stored parameters and salt, then
`MAC(key, hash)` over the raw hash bytes, and compare in constant time.

* Keep the key out of the database and its backups.
* Losing the key makes all hashes useless, and it can't be changed without the
  passwords.
* `ascon-mac` is not standardized yet. It follows v1.3 of the authors' reference code, see
  [ascon-mac-go](https://github.com/gebi/ascon-mac-go) for the difference to the paper.
* `bcrypt` is not supported: its verifiers need the original bcrypt string.

## Hashes from older versions
Versions before 0.9 printed `salt$hash` in url safe base64, without the parameters.
The same hash bytes come from:

| old | new |
|---|---|
| default, `--kd scrypt` | `--kd scrypt -m 16384` |
| `--kd scrypt -c N` | `--kd scrypt -m 2^N` |
| `--kd pbkdf2` | `--kd pbkdf2 -t 50000` |
| `--hmacenc KEY` | `--mac hmac-<hash> --mac-key-file FILE`, with the `--hash` used (scrypt: `sha256`) |

For bcrypt, the part after the `$` is the base64 encoded bcrypt string: decode it to
get a normal bcrypt hash. The part before is unused.

## Development:
```sh
$ go test ./...
```

### Release:
1. tag and push: `git tag -a v1.2.3 -m v1.2.3 && git push origin v1.2.3`
2. the release workflow builds binaries, debian packages and checksums with
   GoReleaser, attests them and creates a draft release on GitHub
3. review and publish the draft release

To build the release artifacts locally: `goreleaser release --snapshot --clean`

## License:
Copyright 2012 Michael Gebetsroither

Licensed under the [Apache License, Version 2.0](LICENSE). The licenses of the
libraries compiled into the binaries are in `THIRD_PARTY_NOTICES.txt` of each release.
