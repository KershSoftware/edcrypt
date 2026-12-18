[![license](https://img.shields.io/npm/l/edcrypt)](https://github.com/Kersheh/edcrypt/blob/master/LICENSE)

# edcrypt &mdash; AES-256 Encrypt/Decrypt File CLI

A simple password-based file encryption and decryption CLI.

Files are encrypted with **AES-256-GCM**, using a key derived from your password with
**scrypt**. AES-256 is the symmetric cipher that NIST and NSA's CNSA 2.0 recommend for
quantum resistance (see [Post-quantum security](#post-quantum-security)).

Files encrypted by edcrypt 0.1.x can still be decrypted with `--legacy`.

Requires Node.js 18.3 or later. There are no dependencies; everything uses Node's
built-in `crypto` module.

# Installation

    npm install edcrypt -g

# Usage

    $ edcrypt e file_name.txt
    Password: ...
    Confirm password: ...
    Encrypted 'file_name.txt' -> 'file_name.txt.enc'

    $ edcrypt d file_name.txt.enc
    Password: ...
    Decrypted 'file_name.txt.enc' -> 'file_name.txt'

The password is not echoed. You can also pass it as an argument or pipe it on stdin,
but a password on the command line can be seen by other users and saved in your shell
history:

    $ edcrypt e file_name.txt password
    $ echo password | edcrypt d file_name.txt.enc

Or without installing:

    $ npx edcrypt e file_name.txt

If decryption fails (wrong password, corrupted file), no output is written and any
existing file with the output name is left untouched.

## Files encrypted with edcrypt 0.1.x

Earlier versions used a different, weaker format. To convert those files to the current
format in place, keeping the same password:

    $ edcrypt upgrade old_file.txt.enc another.pdf.enc
    Password: ...
    Upgraded 'old_file.txt.enc'
    Upgraded 'another.pdf.enc'

`upgrade` takes any number of files and asks for the password once. The plaintext is
never written to disk. Each new file is decrypted again and compared with the old
contents before it replaces the old file. Files that fail (for example, because they
use a different password) are reported and left unchanged. Files that are already in
the current format are skipped. The old format was gzip-compressed and the new one is
not, so compressible files grow when upgraded.

To decrypt an old file without converting it, use `--legacy`:

    $ edcrypt d old_file.txt.enc --legacy

Without the flag, edcrypt tells you when a file looks like it needs `--legacy`.

`--legacy` also works with `e` to write the old format, for example for a machine that
only has edcrypt 0.1.x installed. It prints a warning, because that format is weak (see
below).

# Post-quantum security

Quantum computers threaten **public-key** cryptography (RSA, elliptic curves), which
Shor's algorithm breaks outright. The new NIST post-quantum standards (ML-KEM / Kyber,
ML-DSA, SLH-DSA) replace those public-key algorithms.

Password-based file encryption has no public-key step, so there is nothing for those
algorithms to replace. Against symmetric ciphers, the best known quantum attack
(Grover's algorithm) at most halves the effective key length, so AES-256 keeps
roughly 128-bit security. That is why NSA's CNSA 2.0 suite, built for the post-quantum
transition, specifies **AES-256** for symmetric encryption, alongside ML-KEM for key
exchange.

The weaknesses in edcrypt 0.1.x were classical, not quantum, and are fixed in the
current format:

| | 0.1.x (`--legacy`) | current |
|---|---|---|
| Password to key | one unsalted SHA-256 (billions of guesses per second on a GPU) | scrypt, N=2<sup>18</sup> r=8 p=1 (256 MiB and about a second of CPU per guess), random 32-byte salt |
| Cipher | AES-256-CBC | AES-256-GCM |
| Integrity | none: tampering is not detected | every 64 KiB chunk authenticated; reordering, truncation and appended data are detected |
| Wrong password | detected by gzip failing | detected by a header MAC before anything is written |

With the current format, a file's security depends on the strength of your password.
Use a long, unique passphrase.

# File format

All integers are unsigned bytes or big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 7 | magic `edcrypt` (ASCII) |
| 7 | 1 | format version, `0x02` |
| 8 | 1 | scrypt log<sub>2</sub>(N) (default 18) |
| 9 | 1 | scrypt r (default 8) |
| 10 | 1 | scrypt p (default 1) |
| 11 | 32 | random salt |
| 43 | 64 | HMAC-SHA-512(*mac key*, bytes 0&ndash;42) |
| 107 | &hellip; | payload chunks |

Key derivation:

    ikm         = scrypt(NFKC(password) as UTF-8, salt, N, r, p, 32 bytes)
    mac key     = HKDF-SHA-512(ikm, salt = empty, info = "edcrypt v2 header mac", 64 bytes)
    payload key = HKDF-SHA-512(ikm, salt = empty, info = "edcrypt v2 payload key", 32 bytes)

The payload is the plaintext split into 64 KiB chunks. The last chunk may be shorter,
and is empty only for an empty file. Each chunk is sealed with AES-256-GCM under the
payload key with no associated data. It is stored as ciphertext followed by a 16-byte
tag. Chunk *i*'s 12-byte nonce is *i* as an 11-byte big-endian counter, followed by
`0x01` for the last chunk and `0x00` otherwise (the STREAM construction).

When decrypting, edcrypt refuses scrypt parameters that would need more than 1 GiB of
memory or p > 16, so a crafted header cannot exhaust memory.

The 0.1.x format is `IV (16 bytes) || AES-256-CBC(SHA-256(password), IV, gzip(plaintext))`.

# Library

```js
const { encrypt, decrypt } = require('edcrypt');

await encrypt({ file: 'notes.txt', password: 'pw' });          // -> 'notes.txt.enc'
await decrypt({ file: 'notes.txt.enc', password: 'pw' });      // -> 'notes.txt'
await decrypt({ file: 'old.txt.enc', password: 'pw', legacy: true });
```

Both return a promise for the path written. Expected failures (wrong password, corrupted
file, missing file) reject with an `EdcryptError`.

# Development

    npm test
