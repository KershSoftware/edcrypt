[![license](https://img.shields.io/npm/l/edcrypt)](https://github.com/Kersheh/edcrypt/blob/master/LICENSE)

# edcrypt &mdash; AES-256 Encrypt/Decrypt File CLI

A simple file encryption and decryption CLI, with a password or with post-quantum
public keys.

- **Password:** files are encrypted with **AES-256-GCM**, using a key derived from your
  password with **scrypt**. AES-256 is the symmetric cipher that NIST and NSA's CNSA 2.0
  recommend for quantum resistance.
- **Public key:** files are encrypted to one or more public keys using **X-Wing**, which
  combines **ML-KEM-768** (NIST's post-quantum standard, FIPS 203) with X25519.

See [Post-quantum security](#post-quantum-security) for why the two are used this way.
Files encrypted by edcrypt 0.1.x can still be decrypted with `--legacy`, or converted
with `edcrypt upgrade`.

Requires Node.js 20.19 or later.

# Installation

    npm install edcrypt -g

# Usage

## With a password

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

Output is written to a hidden temporary file (`.edcrypt-*.tmp`) and moved into place
only once it is complete. If decryption fails (wrong password, corrupted file) or is
interrupted with Ctrl+C, no output is written and any existing file with the output
name is left untouched. Only a crash or power loss mid-way can leave the temporary file
behind; for a decryption, it holds part of the plaintext.

## With a public key (post-quantum)

Create a key pair once. The private key is protected by a passphrase:

    $ edcrypt keygen alice
    Passphrase: ...
    Confirm passphrase: ...
    Private key: 'alice.key'. Keep it safe and backed up; without it and its
                 passphrase, files encrypted to this key cannot be recovered.
    Public key:  'alice.pub'. Share it with anyone who should encrypt files for you.
    Fingerprint: 618f 6fb8 9aea 01ab 0750 0918 1cff ef5f

Anyone with `alice.pub` can encrypt files that only `alice.key` can decrypt. No password
is needed to encrypt, so this suits backups and scripts: the machine doing the
encrypting never holds anything that can decrypt.

    $ edcrypt e report.pdf --to alice.pub
    Encrypted 'report.pdf' -> 'report.pdf.enc' for:
      618f 6fb8 9aea 01ab 0750 0918 1cff ef5f  alice.pub

    $ edcrypt d report.pdf.enc --key alice.key
    Passphrase for alice.key: ...
    Decrypted 'report.pdf.enc' -> 'report.pdf'

Repeat `--to` to encrypt one file for several people; each of them can decrypt it with
their own key. `--to` also accepts the `edcrypt-xwing:...` key line itself in place of a
file. Compare fingerprints when you receive someone's public key, to be sure it is
theirs.

`keygen` never overwrites existing files. Back up your `.key` file: losing it, or
forgetting its passphrase, makes files encrypted to it unrecoverable.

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
the current format are skipped. A symlink is followed and the file it points to is
upgraded. A file with several hard links is refused, because only one name would get
the new format. The old format was gzip-compressed and the new one is
not, so compressible files grow when upgraded.

To decrypt an old file without converting it, use `--legacy`:

    $ edcrypt d old_file.txt.enc --legacy

Without the flag, edcrypt tells you when a file looks like it needs `--legacy`.

`--legacy` also works with `e` to write the old format, for example for a machine that
only has edcrypt 0.1.x installed. It prints a warning, because that format is weak (see
below).

# Post-quantum security

Quantum computers threaten **public-key** cryptography (RSA, elliptic curves), which
Shor's algorithm breaks outright. NIST's post-quantum standards replace those algorithms.
**ML-KEM** (FIPS 203, formerly Kyber) is the standard for establishing encryption keys.

**Password mode** has no public-key step, so there is nothing for ML-KEM to replace.
Against symmetric ciphers, the best known quantum attack (Grover's algorithm) at most
halves the effective key length, so AES-256 keeps roughly 128-bit security. That is why
NSA's CNSA 2.0 suite, built for the post-quantum transition, specifies **AES-256** for
symmetric encryption.

**Public-key mode** is where ML-KEM is needed. edcrypt uses **X-Wing**, a hybrid of
ML-KEM-768 and X25519 (draft-connolly-cfrg-xwing-kem). An attacker has to break both: a
quantum computer breaks X25519 but not ML-KEM, and X25519 remains a safety net should a
flaw be found in the much newer ML-KEM. ML-KEM paired with X25519 is the same hybrid
approach used to protect TLS in current browsers and in the `age` file encryption tool.

The weaknesses in edcrypt 0.1.x were classical, not quantum, and are fixed in the
current password format:

| | 0.1.x (`--legacy`) | current |
|---|---|---|
| Password to key | one unsalted SHA-256 (billions of guesses per second on a GPU) | scrypt, N=2<sup>18</sup> r=8 p=1 (256 MiB and about a second of CPU per guess), random 32-byte salt |
| Cipher | AES-256-CBC | AES-256-GCM |
| Integrity | none: tampering is not detected | every 64 KiB chunk authenticated; reordering, truncation and appended data are detected |
| Wrong password | detected by gzip failing | detected by a header MAC before anything is written |

A password-encrypted file, or a private key file, is only as strong as its password.
Use a long, unique passphrase.

## Dependencies

Password mode uses only Node's built-in `crypto` module. Public-key mode uses
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) for ML-KEM and
X25519, because Node 22 has no built-in ML-KEM. It is pinned to an exact version, and is
loaded only when a public-key command runs. Its README notes that it has not been
independently audited, and that, as pure JavaScript, it makes no constant-time
guarantees. Timing side channels matter mainly when an attacker can measure many
decryptions on your machine. edcrypt's test suite checks it against the X-Wing
specification's test vectors.

# File formats

All integers are unsigned bytes or big-endian.

## Version 2: password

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

When decrypting, edcrypt refuses scrypt parameters whose total work N &times; r &times; p is
more than 4 times the default (2<sup>23</sup>, which is 1 GiB of memory at p = 1), so a
crafted header cannot exhaust memory or stall decryption.

## Version 3: public key

| Offset | Size | Field |
|---|---|---|
| 0 | 7 | magic `edcrypt` (ASCII) |
| 7 | 1 | format version, `0x03` |
| 8 | 1 | number of recipients *n* (1&ndash;255) |
| 9 | 1168 &times; *n* | one stanza per recipient, as below |
| 9 + 1168*n* | 64 | HMAC-SHA-512(*mac key*, all bytes before this field) |
| 73 + 1168*n* | &hellip; | payload chunks |

A random 32-byte *file key* is generated for each file, and each stanza wraps it for one
recipient:

    stanza      = X-Wing ciphertext (1120 bytes) || AES-256-GCM(wrap key, nonce = 0, file key) (48 bytes)
    wrap key    = HKDF-SHA-512(X-Wing shared secret, salt = empty, info = "edcrypt v3 file key wrap", 32 bytes)
    mac key     = HKDF-SHA-512(file key, salt = empty, info = "edcrypt v3 header mac", 64 bytes)
    payload key = HKDF-SHA-512(file key, salt = empty, info = "edcrypt v3 payload key", 32 bytes)

Stanzas carry no recipient identifier. To decrypt, edcrypt tries each stanza with the
private key until one unwraps. The header MAC then covers every stanza, so stanzas
cannot be added, removed or altered without detection by anyone who does not hold the
file key.

Keys:

- **Private key file** (`.key`): a version 2 file, encrypted with the key's passphrase,
  whose plaintext is the ASCII line `edcrypt-xwing-private-key` and a newline, followed
  by the 32-byte X-Wing seed.
- **Public key file** (`.pub`): text. Lines starting with `#` are comments. The key line
  is `edcrypt-xwing:` followed by base64url of the 1216-byte X-Wing public key and the
  first 4 bytes of its SHA-256 (a checksum against copy-and-paste damage). The
  fingerprint is the first 16 bytes of the public key's SHA-256, in hex.

## Payload (versions 2 and 3)

The payload is the plaintext split into 64 KiB chunks. The last chunk may be shorter,
and is empty only for an empty file. Each chunk is sealed with AES-256-GCM under the
payload key with no associated data. It is stored as ciphertext followed by a 16-byte
tag. Chunk *i*'s 12-byte nonce is *i* as an 11-byte big-endian counter, followed by
`0x01` for the last chunk and `0x00` otherwise (the STREAM construction).

## Version 1 (0.1.x, `--legacy`)

`IV (16 bytes) || AES-256-CBC(SHA-256(password), IV, gzip(plaintext))`

# Library

```js
const { encrypt, decrypt, upgrade, keygen } = require('edcrypt');

await encrypt({ file: 'notes.txt', password: 'pw' });           // -> 'notes.txt.enc'
await decrypt({ file: 'notes.txt.enc', password: 'pw' });       // -> 'notes.txt'
await decrypt({ file: 'old.txt.enc', password: 'pw', legacy: true });
await upgrade({ file: 'old.txt.enc', password: 'pw' });         // -> 'upgraded' | 'current'

await keygen({ name: 'alice', passphrase: 'pp' });              // alice.key, alice.pub
await encrypt({ file: 'notes.txt', recipients: ['alice.pub'] });
await decrypt({ file: 'notes.txt.enc', key: 'alice.key', passphrase: 'pp' });
```

All return promises. Expected failures (wrong password, corrupted file, missing file)
reject with an `EdcryptError`.

# Development

    npm test
