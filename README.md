[![license](https://img.shields.io/npm/l/edcrypt)](https://github.com/Kersheh/edcrypt/blob/master/LICENSE)

# edcrypt &mdash; AES-256 Encrypt/Decrypt File CLI

A simple file encryption and decryption CLI, with a password or with post-quantum
public keys.

- **Password:** files are encrypted with **AES-256-GCM**, using a key derived from your
  password with **scrypt**.
- **Public key:** files are encrypted to one or more public keys using **ML-KEM-1024**
  (NIST's post-quantum key-establishment standard, FIPS 203) combined with **ECDH on
  P-384**, so an attacker has to break both.

AES-256, ML-KEM-1024 and SHA-512 are the algorithms NSA's
[CNSA 2.0](#nsa-cnsa-20) suite specifies for protecting data against quantum computers.
See [Post-quantum security](#post-quantum-security) for how they are used.
Files encrypted by edcrypt 0.1.x can still be decrypted with `--legacy`, or converted
with `edcrypt upgrade`.

Requires Node.js 24.22 or later. On an older Node.js, edcrypt prints an error and
exits. edcrypt has no dependencies: all cryptography comes
from Node's built-in `crypto` module (OpenSSL).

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
    Fingerprint: c283 42ea 4778 6a7d dfe7 aa6c ac36 ac90 6ec5 07ad 821a 4c85 1838 ab2f 3f31 a0cc

Anyone with `alice.pub` can encrypt files that only `alice.key` can decrypt. No password
is needed to encrypt, so this suits backups and scripts: the machine doing the
encrypting never holds anything that can decrypt.

    $ edcrypt e report.pdf --to alice.pub
    Encrypted 'report.pdf' -> 'report.pdf.enc' for:
      c283 42ea 4778 6a7d dfe7 aa6c ac36 ac90 6ec5 07ad 821a 4c85 1838 ab2f 3f31 a0cc  alice.pub

    $ edcrypt d report.pdf.enc --key alice.key
    Passphrase for alice.key: ...
    Decrypted 'report.pdf.enc' -> 'report.pdf'

Repeat `--to` to encrypt one file for several people; each of them can decrypt it with
their own key. `--to` also accepts the `edcrypt-mlkem1024-p384:...` key line itself in place of a
file. Compare fingerprints when you receive someone's public key, to be sure it is
theirs.

`keygen` never overwrites existing files. Back up your `.key` file: losing it, or
forgetting its passphrase, makes files encrypted to it unrecoverable.

Files are encrypted, not signed: anyone with your public key can encrypt a file to you,
so being able to decrypt a file does not tell you who made it.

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

**Public-key mode** is where ML-KEM is needed. edcrypt uses **ML-KEM-1024**, the
strongest of FIPS 203's three parameter sets and the one CNSA 2.0 specifies, combined
with **ECDH on P-384**, a classical elliptic-curve key exchange. Each file key is
protected by a secret derived from both, so an attacker has to break both: a quantum
computer would break P-384 but not ML-KEM, and P-384 stands should a flaw be found in the
much newer ML-KEM.

## NSA CNSA 2.0

NSA's Commercial National Security Algorithm Suite 2.0 lists the algorithms approved for
protecting US national security systems during and after the move to post-quantum
cryptography. edcrypt follows it for every algorithm that encrypts or authenticates
data:

| Purpose | CNSA 2.0 | edcrypt |
|---|---|---|
| Symmetric encryption | AES-256 | AES-256-GCM |
| Key establishment | ML-KEM-1024 | ML-KEM-1024, combined with ECDH on P-384 |
| Hashing | SHA-384 or SHA-512 | SHA-512 (HMAC-SHA-512 header MACs, HKDF-SHA-512, key checksums and fingerprints) |
| Signatures | ML-DSA-87 | not used: edcrypt does not sign files |

CNSA 2.0 does not require a hybrid: NSA's CNSA 2.0 FAQ says NSA is confident in the
CNSA 2.0 algorithms on their own. edcrypt adds one because of newer advice. In November
2026 Anthropic published a theoretical quantum attack on the lattice problems that ML-KEM
and ML-DSA are built on. The Cryptography Incident Review Group judged it far from
practical, but expects it to improve. It recommends choosing the highest security level
of the NIST standards, and encourages hybrids that combine schemes based on different
mathematical foundations. edcrypt does both.

Three things are outside CNSA 2.0:

- **ECDH on P-384.** P-384 is the curve NSA's previous suite, CNSA 1.0, specified, and
  CNSA 2.0 plans to retire classical public-key algorithms. In edcrypt it can only add
  protection: the shared secret stays as strong as ML-KEM-1024 even if P-384 is broken.
- **Password-based key derivation.** CNSA 2.0 does not cover turning a password into a
  key. edcrypt uses scrypt, which is memory-hard: each guess needs 256 MiB of memory,
  which makes guessing on GPUs and custom hardware expensive. NIST's one approved
  password-based KDF, PBKDF2 (SP 800-132), is not memory-hard and is far cheaper to
  attack, and NIST's password guidance (SP 800-63B) recommends memory-hard functions.
  scrypt only turns the password into key material: the file itself is encrypted and
  authenticated with AES-256-GCM and HMAC-SHA-512.
- **The 0.1.x format (`--legacy`)**, which is kept only so that old files can still be
  read. Convert them with `edcrypt upgrade`.

## Compared with edcrypt 0.1.x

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

None. edcrypt uses only Node's built-in `crypto` module, which provides ML-KEM-1024 and
P-384 through OpenSSL. The test suite checks ML-KEM-1024 against NIST's ACVP test vectors
for key generation, decapsulation (including implicit rejection of modified ciphertexts)
and encapsulation key checks, and P-384 against the RFC 5903 test vector. It also
decrypts a committed file using only the format description below.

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
| 9 | 1713 &times; *n* | one stanza per recipient, as below |
| 9 + 1713*n* | 64 | HMAC-SHA-512(*mac key*, all bytes before this field) |
| 73 + 1713*n* | &hellip; | payload chunks |

A random 32-byte *file key* is generated for each file, and each stanza wraps it for one
recipient:

    stanza        = ML-KEM-1024 ciphertext (1568 bytes)
                    || ephemeral P-384 public key (97 bytes)
                    || AES-256-GCM(wrap key, nonce = 0, file key) (48 bytes)
    shared secret = HKDF-SHA-512(
                      ML-KEM-1024 shared secret (32 bytes) || ECDH shared secret (48 bytes),
                      salt = empty,
                      info = "edcrypt ML-KEM-1024 + P-384"
                             || SHA-512(ML-KEM-1024 ciphertext || ephemeral P-384 public key || recipient's public key),
                      32 bytes)
    wrap key      = HKDF-SHA-512(shared secret, salt = empty, info = "edcrypt v3 file key wrap", 32 bytes)
    mac key       = HKDF-SHA-512(file key, salt = empty, info = "edcrypt v3 header mac", 64 bytes)
    payload key   = HKDF-SHA-512(file key, salt = empty, info = "edcrypt v3 payload key", 32 bytes)

The ECDH shared secret is the x-coordinate of the shared point, between the ephemeral key
and the recipient's P-384 key. P-384 public keys are uncompressed points (`0x04` || *x* ||
*y*) and must lie on the curve. The shared secret is the hybrid form of NIST SP 800-56C (a
shared secret Z followed by a second shared secret T, then a two-step key derivation with
HMAC-SHA-512). Because it binds both ciphertexts and both public keys, it stays secret as
long as either ML-KEM-1024 or ECDH on P-384 holds.

Stanzas carry no recipient identifier. To decrypt, edcrypt tries each stanza with the
private key until one unwraps. The header MAC then covers every stanza, so stanzas
cannot be added, removed or altered without detection by anyone who does not hold the
file key.

Keys:

- **Private key file** (`.key`): a version 2 file, encrypted with the key's passphrase,
  whose plaintext is the ASCII line `edcrypt-mlkem1024-p384-private-key` and a newline,
  followed by the 112-byte private key: the 64-byte ML-KEM-1024 seed (*d* || *z* in
  FIPS 203), from which the ML-KEM key pair is derived, then the 48-byte P-384 private
  key (big-endian).
- **Public key** (1665 bytes): the 1568-byte ML-KEM-1024 encapsulation key, then the
  97-byte P-384 public key.
- **Public key file** (`.pub`): text. Lines starting with `#` are comments. The key line
  is `edcrypt-mlkem1024-p384:` followed by base64url of the public key and the first 4
  bytes of its SHA-512 (a checksum against copy-and-paste damage). Keys that fail FIPS
  203's encapsulation key check, or whose point is not on P-384, are rejected. The
  fingerprint is the first 32 bytes of the public key's SHA-512, in hex.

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
