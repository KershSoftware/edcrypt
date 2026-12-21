# Changelog

## 1.0.0 (2026-12-21)

A rewrite. Files encrypted by 0.1.x can still be read, but the command line has changed.
See [Upgrading from edcrypt 0.1.x](README.md#upgrading-from-edcrypt-01x).

### Breaking changes

- Requires Node.js 24.22 or later.
- Files are encrypted in a new format by default (see below). edcrypt 0.1.x cannot read
  it; use `--legacy` to write the old format for a machine that only has 0.1.x.
- Passwords are no longer given on the command line. edcrypt asks for them: on the
  terminal, or in a password dialog when there is no terminal. Piped input is read as the
  password only with `--password-stdin`.
- Existing files are not replaced unless `--force` is given.
- Decrypting a 0.1.x file needs `--legacy`; edcrypt says so when a file looks like it does.
- Exit statuses: 2 for a bad command line, 3 when no person could be asked for the
  password, 4 when they cancelled, 5 for a wrong password or key.
- The library's functions return promises and reject with an `EdcryptError` (with a
  `code`) instead of printing an error and exiting.

### New format

- Password encryption: AES-256-GCM in 64 KiB authenticated chunks, with a key derived
  from the password by scrypt (N=2^18, r=8, p=1) and a random salt, and an HMAC-SHA-512
  header that detects a wrong password before anything is written. 0.1.x used an
  unsalted SHA-256 of the password and AES-256-CBC without integrity protection.
- Output is written to a temporary file and moved into place only when complete.

### New features

- Public-key encryption (`keygen`, `--to`, `--key`) with ML-KEM-1024, the post-quantum
  key establishment standard (FIPS 203), combined with ECDH on P-384. AES-256,
  ML-KEM-1024 and SHA-512 are the algorithms NSA's CNSA 2.0 specifies.
- `upgrade` converts 0.1.x files to the new format in place, verifying each one.
- `info` shows how a file is encrypted, without a password.
- Several files in one command, with one password prompt.
- `-o`/`--output` to choose the output file.
- For AI agents and scripts: a password dialog on macOS, Windows and Linux so that the
  password never passes through the program running edcrypt; `EDCRYPT_ASKPASS` and
  `EDCRYPT_NO_DIALOG`; `--json` output; stable error codes; and an agent skill,
  `skills/edcrypt/SKILL.md`.

## 0.1.3 (2020-01-21)

- Asks for the password when none is given on the command line.

## 0.1.0 (2019-11-04)

- First release: AES-256-CBC file encryption and decryption with a password.
