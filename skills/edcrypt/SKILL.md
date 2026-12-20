---
name: edcrypt
description: Encrypt and decrypt files with the edcrypt CLI (AES-256 with a password, or post-quantum public keys). Use when the user asks to encrypt, decrypt, lock or unlock a file, to check how a .enc file is encrypted, or to convert old edcrypt files. Passwords are typed by the person into a dialog that edcrypt shows; never handle them yourself.
---

# edcrypt

edcrypt encrypts files with a password (AES-256-GCM, scrypt) or to public keys
(ML-KEM-1024 + ECDH P-384). It writes `<file>.enc` next to the file and keeps the
original; decrypting writes `<file>` from `<file>.enc`.

## The rule: you never handle a password

When a password or passphrase is needed, edcrypt asks the person itself. Without a terminal
(as when you run it), it shows a password dialog on their screen that names the files.
The password goes from the person to edcrypt; it never appears in your output, and that is
what keeps the files safe from anything that can read this conversation.

- Never put a password on the command line, in an environment variable, in a file, or on
  stdin. edcrypt has no option for a password on the command line.
- Never ask the user to tell you a password. If they write one in the chat anyway, do not
  use it: ask them to type it into the dialog, and suggest they change it, since it is
  now in the conversation.
- Do not use `--password-stdin` unless the user asks for it, and then only to pipe from a
  secrets manager they name (`op read ... | edcrypt d file.enc --password-stdin`), never
  a literal password.
- Never set `EDCRYPT_ASKPASS` to anything that answers for the person, and do not change
  `EDCRYPT_ASKPASS` or `EDCRYPT_NO_DIALOG` unless the user asks.

## Running it

Always add `--json`: edcrypt then prints one JSON object on stdout and nothing on stderr.

Before a command that needs a password, tell the user that a password dialog will appear
and that they should type the password there. The command waits for them (the dialog
gives up after 5 minutes), so run it with a long timeout, such as 10 minutes
(600000 ms in Claude Code's Bash tool).

Give all the files in one command: the person is asked once for all of them.

### Find out how a file is encrypted (no password needed)

    edcrypt info secret.txt.enc --json

`results[].format` is `password`, `public-key` (decrypt with `--key`), `public-key-file`
(a `.pub` key, with its `fingerprint`) or `unrecognized`. `unrecognized` means not an
edcrypt file, or one from edcrypt 0.1.x, which needs `--legacy` to decrypt.

### Encrypt

If the user has a public key (`<name>.pub`), use it. No password is needed, nobody is
asked, and only the matching private key can decrypt:

    edcrypt e report.pdf --to alice.pub --json

Otherwise, with a password that the person chooses in the dialog (asked twice):

    edcrypt e report.pdf notes.txt --json

### Decrypt

    edcrypt d report.pdf.enc --json                      # password
    edcrypt d report.pdf.enc --key alice.key --json      # private key: asks its passphrase
    edcrypt d old.txt.enc --legacy --json                # file from edcrypt 0.1.x

### Other commands

    edcrypt upgrade old.txt.enc --json   # convert 0.1.x files in place, same password
    edcrypt keygen alice --json          # create alice.key and alice.pub (asks a passphrase)

### Output files

edcrypt never replaces an existing file unless given `--force`. Do not add `--force` unless
the user asked to replace that file; on `OUTPUT_EXISTS`, ask them, or choose another name
with `-o <path>`. `-o` works with one file at a time, and is needed to decrypt a file
whose name does not end in `.enc`.

## Results

Success, or one result per file:

    {"ok":true,"command":"decrypt","method":"password","results":[{"file":"a.txt.enc","ok":true,"output":"a.txt"}]}

A file that failed does not stop the others:

    {"ok":false,"command":"decrypt","method":"password","results":[{"file":"a.txt.enc","ok":false,"error":{"code":"WRONG_PASSWORD","message":"..."}},{"file":"b.txt.enc","ok":true,"output":"b.txt"}]}

A failure before any file was processed:

    {"ok":false,"command":"encrypt","error":{"code":"NO_HUMAN","message":"..."}}

| Exit | Code | What to do |
|---|---|---|
| 0 | | Done. |
| 2 | `USAGE` | Fix the command (`edcrypt --help`). |
| 3 | `NO_HUMAN` | No dialog could be shown (no display, or a remote session such as SSH). The message ends with the command for the user to run in their own terminal: give it to them. Do not work around it. |
| 4 | `CANCELLED` | The person cancelled or did not answer in time. Do not retry; ask the user what they want. |
| 5 | `WRONG_PASSWORD`, `WRONG_KEY` | Tell the user. Retry only if they ask; never guess passwords. |
| 1 | `OUTPUT_EXISTS` | The output file exists. Ask before using `--force`, or use `-o`. |
| 1 | `WRONG_METHOD` | The file needs `--key`, `--legacy`, or neither; the message says which. |
| 1 | `NOT_FOUND`, `NOT_A_FILE` | Check the path. |
| 1 | `PASSWORD_MISMATCH`, `PASSWORD_REQUIRED` | The two passwords differed, or none was typed. Ask the user before trying again. |
| 1 | `CORRUPTED`, `UNSUPPORTED_VERSION`, `INVALID_KEY` | Report it to the user. |

With several files, the exit status is that of the first file that failed.

## Handling decrypted files

Decrypted files often hold secrets. Do not read or print their contents unless the user
asked you to. Do not delete the original or the `.enc` file unless the user asked.
