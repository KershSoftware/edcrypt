'use strict';

const { createReadStream, createWriteStream, rmSync } = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const { pipeline } = require('stream/promises');
const { randomBytes, createHash } = require('crypto');
const v2 = require('./v2');
const v3 = require('./v3');
const keys = require('./keys');
const legacy = require('./legacy');
const { EdcryptError } = require('./errors');
const { unsupportedNodeMessage } = require('./runtime');

const nodeProblem = unsupportedNodeMessage(process.version);
if(nodeProblem) {
  throw new Error(nodeProblem);
}

const ENC_EXT = '.enc';

function requireFile(file, action) {
  if(typeof file !== 'string' || !file) {
    throw new EdcryptError(`Filename required to ${action}`);
  }
}

function requireSecret(secret, message) {
  if(typeof secret !== 'string' || !secret) {
    throw new EdcryptError(message);
  }
}

async function assertFile(file) {
  let stats;

  try {
    stats = await fsp.stat(file);
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`File '${file}' not found`) : err;
  }

  if(!stats.isFile()) {
    throw new EdcryptError(`'${file}' is not a file`);
  }
}

async function exists(file) {
  try {
    await fsp.lstat(file);
    return true;
  } catch(err) {
    if(err.code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

async function readStart(file, length) {
  const handle = await fsp.open(file, 'r');

  try {
    const buf = Buffer.alloc(length);
    const { bytesRead } = await handle.read(buf, 0, length, 0);

    return buf.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

// Creates `file` (failing if it exists) and flushes it to disk.
async function writeNewFile(file, data, mode) {
  const handle = await fsp.open(file, 'wx', mode);

  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

// Temporary files being written, so they can be removed if the process is interrupted:
// a temp file of a decryption in progress holds part of the plaintext.
const activeTempFiles = new Set();

/**
 * Synchronously removes any temporary files of operations still in progress. Call it
 * from a signal handler before exiting, as the CLI does on Ctrl+C.
 */
function removeTempFilesSync() {
  for(const temp of activeTempFiles) {
    try {
      rmSync(temp, { force: true });
    } catch(err) {
      // Best effort: the process is exiting anyway.
    }
  }

  activeTempFiles.clear();
}

// Follows a symlink at `target` so the file it points to is replaced, not the link.
async function resolveTarget(target) {
  try {
    return await fsp.realpath(target);
  } catch(err) {
    if(err.code === 'ENOENT') {
      return target;
    }
    throw err;
  }
}

// Writes to a temporary file next to the target and renames it into place only once
// every stage (and `beforeRename`, if given) has succeeded, so a wrong password or a
// corrupted input never leaves a partial file behind or clobbers an existing one.
async function writeAtomically(target, source, stages, { mode, beforeRename } = {}) {
  const finalTarget = await resolveTarget(target);
  // A short name independent of the target's, so long file names still fit.
  const temp = path.join(path.dirname(finalTarget), `.edcrypt-${randomBytes(8).toString('hex')}.tmp`);

  activeTempFiles.add(temp);

  try {
    await pipeline(source, ...stages, createWriteStream(temp, { flags: 'wx', mode }));

    const handle = await fsp.open(temp, 'r+');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }

    if(beforeRename) {
      await beforeRename(temp);
    }

    await fsp.rename(temp, finalTarget);
  } catch(err) {
    try {
      await fsp.rm(temp, { force: true });
    } catch(rmErr) {
      // Keep the original error; it explains what went wrong.
    }
    throw err;
  } finally {
    activeTempFiles.delete(temp);
  }
}

/**
 * Reads and checks public keys, dropping duplicates.
 *
 * @param {Array<string|Buffer>} recipients paths to `.pub` files, public key strings,
 *   or raw 1665-byte public keys (ML-KEM-1024 encapsulation key || P-384 point)
 * @returns {Promise<Array<{publicKey: Buffer, fingerprint: string, source: string|null}>>}
 *   `source` is the file the key was read from, or null if it was given directly
 */
async function loadRecipients(recipients) {
  const unique = new Map();

  for(const recipient of recipients) {
    const publicKey = await keys.readRecipient(recipient);
    const id = publicKey.toString('hex');

    if(!unique.has(id)) {
      const fromFile = typeof recipient === 'string' && !keys.isPublicKeyString(recipient);
      unique.set(id, { publicKey, fingerprint: keys.fingerprint(publicKey), source: fromFile ? recipient : null });
    }
  }

  return [...unique.values()];
}

/**
 * Encrypt `file` to `${file}.enc`, either with a password or to one or more public keys.
 *
 * @param {object} options
 * @param {string} options.file
 * @param {string} [options.password] password-based encryption
 * @param {Array<string|Buffer>} [options.recipients] encrypt to these public keys instead:
 *   paths to `.pub` files, public key strings, or raw public keys (see `loadRecipients`)
 * @param {boolean} [options.legacy=false] write the original v0.1.x format (password only)
 * @param {{log2N: number, r: number, p: number}} [options.kdf] scrypt cost override;
 *   the default (2^18, 8, 1) is recommended and is what the CLI always uses
 * @returns {Promise<string>} the path written
 */
async function encrypt(options = {}) {
  const { file, password } = options;
  const recipients = options.recipients || [];

  requireFile(file, 'encrypt');

  if(recipients.length) {
    if(options.legacy) {
      throw new EdcryptError('--legacy cannot be combined with public keys');
    }

    if(password) {
      throw new EdcryptError('A password is not used when encrypting to public keys');
    }
  } else {
    requireSecret(password, 'Password required to encrypt');
  }

  await assertFile(file);

  let stages;
  if(recipients.length) {
    const loaded = await loadRecipients(recipients);
    stages = [await v3.createEncryptor(loaded.map(recipient => recipient.publicKey))];
  } else if(options.legacy) {
    stages = legacy.encryptStages(password);
  } else {
    stages = [await v2.createEncryptor(password, options.kdf)];
  }

  const output = `${file}${ENC_EXT}`;
  await writeAtomically(output, createReadStream(file), stages, { mode: 0o666 });

  return output;
}

function formatOf(start) {
  if(!v2.hasMagic(start)) {
    return 'legacy';
  }

  if(start.length <= v2.MAGIC.length) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  const version = start[v2.MAGIC.length];
  if(version === v2.VERSION) {
    return 'password';
  }

  if(version === v3.VERSION) {
    return 'public-key';
  }

  throw new EdcryptError(`Unsupported edcrypt file format version ${version}; a newer edcrypt is needed`);
}

// Checks that `file` can be decrypted the way the caller asked and returns its first
// bytes. Legacy files have no signature, so they are recognized by lacking edcrypt's.
async function inspectEncrypted(file, { useLegacy, useKey }) {
  if(path.extname(file) !== ENC_EXT) {
    throw new EdcryptError(`File must be of type '${ENC_EXT}'`);
  }

  await assertFile(file);

  const start = await readStart(file, v2.PREAMBLE_LEN);
  const format = formatOf(start);

  if(useLegacy) {
    if(format !== 'legacy') {
      throw new EdcryptError(`'${file}' uses the current edcrypt format; decrypt it without --legacy`);
    }
  } else if(format === 'legacy') {
    throw new EdcryptError(
      `'${file}' is not in the current edcrypt format. ` +
      'If it was encrypted with edcrypt 0.1.x, decrypt it with --legacy'
    );
  } else if(format === 'public-key' && !useKey) {
    throw new EdcryptError(`'${file}' is encrypted to a public key; decrypt it with --key <your .key file>`);
  } else if(format === 'password' && useKey) {
    throw new EdcryptError(`'${file}' is encrypted with a password, not a public key; decrypt it without --key`);
  }

  return start;
}

/**
 * Decrypt `file` (which must end in `.enc`) to the same path without `.enc`.
 *
 * @param {object} options
 * @param {string} options.file
 * @param {string} [options.password] for password-encrypted files
 * @param {string} [options.key] for files encrypted to a public key: the private key file
 * @param {string} [options.passphrase] the private key file's passphrase
 * @param {boolean} [options.legacy=false] read the original v0.1.x format instead
 * @returns {Promise<string>} the path written
 */
async function decrypt(options = {}) {
  const { file, password, key, passphrase } = options;
  const useKey = key !== undefined;
  const useLegacy = Boolean(options.legacy);

  requireFile(file, 'decrypt');

  if(useKey) {
    if(useLegacy) {
      throw new EdcryptError('--legacy cannot be combined with --key');
    }

    requireSecret(key, 'Private key file required');
    requireSecret(passphrase, 'Passphrase required for the private key');
  } else {
    requireSecret(password, 'Password required to decrypt');
  }

  const start = await inspectEncrypted(file, { useLegacy, useKey });
  const output = file.slice(0, -ENC_EXT.length);

  if(useKey) {
    const secretKey = await keys.readPrivateKey(key, passphrase);
    const preambleLen = v3.preambleLength(start);
    const stage = await v3.createDecryptor(await readStart(file, preambleLen), secretKey);
    await writeAtomically(output, createReadStream(file, { start: preambleLen }), [stage], { mode: 0o600 });

    return output;
  }

  if(!useLegacy) {
    const stage = await v2.createDecryptor(start, password);
    await writeAtomically(output, createReadStream(file, { start: v2.PREAMBLE_LEN }), [stage], { mode: 0o600 });

    return output;
  }

  if(start.length < legacy.IV_LEN) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  const stages = legacy.decryptStages(password, start.subarray(0, legacy.IV_LEN));
  const source = createReadStream(file, { start: legacy.IV_LEN });

  try {
    await writeAtomically(output, source, stages, { mode: 0o600 });
  } catch(err) {
    throw legacy.toUserError(err);
  }

  return output;
}

function hashInto(hash) {
  return async function* tap(source) {
    for await (const chunk of source) {
      hash.update(chunk);
      yield chunk;
    }
  };
}

async function sha256OfV2(file, password) {
  const hash = createHash('sha256');
  const stage = await v2.createDecryptor(await readStart(file, v2.PREAMBLE_LEN), password);

  await pipeline(createReadStream(file, { start: v2.PREAMBLE_LEN }), stage, async source => {
    for await (const chunk of source) {
      hash.update(chunk);
    }
  });

  return hash.digest();
}

/**
 * Re-encrypt an edcrypt 0.1.x file in the current format, in place, with the same
 * password. The plaintext is streamed from the old format into the new one and never
 * written to disk. Before the old file is replaced, the new one is decrypted again and
 * its contents checked against the old file's (SHA-256).
 *
 * @param {object} options
 * @param {string} options.file a `.enc` file
 * @param {string} options.password
 * @param {{log2N: number, r: number, p: number}} [options.kdf] see `encrypt`
 * @returns {Promise<'upgraded'|'current'>} 'current' if the file was already in a
 *   current format and was left untouched
 */
async function upgrade(options = {}) {
  const { file, password } = options;

  requireFile(file, 'upgrade');
  requireSecret(password, 'Password required to upgrade');

  if(path.extname(file) !== ENC_EXT) {
    throw new EdcryptError(`File must be of type '${ENC_EXT}'`);
  }

  await assertFile(file);

  const start = await readStart(file, v2.PREAMBLE_LEN);
  if(v2.hasMagic(start)) {
    return 'current';
  }

  if(start.length < legacy.IV_LEN) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  const { mode, nlink } = await fsp.stat(file);
  if(nlink > 1) {
    throw new EdcryptError(
      'File has other hard links, which would keep the old format; ' +
      'decrypt it with --legacy and encrypt it again instead'
    );
  }

  const plaintextHash = createHash('sha256');
  const stages = [
    ...legacy.decryptStages(password, start.subarray(0, legacy.IV_LEN)),
    hashInto(plaintextHash),
    await v2.createEncryptor(password, options.kdf)
  ];

  const verify = async temp => {
    await fsp.chmod(temp, mode & 0o7777);

    if(!(await sha256OfV2(temp, password)).equals(plaintextHash.digest())) {
      throw new EdcryptError('Verification of the upgraded file failed; the original was left untouched');
    }
  };

  try {
    await writeAtomically(file, createReadStream(file, { start: legacy.IV_LEN }), stages, { beforeRename: verify });
  } catch(err) {
    throw legacy.toUserError(err);
  }

  return 'upgraded';
}

/**
 * Create a key pair for public-key encryption: `${name}.key`, the private key protected
 * by `passphrase`, and `${name}.pub`, the public key to share. Existing files are never
 * overwritten. The private key file is read back and checked before returning.
 *
 * @param {object} options
 * @param {string} options.name path prefix for the two files
 * @param {string} options.passphrase
 * @param {{log2N: number, r: number, p: number}} [options.kdf] see `encrypt`
 * @returns {Promise<{privateKeyFile: string, publicKeyFile: string, fingerprint: string}>}
 */
async function keygen(options = {}) {
  const { name, passphrase } = options;

  if(typeof name !== 'string' || !name) {
    throw new EdcryptError('Key name required');
  }

  requireSecret(passphrase, 'Passphrase required to protect the private key');

  const privateKeyFile = `${name}.key`;
  const publicKeyFile = `${name}.pub`;

  for(const file of [privateKeyFile, publicKeyFile]) {
    if(await exists(file)) {
      throw new EdcryptError(`'${file}' already exists; refusing to overwrite it`);
    }
  }

  const { privateKey, publicKey } = keys.generateKeyPair();
  const fingerprint = keys.fingerprint(publicKey);
  const publicKeyText =
    '# edcrypt public key (ML-KEM-1024 + P-384)\n' +
    `# fingerprint: ${fingerprint}\n` +
    `${keys.encodePublicKey(publicKey)}\n`;

  await writeNewFile(privateKeyFile, await keys.sealPrivateKey(privateKey, passphrase, options.kdf), 0o600);

  try {
    const stored = await keys.readPrivateKey(privateKeyFile, passphrase);
    if(!stored.equals(privateKey) || !keys.publicKeyFromPrivate(stored).equals(publicKey)) {
      throw new EdcryptError('The private key file did not read back correctly');
    }

    await writeNewFile(publicKeyFile, publicKeyText, 0o644);
  } catch(err) {
    await fsp.rm(privateKeyFile, { force: true });
    throw err;
  }

  return { privateKeyFile, publicKeyFile, fingerprint };
}

/**
 * Runs the checks `encrypt`/`decrypt`/`upgrade` would make before needing a password,
 * so a CLI can report a missing file or a missing flag before prompting.
 *
 * @param {object} options
 * @param {'e'|'d'|'upgrade'} options.mode
 * @param {string} options.file
 * @param {boolean} [options.legacy=false]
 * @param {string} [options.key] private key file (decrypt)
 * @param {string[]} [options.recipients] public keys (encrypt)
 */
async function checkFile({ mode, file, legacy: useLegacy = false, key, recipients = [] }) {
  if(mode === 'd') {
    await inspectEncrypted(file, { useLegacy: Boolean(useLegacy), useKey: key !== undefined });

    if(key !== undefined) {
      await keys.checkPrivateKeyFile(key);
    }
  } else if(mode === 'upgrade') {
    if(path.extname(file) !== ENC_EXT) {
      throw new EdcryptError(`'${file}' must be of type '${ENC_EXT}'`);
    }

    await assertFile(file);
  } else {
    await assertFile(file);

    for(const recipient of recipients) {
      await keys.readRecipient(recipient);
    }
  }
}

module.exports = {
  encrypt,
  decrypt,
  upgrade,
  keygen,
  loadRecipients,
  checkFile,
  removeTempFilesSync,
  EdcryptError
};
