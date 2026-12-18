'use strict';

const { createReadStream, createWriteStream } = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const { pipeline } = require('stream/promises');
const { randomBytes } = require('crypto');
const v2 = require('./v2');
const legacy = require('./legacy');
const { EdcryptError } = require('./errors');

const ENC_EXT = '.enc';

function requireArgs({ file, password }, action) {
  if(typeof file !== 'string' || !file) {
    throw new EdcryptError(`Filename required to ${action}`);
  }

  if(typeof password !== 'string' || !password) {
    throw new EdcryptError(`Password required to ${action}`);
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

// Writes to a temporary file next to the target and renames it into place only once
// every stage has succeeded, so a wrong password or a corrupted input never leaves a
// partial file behind or clobbers an existing one.
async function writeAtomically(target, source, stages, mode) {
  const dir = path.dirname(target);
  const temp = path.join(dir, `.${path.basename(target)}.${randomBytes(6).toString('hex')}.edcrypt-tmp`);

  try {
    await pipeline(source, ...stages, createWriteStream(temp, { flags: 'wx', mode }));

    const handle = await fsp.open(temp, 'r+');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }

    await fsp.rename(temp, target);
  } catch(err) {
    await fsp.rm(temp, { force: true });
    throw err;
  }
}

/**
 * Encrypt `file` to `${file}.enc`.
 *
 * @param {object} options
 * @param {string} options.file
 * @param {string} options.password
 * @param {boolean} [options.legacy=false] write the original v0.1.x format instead
 * @param {{log2N: number, r: number, p: number}} [options.kdf] scrypt cost override;
 *   the default (2^18, 8, 1) is recommended and is what the CLI always uses
 * @returns {Promise<string>} the path written
 */
async function encrypt(options = {}) {
  requireArgs(options, 'encrypt');

  const { file, password } = options;
  await assertFile(file);

  const stages = options.legacy
    ? legacy.encryptStages(password)
    : [await v2.createEncryptor(password, options.kdf)];
  const output = `${file}${ENC_EXT}`;

  await writeAtomically(output, createReadStream(file), stages, 0o666);

  return output;
}

// Checks that `file` can be decrypted in the requested format and returns its first
// bytes. Legacy files have no signature, so they are recognized by lacking the v2 one.
async function inspectEncrypted(file, useLegacy) {
  if(path.extname(file) !== ENC_EXT) {
    throw new EdcryptError(`File must be of type '${ENC_EXT}'`);
  }

  await assertFile(file);

  const start = await readStart(file, v2.PREAMBLE_LEN);
  const isV2 = v2.hasMagic(start);

  if(useLegacy && isV2) {
    throw new EdcryptError(`'${file}' uses the current edcrypt format; decrypt it without --legacy`);
  }

  if(!useLegacy && !isV2) {
    throw new EdcryptError(
      `'${file}' is not in the current edcrypt format. ` +
      'If it was encrypted with edcrypt 0.1.x, decrypt it with --legacy'
    );
  }

  return start;
}

/**
 * Decrypt `file` (which must end in `.enc`) to the same path without `.enc`.
 *
 * @param {object} options
 * @param {string} options.file
 * @param {string} options.password
 * @param {boolean} [options.legacy=false] read the original v0.1.x format instead
 * @returns {Promise<string>} the path written
 */
async function decrypt(options = {}) {
  requireArgs(options, 'decrypt');

  const { file, password } = options;
  const start = await inspectEncrypted(file, Boolean(options.legacy));
  const output = file.slice(0, -ENC_EXT.length);

  if(!options.legacy) {
    const stage = await v2.createDecryptor(start, password);
    await writeAtomically(output, createReadStream(file, { start: v2.PREAMBLE_LEN }), [stage], 0o600);

    return output;
  }

  if(start.length < legacy.IV_LEN) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  const stages = legacy.decryptStages(password, start.subarray(0, legacy.IV_LEN));
  const source = createReadStream(file, { start: legacy.IV_LEN });

  try {
    await writeAtomically(output, source, stages, 0o600);
  } catch(err) {
    throw legacy.toUserError(err);
  }

  return output;
}

/**
 * Runs the checks `encrypt`/`decrypt` would make before needing the password, so a
 * CLI can report a missing file or a missing --legacy flag before prompting.
 *
 * @param {object} options
 * @param {'e'|'d'} options.mode
 * @param {string} options.file
 * @param {boolean} [options.legacy=false]
 */
async function checkFile({ mode, file, legacy: useLegacy = false }) {
  if(mode === 'd') {
    await inspectEncrypted(file, Boolean(useLegacy));
  } else {
    await assertFile(file);
  }
}

module.exports = {
  encrypt,
  decrypt,
  checkFile,
  EdcryptError
};
