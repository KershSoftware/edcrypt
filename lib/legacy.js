'use strict';

// The original edcrypt v0.1.x format, kept (behind --legacy) so files encrypted by
// earlier versions can still be decrypted, and so files can still be produced for
// machines that only have an old edcrypt installed.
//
//   file = IV (16 random bytes) || AES-256-CBC(key = SHA-256(password), IV, gzip(plaintext))
//
// Why it is no longer the default: the key is a single unsalted SHA-256 of the password,
// so password guesses are fast and precomputable, and CBC without a MAC gives no
// integrity protection, so tampering is not reliably detected.

const { createHash, createCipheriv, createDecipheriv, randomBytes } = require('crypto');
const { createGzip, createUnzip } = require('zlib');
const { EdcryptError } = require('./errors');

const IV_LEN = 16;
// v0.1.x passed OpenSSL's 'aes256' alias, which is AES-256-CBC.
const CIPHER = 'aes-256-cbc';

function legacyKey(password) {
  // No Unicode normalization here: it must hash exactly what v0.1.x hashed.
  return createHash('sha256').update(password, 'utf8').digest();
}

function encryptStages(password) {
  const iv = randomBytes(IV_LEN);

  return [
    createGzip(),
    createCipheriv(CIPHER, legacyKey(password), iv),
    async function* prependIv(source) {
      yield iv;
      yield* source;
    }
  ];
}

function decryptStages(password, iv) {
  return [createDecipheriv(CIPHER, legacyKey(password), iv), createUnzip()];
}

// With no MAC, a wrong password surfaces as a padding or gzip error.
function toUserError(err) {
  if(typeof err.code === 'string' && (err.code.startsWith('ERR_OSSL_') || err.code.startsWith('Z_'))) {
    return new EdcryptError('Wrong password or the file is corrupted', 'WRONG_PASSWORD');
  }

  return err;
}

module.exports = {
  IV_LEN,
  encryptStages,
  decryptStages,
  toUserError
};
