'use strict';

// edcrypt v2 file format (the default since edcrypt 1.0.0).
//
//   key derivation : scrypt (N = 2^18, r = 8, p = 1) over a random 32-byte salt,
//                    then HKDF-SHA-512 to split out a header-MAC key and a payload key
//   header         : authenticated with HMAC-SHA-512 (fails fast on a wrong password)
//   payload        : AES-256-GCM in 64 KiB chunks (see stream.js)
//
// The full byte layout is documented in README.md under "File format".

const { scrypt, hkdfSync, createHmac, randomBytes, timingSafeEqual } = require('crypto');
const { promisify } = require('util');
const { EdcryptError } = require('./errors');
const { CHUNK_LEN, TAG_LEN, sealChunks, openChunks } = require('./stream');

const scryptAsync = promisify(scrypt);

const MAGIC = Buffer.from('edcrypt', 'ascii');
const VERSION = 2;
const SALT_LEN = 32;
const HEADER_LEN = MAGIC.length + 4 + SALT_LEN; // magic, version, log2N, r, p, salt = 43
const MAC_LEN = 64; // HMAC-SHA-512
const PREAMBLE_LEN = HEADER_LEN + MAC_LEN; // 107

const DEFAULT_KDF = Object.freeze({ log2N: 18, r: 8, p: 1 });

// Applied to encryption parameters and to the header of any file being decrypted, so a
// crafted header cannot make edcrypt allocate gigabytes of memory or spin for minutes:
// the total work N * r * p is capped at 4 times the default (1 GiB of memory at p = 1).
const KDF_LIMITS = Object.freeze({
  minLog2N: 10,
  maxLog2N: 30,
  maxP: 16,
  maxWork: 4 * 2 ** DEFAULT_KDF.log2N * DEFAULT_KDF.r * DEFAULT_KDF.p
});

const HKDF_INFO_MAC = 'edcrypt v2 header mac';
const HKDF_INFO_PAYLOAD = 'edcrypt v2 payload key';

function hasMagic(buf) {
  return buf.length >= MAGIC.length && buf.subarray(0, MAGIC.length).equals(MAGIC);
}

function isValidKdf({ log2N, r, p }) {
  const isByte = n => Number.isInteger(n) && n >= 1 && n <= 255;

  return isByte(log2N) && isByte(r) && isByte(p) &&
    log2N >= KDF_LIMITS.minLog2N && log2N <= KDF_LIMITS.maxLog2N &&
    p <= KDF_LIMITS.maxP &&
    2 ** log2N * r * p <= KDF_LIMITS.maxWork &&
    // scrypt (RFC 7914) requires N < 2^(128 * r / 8); OpenSSL enforces it.
    log2N < 16 * r;
}

// NFKC so the same password typed on different systems (composed vs decomposed
// accents, full-width characters) derives the same key (NIST SP 800-63B 5.1.1.2).
function passwordBytes(password) {
  return Buffer.from(password.normalize('NFKC'), 'utf8');
}

async function deriveKeys(password, salt, { log2N, r, p }) {
  const N = 2 ** log2N;
  let ikm;

  try {
    ikm = await scryptAsync(passwordBytes(password), salt, 32, { N, r, p, maxmem: 2 * 128 * r * N });
  } catch(err) {
    throw new EdcryptError(`Key derivation failed (${err.message})`, 'KDF_FAILED');
  }

  const noSalt = Buffer.alloc(0);

  return {
    macKey: Buffer.from(hkdfSync('sha512', ikm, noSalt, HKDF_INFO_MAC, 64)),
    payloadKey: Buffer.from(hkdfSync('sha512', ikm, noSalt, HKDF_INFO_PAYLOAD, 32))
  };
}

function headerMac(macKey, header) {
  return createHmac('sha512', macKey).update(header).digest();
}

// Returns a pipeline stage that writes the header then the encrypted payload.
async function createEncryptor(password, kdf = DEFAULT_KDF) {
  if(!isValidKdf(kdf)) {
    throw new EdcryptError('Invalid scrypt parameters', 'USAGE');
  }

  const salt = randomBytes(SALT_LEN);
  const header = Buffer.concat([MAGIC, Buffer.from([VERSION, kdf.log2N, kdf.r, kdf.p]), salt]);
  const { macKey, payloadKey } = await deriveKeys(password, salt, kdf);
  const preamble = Buffer.concat([header, headerMac(macKey, header)]);

  return async function* encryptV2(source) {
    yield preamble;
    yield* sealChunks(source, payloadKey);
  };
}

// Takes the first PREAMBLE_LEN bytes of the file. Verifies the password against the
// header MAC before returning a pipeline stage that decrypts the rest of the file.
async function createDecryptor(preamble, password) {
  if(!hasMagic(preamble)) {
    throw new EdcryptError('Not an edcrypt v2 file', 'CORRUPTED');
  }

  const version = preamble[MAGIC.length];
  if(version !== VERSION) {
    throw new EdcryptError(`Unsupported edcrypt file format version ${version}; a newer edcrypt is needed`, 'UNSUPPORTED_VERSION');
  }

  if(preamble.length < PREAMBLE_LEN) {
    throw new EdcryptError('File is truncated or corrupted', 'CORRUPTED');
  }

  const [log2N, r, p] = preamble.subarray(MAGIC.length + 1, MAGIC.length + 4);
  const kdf = { log2N, r, p };
  if(!isValidKdf(kdf)) {
    throw new EdcryptError('File header is corrupted (invalid or excessive scrypt parameters)', 'CORRUPTED');
  }

  const header = preamble.subarray(0, HEADER_LEN);
  const salt = header.subarray(HEADER_LEN - SALT_LEN);
  const mac = preamble.subarray(HEADER_LEN, PREAMBLE_LEN);
  const { macKey, payloadKey } = await deriveKeys(password, salt, kdf);

  if(!timingSafeEqual(headerMac(macKey, header), mac)) {
    throw new EdcryptError('Wrong password (or the file header is corrupted)', 'WRONG_PASSWORD');
  }

  return function decryptV2(source) {
    return openChunks(source, payloadKey);
  };
}

async function collect(chunks) {
  const parts = [];

  for await (const chunk of chunks) {
    parts.push(chunk);
  }

  return Buffer.concat(parts);
}

// Whole-buffer versions, for small payloads such as private key files.
async function encryptBuffer(password, data, kdf) {
  const stage = await createEncryptor(password, kdf);

  return collect(stage([data]));
}

async function decryptBuffer(password, data) {
  const stage = await createDecryptor(data.subarray(0, PREAMBLE_LEN), password);

  return collect(stage([data.subarray(PREAMBLE_LEN)]));
}

module.exports = {
  MAGIC,
  VERSION,
  PREAMBLE_LEN,
  CHUNK_LEN,
  TAG_LEN,
  DEFAULT_KDF,
  hasMagic,
  createEncryptor,
  createDecryptor,
  encryptBuffer,
  decryptBuffer
};
