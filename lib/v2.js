'use strict';

// edcrypt v2 file format (the default since edcrypt 0.2.0).
//
//   key derivation : scrypt (N = 2^18, r = 8, p = 1) over a random 32-byte salt,
//                    then HKDF-SHA-512 to split out a header-MAC key and a payload key
//   header         : authenticated with HMAC-SHA-512 (fails fast on a wrong password)
//   payload        : AES-256-GCM in 64 KiB chunks using the STREAM construction, so
//                    chunk reordering, truncation and appended data are all detected
//
// The full byte layout is documented in README.md under "File format".

const {
  scrypt,
  hkdfSync,
  createHmac,
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual
} = require('crypto');
const { promisify } = require('util');
const { EdcryptError } = require('./errors');

const scryptAsync = promisify(scrypt);

const MAGIC = Buffer.from('edcrypt', 'ascii');
const VERSION = 2;
const SALT_LEN = 32;
const HEADER_LEN = MAGIC.length + 4 + SALT_LEN; // magic, version, log2N, r, p, salt = 43
const MAC_LEN = 64; // HMAC-SHA-512
const PREAMBLE_LEN = HEADER_LEN + MAC_LEN; // 107

const CHUNK_LEN = 64 * 1024;
const TAG_LEN = 16;
const NONCE_LEN = 12;
const SEALED_CHUNK_LEN = CHUNK_LEN + TAG_LEN;
// The nonce holds an 88-bit counter; 48 bits (16 EiB of data) keeps it a safe JS integer.
const MAX_CHUNKS = 2 ** 48;

const DEFAULT_KDF = Object.freeze({ log2N: 18, r: 8, p: 1 });

// Applied to encryption parameters and to the header of any file being decrypted, so a
// crafted header cannot make edcrypt allocate gigabytes of memory or spin for minutes.
const KDF_LIMITS = Object.freeze({ minLog2N: 10, maxLog2N: 30, maxP: 16, maxMemory: 1024 ** 3 });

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
    128 * r * 2 ** log2N <= KDF_LIMITS.maxMemory;
}

// NFKC so the same password typed on different systems (composed vs decomposed
// accents, full-width characters) derives the same key (NIST SP 800-63B 5.1.1.2).
function passwordBytes(password) {
  return Buffer.from(password.normalize('NFKC'), 'utf8');
}

async function deriveKeys(password, salt, { log2N, r, p }) {
  const N = 2 ** log2N;
  const ikm = await scryptAsync(passwordBytes(password), salt, 32, {
    N,
    r,
    p,
    maxmem: 2 * 128 * r * N
  });
  const noSalt = Buffer.alloc(0);

  return {
    macKey: Buffer.from(hkdfSync('sha512', ikm, noSalt, HKDF_INFO_MAC, 64)),
    payloadKey: Buffer.from(hkdfSync('sha512', ikm, noSalt, HKDF_INFO_PAYLOAD, 32))
  };
}

function headerMac(macKey, header) {
  return createHmac('sha512', macKey).update(header).digest();
}

// 12-byte GCM nonce: 11-byte big-endian chunk counter, then 0x01 on the final chunk.
function chunkNonce(counter, isFinal) {
  if(counter >= MAX_CHUNKS) {
    throw new EdcryptError('File too large');
  }

  const nonce = Buffer.alloc(NONCE_LEN);
  nonce.writeUIntBE(counter, NONCE_LEN - 1 - 6, 6);
  nonce[NONCE_LEN - 1] = isFinal ? 1 : 0;

  return nonce;
}

function sealChunk(key, counter, plaintext, isFinal) {
  const cipher = createCipheriv('aes-256-gcm', key, chunkNonce(counter, isFinal), { authTagLength: TAG_LEN });

  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function openChunk(key, counter, sealed, isFinal) {
  const decipher = createDecipheriv('aes-256-gcm', key, chunkNonce(counter, isFinal), { authTagLength: TAG_LEN });
  decipher.setAuthTag(sealed.subarray(sealed.length - TAG_LEN));

  try {
    return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - TAG_LEN)), decipher.final()]);
  } catch(err) {
    throw new EdcryptError('File is corrupted or has been tampered with');
  }
}

// Every chunk but the last holds exactly CHUNK_LEN bytes of plaintext. Data is held back
// until more arrives so the true last chunk, and only it, is sealed as final.
async function* sealChunks(source, key) {
  let pending = Buffer.alloc(0);
  let counter = 0;

  for await (const data of source) {
    pending = pending.length ? Buffer.concat([pending, data]) : data;

    while(pending.length > CHUNK_LEN) {
      yield sealChunk(key, counter++, pending.subarray(0, CHUNK_LEN), false);
      pending = pending.subarray(CHUNK_LEN);
    }
  }

  yield sealChunk(key, counter, pending, true);
}

async function* openChunks(source, key) {
  let pending = Buffer.alloc(0);
  let counter = 0;

  for await (const data of source) {
    pending = pending.length ? Buffer.concat([pending, data]) : data;

    while(pending.length > SEALED_CHUNK_LEN) {
      yield openChunk(key, counter++, pending.subarray(0, SEALED_CHUNK_LEN), false);
      pending = pending.subarray(SEALED_CHUNK_LEN);
    }
  }

  // An empty final chunk is only ever written for an empty file.
  if(pending.length < TAG_LEN || (pending.length === TAG_LEN && counter > 0)) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  yield openChunk(key, counter, pending, true);
}

// Returns a pipeline stage that writes the header then the encrypted payload.
async function createEncryptor(password, kdf = DEFAULT_KDF) {
  if(!isValidKdf(kdf)) {
    throw new EdcryptError('Invalid scrypt parameters');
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
    throw new EdcryptError('Not an edcrypt v2 file');
  }

  const version = preamble[MAGIC.length];
  if(version !== VERSION) {
    throw new EdcryptError(`Unsupported edcrypt file format version ${version}; a newer edcrypt is needed`);
  }

  if(preamble.length < PREAMBLE_LEN) {
    throw new EdcryptError('File is truncated or corrupted');
  }

  const [log2N, r, p] = preamble.subarray(MAGIC.length + 1, MAGIC.length + 4);
  const kdf = { log2N, r, p };
  if(!isValidKdf(kdf)) {
    throw new EdcryptError('File header is corrupted (invalid or excessive scrypt parameters)');
  }

  const header = preamble.subarray(0, HEADER_LEN);
  const salt = header.subarray(HEADER_LEN - SALT_LEN);
  const mac = preamble.subarray(HEADER_LEN, PREAMBLE_LEN);
  const { macKey, payloadKey } = await deriveKeys(password, salt, kdf);

  if(!timingSafeEqual(headerMac(macKey, header), mac)) {
    throw new EdcryptError('Wrong password (or the file header is corrupted)');
  }

  return function decryptV2(source) {
    return openChunks(source, payloadKey);
  };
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
  createDecryptor
};
