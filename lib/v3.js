'use strict';

// edcrypt v3 file format: encryption to one or more public keys.
//
//   A random 32-byte file key encrypts the payload (AES-256-GCM in 64 KiB STREAM
//   chunks, as in v2). For each recipient the file key is wrapped with a key from a
//   hybrid ML-KEM-1024 + ECDH P-384 encapsulation to that recipient's public key (see
//   keys.js). The header is authenticated with HMAC-SHA-512 under a key derived from the
//   file key.
//
//   Every algorithm here is approved by NSA: ML-KEM-1024, AES-256 and SHA-512 are in
//   CNSA 2.0, and ECDH on P-384 is in CNSA 1.0.
//
// The full byte layout is documented in README.md under "File format".

const {
  hkdfSync,
  createHmac,
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual
} = require('crypto');
const { EdcryptError } = require('./errors');
const { MAGIC } = require('./v2');
const { sealChunks, openChunks } = require('./stream');
const keys = require('./keys');

const VERSION = 3;
const FILE_KEY_LEN = 32;
const TAG_LEN = 16;
const KEM_CIPHERTEXT_LEN = keys.CIPHERTEXT_LEN; // 1665
const WRAPPED_KEY_LEN = FILE_KEY_LEN + TAG_LEN;
const STANZA_LEN = KEM_CIPHERTEXT_LEN + WRAPPED_KEY_LEN; // 1713
const FIXED_LEN = MAGIC.length + 2; // magic, version, recipient count
const MAC_LEN = 64;
const MAX_RECIPIENTS = 255;

// Each wrap key comes from a fresh encapsulation and is used once, so a fixed nonce is safe.
const WRAP_NONCE = Buffer.alloc(12);
const NO_SALT = Buffer.alloc(0);

function hkdf(ikm, info, length) {
  return Buffer.from(hkdfSync('sha512', ikm, NO_SALT, info, length));
}

function fileKeyParts(fileKey) {
  return {
    macKey: hkdf(fileKey, 'edcrypt v3 header mac', 64),
    payloadKey: hkdf(fileKey, 'edcrypt v3 payload key', 32)
  };
}

function wrapKey(sharedSecret) {
  return hkdf(sharedSecret, 'edcrypt v3 file key wrap', 32);
}

function headerMac(macKey, header) {
  return createHmac('sha512', macKey).update(header).digest();
}

function isV3(start) {
  return start.length > MAGIC.length && start.subarray(0, MAGIC.length).equals(MAGIC) && start[MAGIC.length] === VERSION;
}

// Total length of the header plus MAC, from the first FIXED_LEN bytes of the file.
function preambleLength(start) {
  if(start.length < FIXED_LEN || start[FIXED_LEN - 1] === 0) {
    throw new EdcryptError('File is truncated or corrupted', 'CORRUPTED');
  }

  return FIXED_LEN + start[FIXED_LEN - 1] * STANZA_LEN + MAC_LEN;
}

// Returns a pipeline stage that writes the header then the encrypted payload.
async function createEncryptor(publicKeys) {
  if(!publicKeys.length || publicKeys.length > MAX_RECIPIENTS) {
    throw new EdcryptError(`Between 1 and ${MAX_RECIPIENTS} recipients are required`, 'USAGE');
  }

  const fileKey = randomBytes(FILE_KEY_LEN);

  const stanzas = publicKeys.map(publicKey => {
    const { ciphertext, sharedSecret } = keys.encapsulateTo(publicKey);
    const cipher = createCipheriv('aes-256-gcm', wrapKey(sharedSecret), WRAP_NONCE, { authTagLength: TAG_LEN });
    const wrapped = Buffer.concat([cipher.update(fileKey), cipher.final(), cipher.getAuthTag()]);

    return Buffer.concat([ciphertext, wrapped]);
  });

  const header = Buffer.concat([MAGIC, Buffer.from([VERSION, publicKeys.length]), ...stanzas]);
  const { macKey, payloadKey } = fileKeyParts(fileKey);
  const preamble = Buffer.concat([header, headerMac(macKey, header)]);

  return async function* encryptV3(source) {
    yield preamble;
    yield* sealChunks(source, payloadKey);
  };
}

function unwrapFileKey(stanza, privateKey) {
  const kemCiphertext = stanza.subarray(0, KEM_CIPHERTEXT_LEN);
  const wrapped = stanza.subarray(KEM_CIPHERTEXT_LEN);

  try {
    // With the wrong key, decapsulation yields an unrelated secret, which the GCM tag
    // check below rejects.
    const sharedSecret = keys.decapsulateWith(privateKey, kemCiphertext);
    const decipher = createDecipheriv('aes-256-gcm', wrapKey(sharedSecret), WRAP_NONCE, { authTagLength: TAG_LEN });
    decipher.setAuthTag(wrapped.subarray(FILE_KEY_LEN));

    return Buffer.concat([decipher.update(wrapped.subarray(0, FILE_KEY_LEN)), decipher.final()]);
  } catch(err) {
    return null;
  }
}

// Takes the file's preamble (see preambleLength) and the recipient's raw private key.
// Returns a pipeline stage that decrypts the rest of the file.
async function createDecryptor(preamble, privateKeyBytes) {
  if(!isV3(preamble) || preamble.length < FIXED_LEN || preamble.length !== preambleLength(preamble)) {
    throw new EdcryptError('File is truncated or corrupted', 'CORRUPTED');
  }

  const privateKey = keys.loadPrivateKey(privateKeyBytes);
  const count = preamble[FIXED_LEN - 1];
  const header = preamble.subarray(0, preamble.length - MAC_LEN);
  let fileKey = null;

  for(let i = 0; i < count && !fileKey; i++) {
    const offset = FIXED_LEN + i * STANZA_LEN;
    fileKey = unwrapFileKey(header.subarray(offset, offset + STANZA_LEN), privateKey);
  }

  if(!fileKey) {
    throw new EdcryptError('This file was not encrypted to this key (or its header is corrupted)', 'WRONG_KEY');
  }

  const { macKey, payloadKey } = fileKeyParts(fileKey);
  if(!timingSafeEqual(headerMac(macKey, header), preamble.subarray(header.length))) {
    throw new EdcryptError('File header is corrupted or has been tampered with', 'CORRUPTED');
  }

  return function decryptV3(source) {
    return openChunks(source, payloadKey);
  };
}

module.exports = {
  VERSION,
  FIXED_LEN,
  STANZA_LEN,
  MAC_LEN,
  isV3,
  preambleLength,
  createEncryptor,
  createDecryptor
};
