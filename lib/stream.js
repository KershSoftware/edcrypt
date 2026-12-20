'use strict';

// The payload encoding shared by the v2 (password) and v3 (public-key) formats:
// AES-256-GCM over 64 KiB chunks using the STREAM construction (Hoang, Reyhanitabar,
// Rogaway and Vizar, 2015). Each chunk's nonce encodes its position and whether it is
// the last chunk, so reordering, truncation and appended data are all detected.

const { createCipheriv, createDecipheriv } = require('crypto');
const { EdcryptError } = require('./errors');

const CHUNK_LEN = 64 * 1024;
const TAG_LEN = 16;
const NONCE_LEN = 12;
const SEALED_CHUNK_LEN = CHUNK_LEN + TAG_LEN;
// The nonce holds an 88-bit counter; 48 bits (16 EiB of data) keeps it a safe JS integer.
const MAX_CHUNKS = 2 ** 48;

// 12-byte GCM nonce: 11-byte big-endian chunk counter, then 0x01 on the final chunk.
function chunkNonce(counter, isFinal) {
  if(counter >= MAX_CHUNKS) {
    throw new EdcryptError('File too large', 'TOO_LARGE');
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
    throw new EdcryptError('File is corrupted or has been tampered with', 'CORRUPTED');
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
    throw new EdcryptError('File is truncated or corrupted', 'CORRUPTED');
  }

  yield openChunk(key, counter, pending, true);
}

module.exports = {
  CHUNK_LEN,
  TAG_LEN,
  sealChunks,
  openChunks
};
