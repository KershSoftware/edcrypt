'use strict';

// Key pairs for public-key (post-quantum) encryption.
//
// edcrypt uses X-Wing (draft-connolly-cfrg-xwing-kem), a hybrid KEM that combines
// ML-KEM-768 (NIST FIPS 203) with X25519. An attacker has to break both to recover a
// file key: ML-KEM protects against future quantum computers, and X25519 keeps the
// classical security of a well-studied curve should a flaw be found in the much newer
// ML-KEM.
//
//   private key : the 32-byte X-Wing seed, stored in a `.key` file encrypted with a
//                 passphrase in the edcrypt v2 password format
//   public key  : the 1216-byte X-Wing encapsulation key, stored in a `.pub` text file
//                 as  edcrypt-xwing:<base64url(public key || first 4 bytes of SHA-256)>

const { createHash, randomBytes } = require('crypto');
const fsp = require('fs/promises');
const v2 = require('./v2');
const { EdcryptError } = require('./errors');

const PUBLIC_PREFIX = 'edcrypt-xwing:';
const PUBLIC_KEY_LEN = 1216;
const CHECKSUM_LEN = 4;
const SEED_LEN = 32;
// Plaintext of a private key file: this marker followed by the seed.
const PRIVATE_MARKER = Buffer.from('edcrypt-xwing-private-key\n', 'ascii');
const MAX_PRIVATE_KEY_FILE = 4096;

let xwingPromise;

// Loaded on first use so that password-only use of edcrypt never loads the dependency.
function loadXWing() {
  if(!xwingPromise) {
    xwingPromise = import('@noble/post-quantum/hybrid.js')
      .then(mod => mod.ml_kem768_x25519)
      .catch(err => {
        xwingPromise = undefined;
        throw new EdcryptError(
          `Public-key encryption needs the @noble/post-quantum package and Node.js 20.19 or later (${err.message})`
        );
      });
  }

  return xwingPromise;
}

function checksum(publicKey) {
  return createHash('sha256').update(publicKey).digest().subarray(0, CHECKSUM_LEN);
}

function fingerprint(publicKey) {
  const hex = createHash('sha256').update(publicKey).digest('hex').slice(0, 32);

  return hex.match(/.{4}/g).join(' ');
}

function encodePublicKey(publicKey) {
  return PUBLIC_PREFIX + Buffer.concat([publicKey, checksum(publicKey)]).toString('base64url');
}

// Parses the contents of a .pub file (or a bare key string). Blank lines and lines
// starting with '#' are ignored.
function parsePublicKey(text, source = 'public key') {
  const lines = text.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));

  if(lines.length !== 1 || !lines[0].startsWith(PUBLIC_PREFIX)) {
    throw new EdcryptError(`${source} is not an edcrypt public key`);
  }

  const encoded = lines[0].slice(PUBLIC_PREFIX.length);
  const bytes = /^[A-Za-z0-9_-]+$/.test(encoded) ? Buffer.from(encoded, 'base64url') : Buffer.alloc(0);
  const publicKey = bytes.subarray(0, PUBLIC_KEY_LEN);

  if(bytes.length !== PUBLIC_KEY_LEN + CHECKSUM_LEN || !checksum(publicKey).equals(bytes.subarray(PUBLIC_KEY_LEN))) {
    throw new EdcryptError(`${source} is damaged (checksum mismatch); copy the public key again`);
  }

  return publicKey;
}

function isPublicKeyString(value) {
  return typeof value === 'string' && value.trim().startsWith(PUBLIC_PREFIX);
}

// A recipient is a path to a .pub file, a public key string, or a raw public key.
async function readRecipient(recipient) {
  if(Buffer.isBuffer(recipient)) {
    if(recipient.length !== PUBLIC_KEY_LEN) {
      throw new EdcryptError('Invalid public key');
    }
    return recipient;
  }

  if(isPublicKeyString(recipient)) {
    return parsePublicKey(recipient);
  }

  let text;
  try {
    text = await fsp.readFile(recipient, 'utf8');
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Public key file '${recipient}' not found`) : err;
  }

  return parsePublicKey(text, `'${recipient}'`);
}

async function generateKeyPair() {
  const xwing = await loadXWing();
  const seed = randomBytes(SEED_LEN);

  return { seed, publicKey: Buffer.from(xwing.keygen(seed).publicKey) };
}

async function publicKeyFromSeed(seed) {
  const xwing = await loadXWing();

  return Buffer.from(xwing.getPublicKey(seed));
}

function sealPrivateKey(seed, passphrase, kdf) {
  return v2.encryptBuffer(passphrase, Buffer.concat([PRIVATE_MARKER, seed]), kdf);
}

async function readPrivateKey(file, passphrase) {
  let data;
  try {
    // Private key files are a few hundred bytes; don't read a large file given by mistake.
    if((await fsp.stat(file)).size > MAX_PRIVATE_KEY_FILE) {
      throw new EdcryptError(`'${file}' is not an edcrypt private key file`);
    }

    data = await fsp.readFile(file);
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Private key file '${file}' not found`) : err;
  }

  if(!v2.hasMagic(data)) {
    throw new EdcryptError(`'${file}' is not an edcrypt private key file`);
  }

  let plain;
  try {
    plain = await v2.decryptBuffer(passphrase, data);
  } catch(err) {
    if(err instanceof EdcryptError && /Wrong password/.test(err.message)) {
      throw new EdcryptError(`Wrong passphrase for '${file}'`);
    }
    throw err;
  }

  const marker = plain.subarray(0, PRIVATE_MARKER.length);
  if(plain.length !== PRIVATE_MARKER.length + SEED_LEN || !marker.equals(PRIVATE_MARKER)) {
    throw new EdcryptError(`'${file}' is not an edcrypt private key file`);
  }

  return plain.subarray(PRIVATE_MARKER.length);
}

// Checks that `file` looks like a private key file, without needing its passphrase.
async function checkPrivateKeyFile(file) {
  let handle;
  try {
    handle = await fsp.open(file, 'r');
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Private key file '${file}' not found`) : err;
  }

  try {
    const start = Buffer.alloc(v2.MAGIC.length + 1);
    const { bytesRead } = await handle.read(start, 0, start.length, 0);

    if(bytesRead < start.length || !v2.hasMagic(start) || start[v2.MAGIC.length] !== v2.VERSION) {
      throw new EdcryptError(`'${file}' is not an edcrypt private key file`);
    }
  } finally {
    await handle.close();
  }
}

module.exports = {
  PUBLIC_KEY_LEN,
  loadXWing,
  fingerprint,
  encodePublicKey,
  parsePublicKey,
  isPublicKeyString,
  readRecipient,
  generateKeyPair,
  publicKeyFromSeed,
  sealPrivateKey,
  readPrivateKey,
  checkPrivateKeyFile
};
