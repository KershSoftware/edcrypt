'use strict';

// Key pairs for public-key (post-quantum) encryption, using ML-KEM-1024 (NIST FIPS 203):
// the key-establishment algorithm NSA's CNSA 2.0 suite specifies. ML-KEM comes from
// Node's built-in crypto module (OpenSSL).
//
//   private key : the 64-byte ML-KEM seed (d || z), stored in a `.key` file encrypted
//                 with a passphrase in the edcrypt v2 password format
//   public key  : the 1568-byte ML-KEM-1024 encapsulation key, stored in a `.pub` text
//                 file as  edcrypt-mlkem1024:<base64url(public key || first 4 bytes of SHA-512)>

const {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  encapsulate,
  decapsulate
} = require('crypto');
const fsp = require('fs/promises');
const v2 = require('./v2');
const { EdcryptError } = require('./errors');

const ALGORITHM = 'ml-kem-1024';
const PUBLIC_PREFIX = 'edcrypt-mlkem1024:';
const PUBLIC_KEY_LEN = 1568;
const CIPHERTEXT_LEN = 1568;
const SEED_LEN = 64;
const CHECKSUM_LEN = 4;
// Plaintext of a private key file: this marker followed by the seed.
const PRIVATE_MARKER = Buffer.from('edcrypt-mlkem1024-private-key\n', 'ascii');
const MAX_PRIVATE_KEY_FILE = 4096;

function sha512(data) {
  return createHash('sha512').update(data).digest();
}

function checksum(publicKey) {
  return sha512(publicKey).subarray(0, CHECKSUM_LEN);
}

// The first 256 bits of the public key's SHA-512, in groups of four hex digits.
function fingerprint(publicKey) {
  return sha512(publicKey).subarray(0, 32).toString('hex').match(/.{4}/g).join(' ');
}

// Importing applies FIPS 203's input check, which rejects encapsulation keys whose
// coefficients are out of range.
function publicKeyObject(publicKey, source = 'public key') {
  try {
    if(publicKey.length !== PUBLIC_KEY_LEN) {
      throw new Error('wrong length');
    }

    return createPublicKey({ key: publicKey, format: 'raw-public', asymmetricKeyType: ALGORITHM });
  } catch(err) {
    throw new EdcryptError(`${source} is not a valid ML-KEM-1024 public key`);
  }
}

function privateKeyObject(seed) {
  return createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: ALGORITHM });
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

  publicKeyObject(publicKey, source);

  return Buffer.from(publicKey);
}

function isPublicKeyString(value) {
  return typeof value === 'string' && value.trim().startsWith(PUBLIC_PREFIX);
}

// A recipient is a path to a .pub file, a public key string, or a raw public key.
async function readRecipient(recipient) {
  if(Buffer.isBuffer(recipient)) {
    publicKeyObject(recipient);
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

function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync(ALGORITHM);

  return {
    seed: privateKey.export({ format: 'raw-seed' }),
    publicKey: publicKey.export({ format: 'raw-public' })
  };
}

function publicKeyFromSeed(seed) {
  return createPublicKey(privateKeyObject(seed)).export({ format: 'raw-public' });
}

// Returns a fresh shared secret and the ciphertext that lets the private key's holder
// recover it.
function encapsulateTo(publicKey) {
  const { sharedKey, ciphertext } = encapsulate(publicKeyObject(publicKey));

  return { sharedSecret: sharedKey, ciphertext };
}

// ML-KEM never fails here: with the wrong key it returns an unrelated secret
// ("implicit rejection"), which the caller's authenticated decryption then rejects.
function decapsulateWith(privateKey, ciphertext) {
  return decapsulate(privateKey, ciphertext);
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
  CIPHERTEXT_LEN,
  fingerprint,
  encodePublicKey,
  parsePublicKey,
  isPublicKeyString,
  readRecipient,
  generateKeyPair,
  publicKeyFromSeed,
  privateKeyObject,
  encapsulateTo,
  decapsulateWith,
  sealPrivateKey,
  readPrivateKey,
  checkPrivateKeyFile
};
