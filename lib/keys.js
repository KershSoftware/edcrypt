'use strict';

// Key pairs for public-key (post-quantum) encryption. Every key pair combines two
// key-establishment algorithms, and each file key is protected by a secret derived from
// both, so an attacker has to break both:
//
//   ML-KEM-1024 (NIST FIPS 203)  post-quantum; the algorithm NSA's CNSA 2.0 specifies
//   ECDH on P-384                classical; the curve NSA's CNSA 1.0 specifies
//
// A quantum computer would break P-384 but not ML-KEM, and P-384 stands should a flaw be
// found in the much newer ML-KEM. Both come from Node's built-in crypto module (OpenSSL).
//
//   private key : the 64-byte ML-KEM seed (d || z) and the 48-byte P-384 private key,
//                 stored in a `.key` file encrypted with a passphrase in the edcrypt v2
//                 password format
//   public key  : the 1568-byte ML-KEM-1024 encapsulation key and the 97-byte uncompressed
//                 P-384 public point, stored in a `.pub` text file as
//                   edcrypt-mlkem1024-p384:<base64url(public key || first 4 bytes of SHA-512)>
//
// The byte layouts and the key combiner are documented in README.md under "File formats".

const {
  ECDH,
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  encapsulate,
  decapsulate,
  hkdfSync
} = require('crypto');
const fsp = require('fs/promises');
const v2 = require('./v2');
const { EdcryptError } = require('./errors');

const MLKEM = 'ml-kem-1024';
const CURVE = 'secp384r1'; // P-384
const MLKEM_PUBLIC_KEY_LEN = 1568;
const MLKEM_CIPHERTEXT_LEN = 1568;
const MLKEM_SEED_LEN = 64;
const EC_POINT_LEN = 97; // 0x04 || x || y
const EC_PRIVATE_KEY_LEN = 48;

const PUBLIC_KEY_LEN = MLKEM_PUBLIC_KEY_LEN + EC_POINT_LEN; // 1665
const CIPHERTEXT_LEN = MLKEM_CIPHERTEXT_LEN + EC_POINT_LEN; // 1665
const PRIVATE_KEY_LEN = MLKEM_SEED_LEN + EC_PRIVATE_KEY_LEN; // 112
const SHARED_SECRET_LEN = 32;

const PUBLIC_PREFIX = 'edcrypt-mlkem1024-p384:';
const CHECKSUM_LEN = 4;
// Plaintext of a private key file: this marker followed by the private key.
const PRIVATE_MARKER = Buffer.from('edcrypt-mlkem1024-p384-private-key\n', 'ascii');
const MAX_PRIVATE_KEY_FILE = 4096;
const COMBINER_LABEL = Buffer.from('edcrypt ML-KEM-1024 + P-384', 'ascii');

function sha512(...parts) {
  const hash = createHash('sha512');
  parts.forEach(part => hash.update(part));
  return hash.digest();
}

function checksum(publicKey) {
  return sha512(publicKey).subarray(0, CHECKSUM_LEN);
}

// The first 256 bits of the public key's SHA-512, in groups of four hex digits.
function fingerprint(publicKey) {
  return sha512(publicKey).subarray(0, 32).toString('hex').match(/.{4}/g).join(' ');
}

// Node returns a P-384 private key without its leading zero bytes; store all 48.
function padStart(bytes, length) {
  return Buffer.concat([Buffer.alloc(length - bytes.length), bytes]);
}

// An uncompressed point on P-384. Decoding the point checks that it lies on the curve,
// and P-384 has no small subgroups.
function isValidPoint(point) {
  if(point.length !== EC_POINT_LEN || point[0] !== 0x04) {
    return false;
  }

  try {
    ECDH.convertKey(point, CURVE, null, null, 'uncompressed');
    return true;
  } catch(err) {
    return false;
  }
}

// Checks both halves of a public key. Importing the ML-KEM half applies FIPS 203's
// encapsulation key check, which rejects keys whose coefficients are out of range.
function publicKeyParts(publicKey, source = 'public key') {
  try {
    if(publicKey.length !== PUBLIC_KEY_LEN) {
      throw new Error('wrong length');
    }

    const point = publicKey.subarray(MLKEM_PUBLIC_KEY_LEN);
    if(!isValidPoint(point)) {
      throw new Error('not a point on P-384');
    }

    const mlkem = createPublicKey({
      key: publicKey.subarray(0, MLKEM_PUBLIC_KEY_LEN),
      format: 'raw-public',
      asymmetricKeyType: MLKEM
    });

    return { mlkem, point };
  } catch(err) {
    throw new EdcryptError(`${source} is not a valid edcrypt public key`, 'INVALID_KEY');
  }
}

function encodePublicKey(publicKey) {
  return PUBLIC_PREFIX + Buffer.concat([publicKey, checksum(publicKey)]).toString('base64url');
}

// Parses the contents of a .pub file (or a bare key string). Blank lines and lines
// starting with '#' are ignored.
function parsePublicKey(text, source = 'public key') {
  const lines = text.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));

  if(lines.length !== 1 || !lines[0].startsWith(PUBLIC_PREFIX)) {
    throw new EdcryptError(`${source} is not an edcrypt public key`, 'INVALID_KEY');
  }

  const encoded = lines[0].slice(PUBLIC_PREFIX.length);
  const bytes = /^[A-Za-z0-9_-]+$/.test(encoded) ? Buffer.from(encoded, 'base64url') : Buffer.alloc(0);
  const publicKey = bytes.subarray(0, PUBLIC_KEY_LEN);

  if(bytes.length !== PUBLIC_KEY_LEN + CHECKSUM_LEN || !checksum(publicKey).equals(bytes.subarray(PUBLIC_KEY_LEN))) {
    throw new EdcryptError(`${source} is damaged (checksum mismatch); copy the public key again`, 'INVALID_KEY');
  }

  publicKeyParts(publicKey, source);

  return Buffer.from(publicKey);
}

function isPublicKeyString(value) {
  return typeof value === 'string' && value.trim().startsWith(PUBLIC_PREFIX);
}

// A recipient is a path to a .pub file, a public key string, or a raw public key.
async function readRecipient(recipient) {
  if(Buffer.isBuffer(recipient)) {
    publicKeyParts(recipient);
    return recipient;
  }

  if(isPublicKeyString(recipient)) {
    return parsePublicKey(recipient);
  }

  let text;
  try {
    text = await fsp.readFile(recipient, 'utf8');
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Public key file '${recipient}' not found`, 'NOT_FOUND') : err;
  }

  return parsePublicKey(text, `'${recipient}'`);
}

// Returns { privateKey, publicKey } as raw bytes.
function generateKeyPair() {
  const mlkem = generateKeyPairSync(MLKEM);
  const ecdh = createECDH(CURVE);
  ecdh.generateKeys();

  return {
    privateKey: Buffer.concat([
      mlkem.privateKey.export({ format: 'raw-seed' }),
      padStart(ecdh.getPrivateKey(), EC_PRIVATE_KEY_LEN)
    ]),
    publicKey: Buffer.concat([
      mlkem.publicKey.export({ format: 'raw-public' }),
      ecdh.getPublicKey(null, 'uncompressed')
    ])
  };
}

// Turns raw private key bytes into what decapsulateWith needs, including the public key.
function loadPrivateKey(privateKey) {
  if(privateKey.length !== PRIVATE_KEY_LEN) {
    throw new EdcryptError('Invalid private key', 'INVALID_KEY');
  }

  const mlkem = createPrivateKey({
    key: privateKey.subarray(0, MLKEM_SEED_LEN),
    format: 'raw-seed',
    asymmetricKeyType: MLKEM
  });
  const ecdh = createECDH(CURVE);
  try {
    ecdh.setPrivateKey(privateKey.subarray(MLKEM_SEED_LEN));
  } catch(err) {
    throw new EdcryptError('Invalid private key', 'INVALID_KEY');
  }

  const publicKey = Buffer.concat([
    createPublicKey(mlkem).export({ format: 'raw-public' }),
    ecdh.getPublicKey(null, 'uncompressed')
  ]);

  return { mlkem, ecdh, publicKey };
}

function publicKeyFromPrivate(privateKey) {
  return loadPrivateKey(privateKey).publicKey;
}

// The key combiner: one secret from both shared secrets, bound to both ciphertexts and both
// public keys, so that it stays secret as long as either algorithm holds. This is the
// hybrid form of NIST SP 800-56C (shared secret Z || T, two-step KDF with HMAC-SHA-512).
function combine(mlkemSecret, ecdhSecret, ciphertext, publicKey) {
  const info = Buffer.concat([COMBINER_LABEL, sha512(ciphertext, publicKey)]);

  return Buffer.from(hkdfSync('sha512', Buffer.concat([mlkemSecret, ecdhSecret]), Buffer.alloc(0), info, SHARED_SECRET_LEN));
}

// Returns a fresh 32-byte shared secret and the ciphertext that lets the private key's
// holder recover it.
function encapsulateTo(publicKey) {
  const { mlkem, point } = publicKeyParts(publicKey);
  const { sharedKey, ciphertext: mlkemCiphertext } = encapsulate(mlkem);

  const ephemeral = createECDH(CURVE);
  ephemeral.generateKeys();
  const ecdhSecret = ephemeral.computeSecret(point);

  const ciphertext = Buffer.concat([mlkemCiphertext, ephemeral.getPublicKey(null, 'uncompressed')]);

  return { sharedSecret: combine(sharedKey, ecdhSecret, ciphertext, publicKey), ciphertext };
}

// Takes a key from loadPrivateKey. With the wrong key, ML-KEM returns an unrelated secret
// ("implicit rejection") rather than failing, so the result is a secret that the caller's
// authenticated decryption then rejects. Throws if the ciphertext is malformed.
function decapsulateWith(privateKey, ciphertext) {
  const point = ciphertext.subarray(MLKEM_CIPHERTEXT_LEN);

  if(ciphertext.length !== CIPHERTEXT_LEN || !isValidPoint(point)) {
    throw new EdcryptError('Invalid key encapsulation', 'CORRUPTED');
  }

  const mlkemSecret = decapsulate(privateKey.mlkem, ciphertext.subarray(0, MLKEM_CIPHERTEXT_LEN));
  const ecdhSecret = privateKey.ecdh.computeSecret(point);

  return combine(mlkemSecret, ecdhSecret, ciphertext, privateKey.publicKey);
}

function sealPrivateKey(privateKey, passphrase, kdf) {
  return v2.encryptBuffer(passphrase, Buffer.concat([PRIVATE_MARKER, privateKey]), kdf);
}

// Returns the raw private key bytes.
async function readPrivateKey(file, passphrase) {
  let data;
  try {
    // Private key files are a few hundred bytes; don't read a large file given by mistake.
    if((await fsp.stat(file)).size > MAX_PRIVATE_KEY_FILE) {
      throw new EdcryptError(`'${file}' is not an edcrypt private key file`, 'INVALID_KEY');
    }

    data = await fsp.readFile(file);
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Private key file '${file}' not found`, 'NOT_FOUND') : err;
  }

  if(!v2.hasMagic(data)) {
    throw new EdcryptError(`'${file}' is not an edcrypt private key file`, 'INVALID_KEY');
  }

  let plain;
  try {
    plain = await v2.decryptBuffer(passphrase, data);
  } catch(err) {
    if(err instanceof EdcryptError && /Wrong password/.test(err.message)) {
      throw new EdcryptError(`Wrong passphrase for '${file}'`, 'WRONG_PASSWORD');
    }
    throw err;
  }

  const marker = plain.subarray(0, PRIVATE_MARKER.length);
  if(plain.length !== PRIVATE_MARKER.length + PRIVATE_KEY_LEN || !marker.equals(PRIVATE_MARKER)) {
    throw new EdcryptError(`'${file}' is not an edcrypt private key file`, 'INVALID_KEY');
  }

  return plain.subarray(PRIVATE_MARKER.length);
}

// Checks that `file` looks like a private key file, without needing its passphrase.
async function checkPrivateKeyFile(file) {
  let handle;
  try {
    handle = await fsp.open(file, 'r');
  } catch(err) {
    throw err.code === 'ENOENT' ? new EdcryptError(`Private key file '${file}' not found`, 'NOT_FOUND') : err;
  }

  try {
    const start = Buffer.alloc(v2.MAGIC.length + 1);
    const { bytesRead } = await handle.read(start, 0, start.length, 0);

    if(bytesRead < start.length || !v2.hasMagic(start) || start[v2.MAGIC.length] !== v2.VERSION) {
      throw new EdcryptError(`'${file}' is not an edcrypt private key file`, 'INVALID_KEY');
    }
  } finally {
    await handle.close();
  }
}

module.exports = {
  MLKEM_PUBLIC_KEY_LEN,
  MLKEM_CIPHERTEXT_LEN,
  MLKEM_SEED_LEN,
  EC_POINT_LEN,
  EC_PRIVATE_KEY_LEN,
  PUBLIC_KEY_LEN,
  CIPHERTEXT_LEN,
  PRIVATE_KEY_LEN,
  fingerprint,
  encodePublicKey,
  parsePublicKey,
  isPublicKeyString,
  readRecipient,
  generateKeyPair,
  loadPrivateKey,
  publicKeyFromPrivate,
  encapsulateTo,
  decapsulateWith,
  sealPrivateKey,
  readPrivateKey,
  checkPrivateKeyFile
};
