'use strict';

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { encrypt, decrypt, keygen, EdcryptError } = require('../lib/edcrypt');
const keys = require('../lib/keys');
const v3 = require('../lib/v3');
const { CHUNK_LEN, TAG_LEN } = require('../lib/stream');

const FIXTURES = path.join(__dirname, 'fixtures');
const FIXTURE_PASSWORD = 'correct horse battery staple';
const FAST_KDF = { log2N: 10, r: 8, p: 1 };

let dir;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-pk-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

function at(name) {
  return path.join(dir, name);
}

function listDir() {
  return fs.readdirSync(dir).sort();
}

function copyFixture(name) {
  fs.copyFileSync(path.join(FIXTURES, name), at(name));
  return at(name);
}

function makeKey(name, passphrase = `${name} passphrase`) {
  return keygen({ name: at(name), passphrase, kdf: FAST_KDF });
}

// Encrypts `data` to the given key names, removes the plaintext, returns the .enc path.
async function sealedTo(data, names) {
  fs.writeFileSync(at('plain.bin'), data);
  const output = await encrypt({ file: at('plain.bin'), recipients: names.map(name => at(`${name}.pub`)) });
  fs.rmSync(at('plain.bin'));
  return output;
}

function openAs(file, name, passphrase = `${name} passphrase`) {
  return decrypt({ file, key: at(`${name}.key`), passphrase });
}

function assertRejectsWith(promise, pattern) {
  return assert.rejects(promise, err => err instanceof EdcryptError && pattern.test(err.message));
}

// DER encoding of a tag and its contents (definite length).
function der(tag, contents) {
  const n = contents.length;
  const length = n < 0x80 ? Buffer.from([n])
    : n < 0x100 ? Buffer.from([0x81, n])
    : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, contents]);
}

// A PKCS#8 ML-KEM-1024 private key holding the expanded decapsulation key, the form
// the NIST decapsulation vectors give.
function expandedPrivateKey(dk) {
  const algorithm = der(0x30, der(0x06, Buffer.from('608648016503040403', 'hex'))); // id-alg-ml-kem-1024
  const privateKey = der(0x04, der(0x04, dk));
  return crypto.createPrivateKey({
    key: der(0x30, Buffer.concat([der(0x02, Buffer.from([0])), algorithm, privateKey])),
    format: 'der',
    type: 'pkcs8'
  });
}

describe('ML-KEM-1024', () => {
  const vectors = require('./fixtures/ml-kem-1024-acvp-vectors.json');
  const hex = bytes => Buffer.from(bytes).toString('hex').toUpperCase();

  for(const vector of vectors.keyGen) {
    test(`derives the NIST ACVP key generation vector ${vector.tcId} public key from its seed`, () => {
      const seed = Buffer.from(vector.d + vector.z, 'hex');

      assert.equal(hex(keys.publicKeyFromSeed(seed)), vector.ek);
    });
  }

  for(const vector of vectors.decapsulation) {
    test(`matches NIST ACVP decapsulation vector ${vector.tcId} (${vector.reason})`, () => {
      const sharedSecret = keys.decapsulateWith(expandedPrivateKey(Buffer.from(vector.dk, 'hex')), Buffer.from(vector.c, 'hex'));

      assert.equal(hex(sharedSecret), vector.k);
    });
  }

  for(const vector of vectors.encapsulationKeyCheck) {
    test(`${vector.valid ? 'accepts' : 'rejects'} NIST ACVP encapsulation key check vector ${vector.tcId} (${vector.reason})`, async () => {
      const publicKey = Buffer.from(vector.ek, 'hex');
      const encoded = keys.encodePublicKey(publicKey);

      if(vector.valid) {
        assert.deepEqual(keys.parsePublicKey(encoded), publicKey);
        assert.deepEqual(await keys.readRecipient(publicKey), publicKey);
      } else {
        assert.throws(() => keys.parsePublicKey(encoded), /not a valid ML-KEM-1024 public key/);
        await assertRejectsWith(keys.readRecipient(publicKey), /not a valid ML-KEM-1024 public key/);
      }
    });
  }

  test('shares a secret between encapsulation and decapsulation', () => {
    const { seed, publicKey } = keys.generateKeyPair();
    const { sharedSecret, ciphertext } = keys.encapsulateTo(publicKey);

    assert.equal(seed.length, 64);
    assert.equal(publicKey.length, keys.PUBLIC_KEY_LEN);
    assert.equal(ciphertext.length, keys.CIPHERTEXT_LEN);
    assert.equal(sharedSecret.length, 32);
    assert.deepEqual(keys.decapsulateWith(keys.privateKeyObject(seed), ciphertext), sharedSecret);
    assert.notDeepEqual(keys.decapsulateWith(keys.privateKeyObject(keys.generateKeyPair().seed), ciphertext), sharedSecret);
  });

  test('rejects public keys of the wrong length', async () => {
    await assertRejectsWith(keys.readRecipient(Buffer.alloc(1216)), /not a valid ML-KEM-1024 public key/);
  });
});

describe('keygen', () => {
  test('writes a private key file and a public key file', async () => {
    const { privateKeyFile, publicKeyFile, fingerprint } = await makeKey('alice');

    assert.equal(privateKeyFile, at('alice.key'));
    assert.equal(publicKeyFile, at('alice.pub'));
    assert.deepEqual(listDir(), ['alice.key', 'alice.pub']);

    const pubText = fs.readFileSync(publicKeyFile, 'utf8');
    assert.match(pubText, new RegExp(`# fingerprint: ${fingerprint}`));
    assert.equal(keys.fingerprint(keys.parsePublicKey(pubText)), fingerprint);

    const seed = await keys.readPrivateKey(privateKeyFile, 'alice passphrase');
    assert.deepEqual(keys.publicKeyFromSeed(seed), keys.parsePublicKey(pubText));
  });

  test('protects the private key file', { skip: process.platform === 'win32' }, async () => {
    await makeKey('alice');

    assert.equal(fs.statSync(at('alice.key')).mode & 0o077, 0);
  });

  test('never overwrites existing key files', async () => {
    await makeKey('alice');
    const before = fs.readFileSync(at('alice.key'));

    await assertRejectsWith(makeKey('alice'), /already exists/);
    assert.deepEqual(fs.readFileSync(at('alice.key')), before);

    fs.writeFileSync(at('bob.pub'), 'existing');
    await assertRejectsWith(makeKey('bob'), /'.*bob\.pub' already exists/);
    assert.deepEqual(listDir(), ['alice.key', 'alice.pub', 'bob.pub']);
  });

  test('requires a passphrase', async () => {
    await assertRejectsWith(keygen({ name: at('alice'), passphrase: '' }), /Passphrase required/);
  });

  test('generates a different key every time', async () => {
    const a = await makeKey('a');
    const b = await makeKey('b');

    assert.notEqual(a.fingerprint, b.fingerprint);
  });
});

describe('public key files', () => {
  test('ignore comments and surrounding whitespace', async () => {
    await makeKey('alice');
    const line = fs.readFileSync(at('alice.pub'), 'utf8').split('\n').find(l => l.startsWith('edcrypt-'));

    assert.deepEqual(keys.parsePublicKey(`\n# a comment\n  ${line}  \r\n\n`), keys.parsePublicKey(line));
  });

  test('detect damage through the checksum', async () => {
    await makeKey('alice');
    const text = fs.readFileSync(at('alice.pub'), 'utf8');
    const line = text.split('\n').find(l => l.startsWith('edcrypt-'));
    const i = 'edcrypt-mlkem1024:'.length + 100;
    const damaged = line.slice(0, i) + (line[i] === 'A' ? 'B' : 'A') + line.slice(i + 1);

    assert.throws(() => keys.parsePublicKey(damaged), /checksum mismatch/);
    assert.throws(() => keys.parsePublicKey(line.slice(0, -10)), /checksum mismatch/);
  });

  test('reject anything else', () => {
    assert.throws(() => keys.parsePublicKey('hello'), /not an edcrypt public key/);
    assert.throws(() => keys.parsePublicKey('edcrypt-mlkem1024:abc\nedcrypt-mlkem1024:def'), /not an edcrypt public key/);
    assert.throws(() => keys.parsePublicKey('edcrypt-mlkem1024:not base64!'), /checksum mismatch/);
  });

  test('can be given as a string instead of a path', async () => {
    await makeKey('alice');
    const line = fs.readFileSync(at('alice.pub'), 'utf8').split('\n').find(l => l.startsWith('edcrypt-'));
    fs.writeFileSync(at('note.txt'), 'by string');

    const encrypted = await encrypt({ file: at('note.txt'), recipients: [line] });
    fs.rmSync(at('note.txt'));
    await openAs(encrypted, 'alice');

    assert.equal(fs.readFileSync(at('note.txt'), 'utf8'), 'by string');
  });
});

describe('v3 format', () => {
  beforeEach(async () => {
    await makeKey('alice');
    await makeKey('bob');
    await makeKey('carol');
  });

  for(const size of [0, 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN + 5]) {
    test(`round-trips ${size} bytes`, async () => {
      const data = crypto.randomBytes(size);
      const encrypted = await sealedTo(data, ['alice']);

      const chunks = Math.max(1, Math.ceil(size / CHUNK_LEN));
      assert.equal(fs.statSync(encrypted).size, v3.FIXED_LEN + v3.STANZA_LEN + v3.MAC_LEN + size + chunks * TAG_LEN);

      await openAs(encrypted, 'alice');
      assert.deepEqual(fs.readFileSync(at('plain.bin')), data);
    });
  }

  test('has the documented layout', () => {
    assert.equal(v3.FIXED_LEN, 9);
    assert.equal(v3.STANZA_LEN, 1568 + 48);
    assert.equal(v3.MAC_LEN, 64);
  });

  test('decrypts the committed v3 fixture (format stability)', async () => {
    const encrypted = copyFixture('v3-hello.txt.enc');
    copyFixture('v3-key.key');

    const output = await decrypt({ file: encrypted, key: at('v3-key.key'), passphrase: FIXTURE_PASSWORD });
    assert.deepEqual(fs.readFileSync(output), fs.readFileSync(path.join(FIXTURES, 'v3-hello.txt')));
  });

  test('can be decrypted by every recipient and nobody else', async () => {
    const encrypted = await sealedTo('for alice and bob', ['alice', 'bob']);

    for(const name of ['alice', 'bob']) {
      await openAs(encrypted, name);
      assert.equal(fs.readFileSync(at('plain.bin'), 'utf8'), 'for alice and bob');
      fs.rmSync(at('plain.bin'));
    }

    await assertRejectsWith(openAs(encrypted, 'carol'), /not encrypted to this key/);
    assert.equal(fs.existsSync(at('plain.bin')), false);
  });

  test('encrypts to a recipient listed twice only once', async () => {
    const encrypted = await encrypt({
      file: (fs.writeFileSync(at('note.txt'), 'x'), at('note.txt')),
      recipients: [at('alice.pub'), at('alice.pub')]
    });

    assert.equal(fs.readFileSync(encrypted)[v3.FIXED_LEN - 1], 1);
  });

  test('rejects a wrong passphrase without writing anything', async () => {
    const encrypted = await sealedTo('secret', ['alice']);
    fs.writeFileSync(at('plain.bin'), 'keep me');

    await assertRejectsWith(openAs(encrypted, 'alice', 'wrong'), /Wrong passphrase/);
    assert.equal(fs.readFileSync(at('plain.bin'), 'utf8'), 'keep me');
  });

  describe('detects tampering', () => {
    const stanza = v3.FIXED_LEN;
    const secondStanza = v3.FIXED_LEN + v3.STANZA_LEN;
    const mac = n => v3.FIXED_LEN + n * v3.STANZA_LEN;

    const cases = [
      ['a flipped KEM ciphertext byte', ['alice'], b => { b[stanza + 10] ^= 1; }, /not encrypted to this key/],
      ['a flipped last KEM ciphertext byte', ['alice'], b => { b[stanza + keys.CIPHERTEXT_LEN - 1] ^= 1; }, /not encrypted to this key/],
      ['a flipped wrapped file key byte', ['alice'], b => { b[stanza + keys.CIPHERTEXT_LEN + 5] ^= 1; }, /not encrypted to this key/],
      ['a flipped wrapped file key tag byte', ['alice'], b => { b[stanza + v3.STANZA_LEN - 1] ^= 1; }, /not encrypted to this key/],
      ['a flipped header MAC byte', ['alice'], b => { b[mac(1) + 3] ^= 1; }, /header is corrupted/],
      ["a change to another recipient's stanza", ['alice', 'bob'], b => { b[secondStanza + 5] ^= 1; }, /header is corrupted/],
      ['a removed recipient', ['alice', 'bob'], b => {
        b[v3.FIXED_LEN - 1] = 1;
        return Buffer.concat([b.subarray(0, secondStanza), b.subarray(secondStanza + v3.STANZA_LEN)]);
      }, /header is corrupted/],
      ['a recipient count of zero', ['alice'], b => { b[v3.FIXED_LEN - 1] = 0; }, /truncated or corrupted/],
      ['a recipient count larger than the header', ['alice'], b => { b[v3.FIXED_LEN - 1] = 200; }, /truncated or corrupted/],
      ['a flipped payload byte', ['alice'], b => { b[b.length - 20] ^= 1; }, /corrupted or has been tampered/],
      ['a truncated payload', ['alice'], b => b.subarray(0, b.length - 1), /corrupted or has been tampered/],
      ['a truncated header', ['alice'], b => b.subarray(0, mac(1) + 10), /truncated or corrupted/]
    ];

    for(const [name, recipients, mutate, pattern] of cases) {
      test(name, async () => {
        const encrypted = await sealedTo(crypto.randomBytes(1000), recipients);
        const bytes = fs.readFileSync(encrypted);
        fs.writeFileSync(encrypted, mutate(bytes) || bytes);

        await assertRejectsWith(openAs(encrypted, 'alice'), pattern);
        assert.equal(fs.existsSync(at('plain.bin')), false);
      });
    }
  });

  test('routes each format to the right method', async () => {
    const pk = await sealedTo('public-key file', ['alice']);
    fs.writeFileSync(at('pw.txt'), 'password file');
    const pw = await encrypt({ file: at('pw.txt'), password: 'pw', kdf: FAST_KDF });
    const old = copyFixture('legacy-hello.txt.enc');

    await assertRejectsWith(decrypt({ file: pk, password: 'pw' }), /encrypted to a public key; decrypt it with --key/);
    await assertRejectsWith(decrypt({ file: pk, password: 'pw', legacy: true }), /without --legacy/);
    await assertRejectsWith(openAs(pw, 'alice'), /encrypted with a password, not a public key/);
    await assertRejectsWith(openAs(old, 'alice'), /--legacy/);
  });

  test('rejects files that are not private keys as --key', async () => {
    const encrypted = await sealedTo('x', ['alice']);

    await assertRejectsWith(decrypt({ file: encrypted, key: at('alice.pub'), passphrase: 'x' }), /not an edcrypt private key/);

    fs.writeFileSync(at('other.txt'), 'an ordinary file');
    const ordinary = await encrypt({ file: at('other.txt'), password: 'pw', kdf: FAST_KDF });
    await assertRejectsWith(decrypt({ file: encrypted, key: ordinary, passphrase: 'pw' }), /not an edcrypt private key/);
  });

  test('rejects a large file given as the private key without reading it all', async () => {
    const encrypted = await sealedTo('x', ['alice']);
    fs.writeFileSync(at('big.key'), Buffer.concat([Buffer.from('edcrypt\x02'), Buffer.alloc(100000)]));

    await assertRejectsWith(decrypt({ file: encrypted, key: at('big.key'), passphrase: 'x' }), /not an edcrypt private key/);
  });

  test('reports a file cut off inside the signature as truncated', async () => {
    fs.writeFileSync(at('short.enc'), 'edcrypt');

    await assertRejectsWith(decrypt({ file: at('short.enc'), key: at('alice.key'), passphrase: 'x' }), /truncated/);
    await assertRejectsWith(decrypt({ file: at('short.enc'), password: 'x' }), /truncated/);
  });

  test('rejects mixing a password with public keys', async () => {
    fs.writeFileSync(at('note.txt'), 'x');

    await assertRejectsWith(encrypt({ file: at('note.txt'), password: 'pw', recipients: [at('alice.pub')] }), /password is not used/);
    await assertRejectsWith(encrypt({ file: at('note.txt'), legacy: true, recipients: [at('alice.pub')] }), /--legacy/);
    await assertRejectsWith(encrypt({ file: at('note.txt'), recipients: [at('missing.pub')] }), /not found/);
  });
});
