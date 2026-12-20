'use strict';

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { encrypt, decrypt, keygen, readPrivateKey, EdcryptError } = require('../lib/edcrypt');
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

// RFC 5903, section 8.2: a P-384 Diffie-Hellman exchange between private keys i and r.
const RFC5903 = {
  i: '099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194',
  gi: '04' +
    '667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA' +
    '9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C',
  gr: '04' +
    'E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571' +
    'DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C',
  girx: '11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746'
};

const hex = bytes => Buffer.from(bytes).toString('hex').toUpperCase();
const unhex = text => Buffer.from(text, 'hex');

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

function withPoint(publicKey, point) {
  return Buffer.concat([publicKey.subarray(0, keys.MLKEM_PUBLIC_KEY_LEN), point]);
}

describe('ML-KEM-1024 (the post-quantum half)', () => {
  const vectors = require('./fixtures/ml-kem-1024-acvp-vectors.json');

  for(const vector of vectors.keyGen) {
    test(`derives the NIST ACVP key generation vector ${vector.tcId} public key from its seed`, () => {
      const privateKey = Buffer.concat([unhex(vector.d + vector.z), unhex(RFC5903.i)]);

      assert.equal(hex(keys.publicKeyFromPrivate(privateKey).subarray(0, keys.MLKEM_PUBLIC_KEY_LEN)), vector.ek);
    });
  }

  for(const vector of vectors.decapsulation) {
    test(`matches NIST ACVP decapsulation vector ${vector.tcId} (${vector.reason})`, () => {
      const sharedSecret = crypto.decapsulate(expandedPrivateKey(unhex(vector.dk)), unhex(vector.c));

      assert.equal(hex(sharedSecret), vector.k);
    });
  }

  for(const vector of vectors.encapsulationKeyCheck) {
    test(`${vector.valid ? 'accepts' : 'rejects'} NIST ACVP encapsulation key check vector ${vector.tcId} (${vector.reason})`, async () => {
      const publicKey = Buffer.concat([unhex(vector.ek), unhex(RFC5903.gi)]);
      const encoded = keys.encodePublicKey(publicKey);

      if(vector.valid) {
        assert.deepEqual(keys.parsePublicKey(encoded), publicKey);
        assert.deepEqual(await keys.readRecipient(publicKey), publicKey);
      } else {
        assert.throws(() => keys.parsePublicKey(encoded), /not a valid edcrypt public key/);
        await assertRejectsWith(keys.readRecipient(publicKey), /not a valid edcrypt public key/);
      }
    });
  }
});

describe('ECDH on P-384 (the classical half)', () => {
  test('matches the RFC 5903 test vector', () => {
    const ecdh = crypto.createECDH('secp384r1');
    ecdh.setPrivateKey(unhex(RFC5903.i));

    assert.equal(hex(ecdh.getPublicKey(null, 'uncompressed')), RFC5903.gi);
    assert.equal(hex(ecdh.computeSecret(unhex(RFC5903.gr))), RFC5903.girx);

    const { publicKey } = keys.generateKeyPair();
    const privateKey = Buffer.concat([crypto.randomBytes(64), unhex(RFC5903.i)]);
    assert.equal(hex(keys.publicKeyFromPrivate(privateKey).subarray(keys.MLKEM_PUBLIC_KEY_LEN)), RFC5903.gi);
    assert.equal(publicKey.length, keys.PUBLIC_KEY_LEN);
  });

  test('rejects public keys whose point is not an uncompressed point on the curve', async () => {
    const { publicKey } = keys.generateKeyPair();
    const point = publicKey.subarray(keys.MLKEM_PUBLIC_KEY_LEN);
    const offCurve = Buffer.from(point);
    offCurve[96] ^= 1;
    const compressed = crypto.ECDH.convertKey(point, 'secp384r1', null, null, 'compressed');
    // OpenSSL's "hybrid" encoding of the same point, which Node accepts.
    const hybridEncoded = Buffer.concat([Buffer.from([0x06 | (point[96] & 1)]), point.subarray(1)]);

    for(const bad of [
      offCurve,
      Buffer.alloc(97),
      Buffer.concat([compressed, Buffer.alloc(48)]),
      Buffer.concat([Buffer.from([0]), point.subarray(1)]),
      hybridEncoded
    ]) {
      assert.throws(() => keys.parsePublicKey(keys.encodePublicKey(withPoint(publicKey, bad))), /not a valid edcrypt public key/);
      await assertRejectsWith(keys.readRecipient(withPoint(publicKey, bad)), /not a valid edcrypt public key/);
    }
  });

  test('stores private keys that start with zero bytes at full length', () => {
    let pair;
    for(let i = 0; i < 20000 && !pair; i++) {
      const candidate = keys.generateKeyPair();
      if(candidate.privateKey[keys.MLKEM_SEED_LEN] === 0) {
        pair = candidate;
      }
    }

    assert.ok(pair, 'no P-384 private key starting with a zero byte was generated');
    assert.equal(pair.privateKey.length, keys.PRIVATE_KEY_LEN);
    assert.deepEqual(keys.publicKeyFromPrivate(pair.privateKey), pair.publicKey);
  });
});

describe('hybrid key encapsulation', () => {
  test('shares a secret between encapsulation and decapsulation', () => {
    const { privateKey, publicKey } = keys.generateKeyPair();
    const { sharedSecret, ciphertext } = keys.encapsulateTo(publicKey);

    assert.equal(privateKey.length, 112);
    assert.equal(publicKey.length, 1665);
    assert.equal(ciphertext.length, 1665);
    assert.equal(sharedSecret.length, 32);
    assert.deepEqual(keys.decapsulateWith(keys.loadPrivateKey(privateKey), ciphertext), sharedSecret);
  });

  test('needs both halves of the private key', () => {
    const alice = keys.generateKeyPair();
    const bob = keys.generateKeyPair();
    const { sharedSecret, ciphertext } = keys.encapsulateTo(alice.publicKey);
    const mlkemOnly = Buffer.concat([alice.privateKey.subarray(0, 64), bob.privateKey.subarray(64)]);
    const p384Only = Buffer.concat([bob.privateKey.subarray(0, 64), alice.privateKey.subarray(64)]);

    for(const mixed of [mlkemOnly, p384Only]) {
      assert.notDeepEqual(keys.decapsulateWith(keys.loadPrivateKey(mixed), ciphertext), sharedSecret);
    }
  });

  test('rejects a ciphertext whose P-384 point is invalid', () => {
    const { privateKey, publicKey } = keys.generateKeyPair();
    const { ciphertext } = keys.encapsulateTo(publicKey);
    ciphertext[ciphertext.length - 1] ^= 1;

    assert.throws(() => keys.decapsulateWith(keys.loadPrivateKey(privateKey), ciphertext), /Invalid key encapsulation/);
  });

  test('rejects public keys of the wrong length', async () => {
    await assertRejectsWith(keys.readRecipient(Buffer.alloc(1568)), /not a valid edcrypt public key/);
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

    const privateKey = await keys.readPrivateKey(privateKeyFile, 'alice passphrase');
    assert.deepEqual(keys.publicKeyFromPrivate(privateKey), keys.parsePublicKey(pubText));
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
    const i = 'edcrypt-mlkem1024-p384:'.length + 100;
    const damaged = line.slice(0, i) + (line[i] === 'A' ? 'B' : 'A') + line.slice(i + 1);

    assert.throws(() => keys.parsePublicKey(damaged), /checksum mismatch/);
    assert.throws(() => keys.parsePublicKey(line.slice(0, -10)), /checksum mismatch/);
  });

  test('reject anything else', () => {
    assert.throws(() => keys.parsePublicKey('hello'), /not an edcrypt public key/);
    assert.throws(() => keys.parsePublicKey('edcrypt-mlkem1024-p384:abc\nedcrypt-mlkem1024-p384:def'), /not an edcrypt public key/);
    assert.throws(() => keys.parsePublicKey('edcrypt-mlkem1024-p384:not base64!'), /checksum mismatch/);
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
    assert.equal(v3.STANZA_LEN, 1568 + 97 + 48);
    assert.equal(v3.MAC_LEN, 64);
  });

  test('decrypts the committed v3 fixture (format stability)', async () => {
    const encrypted = copyFixture('v3-hello.txt.enc');
    copyFixture('v3-key.key');

    const output = await decrypt({ file: encrypted, key: at('v3-key.key'), passphrase: FIXTURE_PASSWORD });
    assert.deepEqual(fs.readFileSync(output), fs.readFileSync(path.join(FIXTURES, 'v3-hello.txt')));
  });

  // Decrypts the fixture using only the description in README.md and Node's primitives.
  test('matches the format documented in the README', async () => {
    const privateKey = await keys.readPrivateKey(path.join(FIXTURES, 'v3-key.key'), FIXTURE_PASSWORD);
    const file = fs.readFileSync(path.join(FIXTURES, 'v3-hello.txt.enc'));
    const hkdf = (ikm, info, length) => Buffer.from(crypto.hkdfSync('sha512', ikm, Buffer.alloc(0), info, length));
    const sha512 = data => crypto.createHash('sha512').update(data).digest();

    const mlkem = crypto.createPrivateKey({ key: privateKey.subarray(0, 64), format: 'raw-seed', asymmetricKeyType: 'ml-kem-1024' });
    const ecdh = crypto.createECDH('secp384r1');
    ecdh.setPrivateKey(privateKey.subarray(64, 112));
    const publicKey = Buffer.concat([
      crypto.createPublicKey(mlkem).export({ format: 'raw-public' }),
      ecdh.getPublicKey(null, 'uncompressed')
    ]);

    assert.equal(file.subarray(0, 7).toString('ascii'), 'edcrypt');
    assert.deepEqual([file[7], file[8]], [3, 1]);

    const stanza = file.subarray(9, 9 + 1713);
    const kemCiphertext = stanza.subarray(0, 1665);
    const sharedSecret = hkdf(
      Buffer.concat([crypto.decapsulate(mlkem, stanza.subarray(0, 1568)), ecdh.computeSecret(stanza.subarray(1568, 1665))]),
      Buffer.concat([Buffer.from('edcrypt ML-KEM-1024 + P-384'), sha512(Buffer.concat([kemCiphertext, publicKey]))]),
      32
    );

    const unwrap = crypto.createDecipheriv('aes-256-gcm', hkdf(sharedSecret, 'edcrypt v3 file key wrap', 32), Buffer.alloc(12));
    unwrap.setAuthTag(stanza.subarray(1665 + 32));
    const fileKey = Buffer.concat([unwrap.update(stanza.subarray(1665, 1665 + 32)), unwrap.final()]);

    const mac = crypto.createHmac('sha512', hkdf(fileKey, 'edcrypt v3 header mac', 64)).update(file.subarray(0, 9 + 1713)).digest();
    assert.deepEqual(file.subarray(9 + 1713, 73 + 1713), mac);

    const payload = file.subarray(73 + 1713);
    const nonce = Buffer.concat([Buffer.alloc(11), Buffer.from([1])]); // chunk 0, the last chunk
    const open = crypto.createDecipheriv('aes-256-gcm', hkdf(fileKey, 'edcrypt v3 payload key', 32), nonce);
    open.setAuthTag(payload.subarray(-16));
    const plaintext = Buffer.concat([open.update(payload.subarray(0, -16)), open.final()]);

    assert.deepEqual(plaintext, fs.readFileSync(path.join(FIXTURES, 'v3-hello.txt')));
  });

  test('cannot be decrypted with a key that has only one matching half', async () => {
    const encrypted = await sealedTo('needs both halves', ['alice']);
    const alice = await keys.readPrivateKey(at('alice.key'), 'alice passphrase');
    const bob = await keys.readPrivateKey(at('bob.key'), 'bob passphrase');

    for(const [name, mixed] of [
      ['mlkem-only', Buffer.concat([alice.subarray(0, 64), bob.subarray(64)])],
      ['p384-only', Buffer.concat([bob.subarray(0, 64), alice.subarray(64)])]
    ]) {
      fs.writeFileSync(at(`${name}.key`), await keys.sealPrivateKey(mixed, 'mixed', FAST_KDF));
      await assertRejectsWith(decrypt({ file: encrypted, key: at(`${name}.key`), passphrase: 'mixed' }), /not encrypted to this key/);
    }
    assert.equal(fs.existsSync(at('plain.bin')), false);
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

  test('decrypts several files with a private key read once', async () => {
    const first = await sealedTo('first', ['alice']);
    fs.renameSync(first, at('first.enc'));
    const second = await sealedTo('second', ['alice']);

    const privateKey = await readPrivateKey(at('alice.key'), 'alice passphrase');
    await decrypt({ file: at('first.enc'), privateKey, output: at('first.txt') });
    await decrypt({ file: second, privateKey });

    assert.equal(fs.readFileSync(at('first.txt'), 'utf8'), 'first');
    assert.equal(fs.readFileSync(at('plain.bin'), 'utf8'), 'second');
  });

  test('encrypts to a recipient listed twice only once', async () => {
    const encrypted = await encrypt({
      file: (fs.writeFileSync(at('note.txt'), 'x'), at('note.txt')),
      recipients: [at('alice.pub'), at('alice.pub')]
    });

    assert.equal(fs.readFileSync(encrypted)[v3.FIXED_LEN - 1], 1);
  });

  test('rejects a wrong passphrase without writing anything, even with force', async () => {
    const encrypted = await sealedTo('secret', ['alice']);
    fs.writeFileSync(at('plain.bin'), 'keep me');

    await assertRejectsWith(decrypt({ file: encrypted, key: at('alice.key'), passphrase: 'wrong', force: true }), /Wrong passphrase/);
    assert.equal(fs.readFileSync(at('plain.bin'), 'utf8'), 'keep me');
  });

  describe('detects tampering', () => {
    const stanza = v3.FIXED_LEN;
    const secondStanza = v3.FIXED_LEN + v3.STANZA_LEN;
    const mac = n => v3.FIXED_LEN + n * v3.STANZA_LEN;

    const cases = [
      ['a flipped ML-KEM ciphertext byte', ['alice'], b => { b[stanza + 10] ^= 1; }, /not encrypted to this key/],
      ['a flipped last ML-KEM ciphertext byte', ['alice'], b => { b[stanza + keys.MLKEM_CIPHERTEXT_LEN - 1] ^= 1; }, /not encrypted to this key/],
      ['a P-384 ephemeral key moved off the curve', ['alice'], b => { b[stanza + keys.CIPHERTEXT_LEN - 1] ^= 1; }, /not encrypted to this key/],
      ['a P-384 ephemeral key in another encoding', ['alice'], b => {
        const prefix = stanza + keys.MLKEM_CIPHERTEXT_LEN;
        b[prefix] = 0x06 | (b[prefix + 96] & 1);
      }, /not encrypted to this key/],
      ['a P-384 ephemeral key replaced by another valid point', ['alice'], b => {
        unhex(RFC5903.gr).copy(b, stanza + keys.MLKEM_CIPHERTEXT_LEN);
      }, /not encrypted to this key/],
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
