'use strict';

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const { encrypt, decrypt, upgrade, inspect, checkFile, removeTempFilesSync, EdcryptError } = require('../lib/edcrypt');
const { PREAMBLE_LEN, CHUNK_LEN, TAG_LEN, MAGIC } = require('../lib/v2');

const FIXTURES = path.join(__dirname, 'fixtures');
const FIXTURE_PASSWORD = 'correct horse battery staple';
// Cheap scrypt parameters so the suite runs quickly; the defaults are covered separately.
const FAST_KDF = { log2N: 10, r: 8, p: 1 };

let dir;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-test-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

function write(name, data) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, data);
  return file;
}

function copyFixture(name) {
  const file = path.join(dir, name);
  fs.copyFileSync(path.join(FIXTURES, name), file);
  return file;
}

function listDir() {
  return fs.readdirSync(dir).sort();
}

async function encryptFast(file, password = 'pw') {
  return encrypt({ file, password, kdf: FAST_KDF });
}

// Encrypts `data`, removes the plaintext, and returns the encrypted file's path.
async function sealed(data, password = 'pw') {
  const file = write('plain.bin', data);
  const output = await encryptFast(file, password);
  fs.rmSync(file);
  return output;
}

function assertRejectsWith(promise, pattern) {
  return assert.rejects(promise, err => err instanceof EdcryptError && pattern.test(err.message));
}

describe('v2 format', () => {
  const sizes = [0, 1, 1000, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 2 * CHUNK_LEN, 3 * CHUNK_LEN + 123];

  for(const size of sizes) {
    test(`round-trips ${size} bytes`, async () => {
      const data = crypto.randomBytes(size);
      const encrypted = await sealed(data);

      const chunks = Math.max(1, Math.ceil(size / CHUNK_LEN));
      assert.equal(fs.statSync(encrypted).size, PREAMBLE_LEN + size + chunks * TAG_LEN);

      const output = await decrypt({ file: encrypted, password: 'pw' });
      assert.equal(output, path.join(dir, 'plain.bin'));
      assert.deepEqual(fs.readFileSync(output), data);
      assert.deepEqual(listDir(), ['plain.bin', 'plain.bin.enc']);
    });
  }

  test('uses scrypt N=2^18, r=8, p=1 by default and writes the v2 header', async () => {
    const file = write('note.txt', 'default parameters');
    const encrypted = await encrypt({ file, password: 'pw' });
    const bytes = fs.readFileSync(encrypted);

    assert.deepEqual(bytes.subarray(0, 7), MAGIC);
    assert.deepEqual([...bytes.subarray(7, 11)], [2, 18, 8, 1]);

    fs.rmSync(file);
    await decrypt({ file: encrypted, password: 'pw' });
    assert.equal(fs.readFileSync(file, 'utf8'), 'default parameters');
  });

  test('decrypts the committed v2 fixture (format stability)', async () => {
    const encrypted = copyFixture('v2-hello.txt.enc');
    const output = await decrypt({ file: encrypted, password: FIXTURE_PASSWORD });

    assert.deepEqual(fs.readFileSync(output), fs.readFileSync(path.join(FIXTURES, 'v2-hello.txt')));
  });

  test('salts every encryption', async () => {
    const file = write('same.txt', 'same plaintext');
    const first = fs.readFileSync(await encryptFast(file));
    const second = fs.readFileSync(await encrypt({ file, password: 'pw', kdf: FAST_KDF, force: true }));

    assert.notDeepEqual(first, second);
  });

  test('normalizes Unicode passwords (NFKC)', async () => {
    const composed = 'caf\u00e9';
    const decomposed = 'cafe\u0301';
    const encrypted = await sealed('unicode', composed);

    await decrypt({ file: encrypted, password: decomposed });
    assert.equal(fs.readFileSync(path.join(dir, 'plain.bin'), 'utf8'), 'unicode');
  });

  test('rejects a wrong password without touching an existing file, even with force', async () => {
    const encrypted = await sealed('secret');
    const existing = write('plain.bin', 'keep me');

    await assertRejectsWith(decrypt({ file: encrypted, password: 'wrong', force: true }), /Wrong password/);
    assert.equal(fs.readFileSync(existing, 'utf8'), 'keep me');
    assert.deepEqual(listDir(), ['plain.bin', 'plain.bin.enc']);
  });

  describe('detects tampering', () => {
    const data = crypto.randomBytes(2 * CHUNK_LEN + 500);
    const sealedChunk = CHUNK_LEN + TAG_LEN;

    const cases = {
      'a flipped KDF parameter byte': b => { b[9] ^= 1; },
      'a flipped salt byte': b => { b[20] ^= 1; },
      'a flipped header MAC byte': b => { b[60] ^= 1; },
      'a flipped ciphertext byte': b => { b[PREAMBLE_LEN + 10] ^= 1; },
      'a flipped tag byte in the last chunk': b => { b[b.length - 1] ^= 1; }
    };

    for(const [name, mutate] of Object.entries(cases)) {
      test(name, async () => {
        const encrypted = await sealed(data);
        const bytes = fs.readFileSync(encrypted);
        mutate(bytes);
        fs.writeFileSync(encrypted, bytes);

        await assertRejectsWith(decrypt({ file: encrypted, password: 'pw' }), /corrupted|tampered/);
        assert.deepEqual(listDir(), ['plain.bin.enc']);
      });
    }

    const reshapes = {
      'a truncated last chunk': b => b.subarray(0, b.length - 1),
      'a dropped final chunk': b => b.subarray(0, PREAMBLE_LEN + 2 * sealedChunk),
      'a payload cut to only the header': b => b.subarray(0, PREAMBLE_LEN),
      'a truncated header': b => b.subarray(0, PREAMBLE_LEN - 1),
      'appended bytes': b => Buffer.concat([b, Buffer.from([0])]),
      'swapped chunks': b => Buffer.concat([
        b.subarray(0, PREAMBLE_LEN),
        b.subarray(PREAMBLE_LEN + sealedChunk, PREAMBLE_LEN + 2 * sealedChunk),
        b.subarray(PREAMBLE_LEN, PREAMBLE_LEN + sealedChunk),
        b.subarray(PREAMBLE_LEN + 2 * sealedChunk)
      ])
    };

    for(const [name, reshape] of Object.entries(reshapes)) {
      test(name, async () => {
        const encrypted = await sealed(data);
        fs.writeFileSync(encrypted, reshape(fs.readFileSync(encrypted)));

        await assertRejectsWith(decrypt({ file: encrypted, password: 'pw' }), /corrupted|tampered|truncated/);
        assert.deepEqual(listDir(), ['plain.bin.enc']);
      });
    }

    test('an unknown format version', async () => {
      const encrypted = await sealed(data);
      const bytes = fs.readFileSync(encrypted);
      bytes[7] = 9;
      fs.writeFileSync(encrypted, bytes);

      await assertRejectsWith(decrypt({ file: encrypted, password: 'pw' }), /version 9; a newer edcrypt/);
    });

    const badParams = {
      'N = 2^40': [40, 8, 1],
      '64 times the default work (N = 2^20, r = 8, p = 16)': [20, 8, 16],
      'N too large for r = 1 (rejected by scrypt itself)': [16, 1, 1]
    };

    for(const [name, params] of Object.entries(badParams)) {
      test(`scrypt parameters in the header: ${name}`, async () => {
        const encrypted = await sealed(data);
        const bytes = fs.readFileSync(encrypted);
        bytes.set(params, 8);
        fs.writeFileSync(encrypted, bytes);

        const started = Date.now();
        await assertRejectsWith(decrypt({ file: encrypted, password: 'pw' }), /scrypt parameters/);
        assert.ok(Date.now() - started < 1000, 'rejected before running scrypt');
      });
    }
  });

  test('refuses to decrypt a legacy file without --legacy', async () => {
    const encrypted = copyFixture('legacy-hello.txt.enc');

    await assertRejectsWith(decrypt({ file: encrypted, password: FIXTURE_PASSWORD }), /--legacy/);
    await assertRejectsWith(checkFile({ mode: 'd', file: encrypted }), /--legacy/);
    assert.deepEqual(listDir(), ['legacy-hello.txt.enc']);
  });
});

describe('legacy format (--legacy)', () => {
  for(const name of ['legacy-hello.txt', 'legacy-empty.txt', 'legacy-binary.bin']) {
    test(`decrypts ${name}.enc made by edcrypt 0.1.3`, async () => {
      const encrypted = copyFixture(`${name}.enc`);
      const output = await decrypt({ file: encrypted, password: FIXTURE_PASSWORD, legacy: true });

      assert.deepEqual(fs.readFileSync(output), fs.readFileSync(path.join(FIXTURES, name)));
    });
  }

  test('encrypts in exactly the 0.1.x format', async () => {
    const data = crypto.randomBytes(100000);
    const file = write('data.bin', data);
    const bytes = fs.readFileSync(await encrypt({ file, password: 'pässwörd', legacy: true }));

    // Independent re-implementation of the 0.1.x decryption.
    const key = crypto.createHash('sha256').update('pässwörd').digest();
    const decipher = crypto.createDecipheriv('aes256', key, bytes.subarray(0, 16));
    const gzipped = Buffer.concat([decipher.update(bytes.subarray(16)), decipher.final()]);

    assert.deepEqual(zlib.gunzipSync(gzipped), data);
  });

  test('round-trips', async () => {
    const file = write('note.txt', 'legacy round trip');
    const encrypted = await encrypt({ file, password: 'pw', legacy: true });
    fs.rmSync(file);

    await decrypt({ file: encrypted, password: 'pw', legacy: true });
    assert.equal(fs.readFileSync(file, 'utf8'), 'legacy round trip');
  });

  test('rejects a wrong password without touching an existing file, even with force', async () => {
    const encrypted = copyFixture('legacy-binary.bin.enc');
    const existing = write('legacy-binary.bin', 'keep me');

    await assertRejectsWith(decrypt({ file: encrypted, password: 'wrong', legacy: true, force: true }), /Wrong password/);
    assert.equal(fs.readFileSync(existing, 'utf8'), 'keep me');
    assert.deepEqual(listDir(), ['legacy-binary.bin', 'legacy-binary.bin.enc']);
  });

  test('refuses a v2 file', async () => {
    const encrypted = await sealed('new format');

    await assertRejectsWith(decrypt({ file: encrypted, password: 'pw', legacy: true }), /without --legacy/);
  });
});

describe('upgrade', () => {
  for(const name of ['legacy-hello.txt', 'legacy-empty.txt', 'legacy-binary.bin']) {
    test(`converts ${name}.enc to the current format in place`, async () => {
      const file = copyFixture(`${name}.enc`);

      assert.equal(await upgrade({ file, password: FIXTURE_PASSWORD, kdf: FAST_KDF }), 'upgraded');
      assert.deepEqual(listDir(), [`${name}.enc`]);
      assert.deepEqual(fs.readFileSync(file).subarray(0, 8), Buffer.from('edcrypt\x02', 'latin1'));

      await decrypt({ file, password: FIXTURE_PASSWORD });
      assert.deepEqual(fs.readFileSync(path.join(dir, name)), fs.readFileSync(path.join(FIXTURES, name)));
    });
  }

  test('leaves a file already in the current format untouched', async () => {
    const file = await sealed('already new');
    const before = fs.readFileSync(file);

    assert.equal(await upgrade({ file, password: 'pw' }), 'current');
    assert.deepEqual(fs.readFileSync(file), before);
  });

  test('leaves the file untouched on a wrong password', async () => {
    const file = copyFixture('legacy-binary.bin.enc');
    const before = fs.readFileSync(file);

    await assertRejectsWith(upgrade({ file, password: 'wrong', kdf: FAST_KDF }), /Wrong password/);
    assert.deepEqual(fs.readFileSync(file), before);
    assert.deepEqual(listDir(), ['legacy-binary.bin.enc']);
  });

  test('leaves a corrupted file untouched', async () => {
    const file = copyFixture('legacy-binary.bin.enc');
    const corrupted = fs.readFileSync(file).subarray(0, 5000);
    fs.writeFileSync(file, corrupted);

    await assertRejectsWith(upgrade({ file, password: FIXTURE_PASSWORD, kdf: FAST_KDF }), /corrupted/);
    assert.deepEqual(fs.readFileSync(file), corrupted);
    assert.deepEqual(listDir(), ['legacy-binary.bin.enc']);
  });

  test('keeps the original if the new file does not verify', async () => {
    const v2 = require('../lib/v2');
    const realDecryptor = v2.createDecryptor;
    // Simulate a bad write: the new file decrypts to something else.
    v2.createDecryptor = async (...args) => {
      const stage = await realDecryptor(...args);
      return async function* corrupt(source) {
        for await (const chunk of stage(source)) {
          yield Buffer.concat([chunk, Buffer.from('!')]);
        }
      };
    };

    const file = copyFixture('legacy-hello.txt.enc');
    const before = fs.readFileSync(file);

    try {
      await assertRejectsWith(upgrade({ file, password: FIXTURE_PASSWORD, kdf: FAST_KDF }), /Verification/);
    } finally {
      v2.createDecryptor = realDecryptor;
    }

    assert.deepEqual(fs.readFileSync(file), before);
    assert.deepEqual(listDir(), ['legacy-hello.txt.enc']);
  });

  test('upgrades the file a symlink points to, keeping the link', { skip: process.platform === 'win32' }, async () => {
    const real = copyFixture('legacy-hello.txt.enc');
    fs.mkdirSync(path.join(dir, 'links'));
    const link = path.join(dir, 'links', 'legacy-hello.txt.enc');
    fs.symlinkSync(real, link);

    assert.equal(await upgrade({ file: link, password: FIXTURE_PASSWORD, kdf: FAST_KDF }), 'upgraded');
    assert.ok(fs.lstatSync(link).isSymbolicLink());
    assert.deepEqual(fs.readFileSync(real).subarray(0, 7), MAGIC);
    assert.deepEqual(fs.readdirSync(path.join(dir, 'links')), ['legacy-hello.txt.enc']);
  });

  test('refuses a file with other hard links', async () => {
    const file = copyFixture('legacy-hello.txt.enc');
    fs.linkSync(file, path.join(dir, 'other-name.enc'));
    const before = fs.readFileSync(file);

    await assertRejectsWith(upgrade({ file, password: FIXTURE_PASSWORD, kdf: FAST_KDF }), /hard links/);
    assert.deepEqual(fs.readFileSync(file), before);
  });

  test('keeps the file permissions', { skip: process.platform === 'win32' }, async () => {
    const file = copyFixture('legacy-hello.txt.enc');
    fs.chmodSync(file, 0o640);

    await upgrade({ file, password: FIXTURE_PASSWORD, kdf: FAST_KDF });
    assert.equal(fs.statSync(file).mode & 0o777, 0o640);
  });
});

describe('file handling', () => {
  test('strips only the final .enc extension', async () => {
    const file = write('backup.encoded.txt', 'dots');
    const encrypted = await encryptFast(file);
    fs.rmSync(file);

    assert.equal(await decrypt({ file: encrypted, password: 'pw' }), file);
    assert.equal(fs.readFileSync(file, 'utf8'), 'dots');
  });

  test('handles file names close to the 255-byte limit', async () => {
    const name = `${'n'.repeat(240)}.txt`;
    const file = write(name, 'long name');
    const encrypted = await encryptFast(file);
    fs.rmSync(file);

    await decrypt({ file: encrypted, password: 'pw' });
    assert.equal(fs.readFileSync(file, 'utf8'), 'long name');
  });

  test('removeTempFilesSync removes the partial output of a decryption in progress', async () => {
    const encrypted = await sealed(crypto.randomBytes(48 * 1024 * 1024));
    const pending = decrypt({ file: encrypted, password: 'pw' });
    const failed = pending.then(() => false, () => true);

    let temp;
    const deadline = Date.now() + 10000;
    while(!(temp = fs.readdirSync(dir).find(name => name.endsWith('.tmp'))) && Date.now() < deadline) {
      await new Promise(resolve => setImmediate(resolve));
    }
    assert.ok(temp, 'saw the temporary file while decrypting');

    removeTempFilesSync();
    assert.equal(fs.existsSync(path.join(dir, temp)), false);
    assert.equal(await failed, true, 'the decryption fails instead of completing');
    assert.deepEqual(listDir(), ['plain.bin.enc']);
  });

  test('requires a .enc file to decrypt', async () => {
    const file = write('plain.txt', 'x');

    await assertRejectsWith(decrypt({ file, password: 'pw' }), /does not end in '\.enc'; give the output file/);
  });

  test('reports missing files and directories', async () => {
    await assertRejectsWith(encrypt({ file: path.join(dir, 'missing.txt'), password: 'pw' }), /not found/);
    await assertRejectsWith(encrypt({ file: dir, password: 'pw' }), /not a file/);
  });

  test('requires a password', async () => {
    const file = write('plain.txt', 'x');

    await assertRejectsWith(encrypt({ file, password: '' }), /Password required/);
    await assertRejectsWith(encrypt({ file }), /Password required/);
  });

  test('writes decrypted files readable only by the owner', { skip: process.platform === 'win32' }, async () => {
    const encrypted = await sealed('private');
    const output = await decrypt({ file: encrypted, password: 'pw' });

    assert.equal(fs.statSync(output).mode & 0o077, 0);
  });
});

function assertRejectsWithCode(promise, code) {
  return assert.rejects(promise, err => err instanceof EdcryptError && err.code === code);
}

describe('output files', () => {
  test('are never replaced unless force is set', async () => {
    const file = write('note.txt', 'new');
    write('note.txt.enc', 'existing encrypted');

    await assertRejectsWithCode(encryptFast(file), 'OUTPUT_EXISTS');
    assert.equal(fs.readFileSync(path.join(dir, 'note.txt.enc'), 'utf8'), 'existing encrypted');

    await encrypt({ file, password: 'pw', kdf: FAST_KDF, force: true });
    assert.notEqual(fs.readFileSync(path.join(dir, 'note.txt.enc'), 'utf8'), 'existing encrypted');

    write('note.txt', 'edited since');
    await assertRejectsWithCode(decrypt({ file: path.join(dir, 'note.txt.enc'), password: 'pw' }), 'OUTPUT_EXISTS');
    assert.equal(fs.readFileSync(file, 'utf8'), 'edited since');

    await decrypt({ file: path.join(dir, 'note.txt.enc'), password: 'pw', force: true });
    assert.equal(fs.readFileSync(file, 'utf8'), 'new');
    assert.deepEqual(listDir(), ['note.txt', 'note.txt.enc']);
  });

  test('can be named with output, for any input name', async () => {
    const file = write('report', 'any name');
    const encrypted = await encrypt({ file, password: 'pw', kdf: FAST_KDF, output: path.join(dir, 'sealed.bin') });
    assert.equal(encrypted, path.join(dir, 'sealed.bin'));

    const decrypted = await decrypt({ file: encrypted, password: 'pw', output: path.join(dir, 'opened.txt') });
    assert.equal(decrypted, path.join(dir, 'opened.txt'));
    assert.equal(fs.readFileSync(decrypted, 'utf8'), 'any name');
  });

  test('cannot be the input file', async () => {
    const file = write('note.txt', 'x');

    await assertRejectsWithCode(encrypt({ file, password: 'pw', output: file, force: true }), 'USAGE');
    assert.equal(fs.readFileSync(file, 'utf8'), 'x');
  });

  test('are checked by checkFile before any password is needed', async () => {
    const file = write('note.txt', 'x');
    assert.deepEqual(await checkFile({ mode: 'e', file }), { output: `${file}.enc` });

    write('note.txt.enc', 'x');
    await assertRejectsWithCode(checkFile({ mode: 'e', file }), 'OUTPUT_EXISTS');
    assert.deepEqual(await checkFile({ mode: 'e', file, force: true }), { output: `${file}.enc` });
  });
});

describe('error codes', () => {
  test('identify each kind of failure', async () => {
    const encrypted = await sealed('coded');

    await assertRejectsWithCode(decrypt({ file: encrypted, password: 'wrong' }), 'WRONG_PASSWORD');
    await assertRejectsWithCode(decrypt({ file: path.join(dir, 'missing.enc'), password: 'pw' }), 'NOT_FOUND');
    await assertRejectsWithCode(decrypt({ file: encrypted, password: 'pw', legacy: true }), 'WRONG_METHOD');
    await assertRejectsWithCode(decrypt({ file: encrypted, key: 'x.key', passphrase: 'pw' }), 'WRONG_METHOD');

    const bytes = fs.readFileSync(encrypted);
    bytes[bytes.length - 5] ^= 1;
    fs.writeFileSync(encrypted, bytes);
    await assertRejectsWithCode(decrypt({ file: encrypted, password: 'pw' }), 'CORRUPTED');

    bytes[MAGIC.length] = 9;
    fs.writeFileSync(encrypted, bytes);
    await assertRejectsWithCode(decrypt({ file: encrypted, password: 'pw' }), 'UNSUPPORTED_VERSION');
  });
});

describe('inspect', () => {
  test('describes password-encrypted files', async () => {
    const encrypted = await sealed('x');

    assert.deepEqual(await inspect(encrypted), { format: 'password', version: 2, kdf: FAST_KDF });
    assert.deepEqual(await inspect(copyFixture('v2-hello.txt.enc')), { format: 'password', version: 2, kdf: { log2N: 18, r: 8, p: 1 } });
  });

  test('describes files encrypted to public keys, and public key files', async () => {
    assert.deepEqual(await inspect(copyFixture('v3-hello.txt.enc')), { format: 'public-key', version: 3, recipients: 1 });

    const pub = copyFixture('v3-key.pub');
    const fingerprint = fs.readFileSync(pub, 'utf8').match(/# fingerprint: (.*)/)[1];
    assert.deepEqual(await inspect(pub), { format: 'public-key-file', fingerprint });
  });

  test('cannot recognize 0.1.x files, which look like random data', async () => {
    assert.deepEqual(await inspect(copyFixture('legacy-hello.txt.enc')), { format: 'unrecognized' });
    assert.deepEqual(await inspect(write('notes.txt', 'plain text')), { format: 'unrecognized' });
  });

  test('reports missing, truncated and unsupported files', async () => {
    await assertRejectsWithCode(inspect(path.join(dir, 'missing.enc')), 'NOT_FOUND');
    await assertRejectsWithCode(inspect(write('short.enc', 'edcrypt')), 'CORRUPTED');
    await assertRejectsWithCode(inspect(write('future.enc', Buffer.concat([MAGIC, Buffer.from([9]), Buffer.alloc(200)]))), 'UNSUPPORTED_VERSION');
  });
});
