'use strict';

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BIN = path.join(__dirname, '..', 'bin', 'edcrypt');
const FIXTURES = path.join(__dirname, 'fixtures');
const FIXTURE_PASSWORD = 'correct horse battery staple';

let dir;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-cli-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

function edcrypt(args, input = '') {
  return spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input, encoding: 'utf8' });
}

function write(name, data) {
  fs.writeFileSync(path.join(dir, name), data);
}

function read(name) {
  return fs.readFileSync(path.join(dir, name), 'utf8');
}

test('encrypts and decrypts with a password argument', () => {
  write('note.txt', 'hello');

  const enc = edcrypt(['e', 'note.txt', 'pw']);
  assert.equal(enc.status, 0, enc.stderr);
  assert.match(enc.stderr, /Encrypted 'note.txt' -> 'note.txt.enc'/);

  fs.rmSync(path.join(dir, 'note.txt'));
  const dec = edcrypt(['d', 'note.txt.enc', 'pw']);
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('note.txt'), 'hello');
});

test('reads the password from piped stdin', () => {
  write('note.txt', 'piped');

  assert.equal(edcrypt(['e', 'note.txt'], 'from stdin\n').status, 0);
  fs.rmSync(path.join(dir, 'note.txt'));

  const wrong = edcrypt(['d', 'note.txt.enc'], 'not it\n');
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /Wrong password/);

  assert.equal(edcrypt(['d', 'note.txt.enc'], 'from stdin\n').status, 0);
  assert.equal(read('note.txt'), 'piped');
});

test('accepts a password starting with "-" after "--"', () => {
  write('note.txt', 'dash');

  assert.equal(edcrypt(['e', 'note.txt', '--', '-pw']).status, 0);
  fs.rmSync(path.join(dir, 'note.txt'));
  assert.equal(edcrypt(['d', 'note.txt.enc', '--', '-pw']).status, 0);
  assert.equal(read('note.txt'), 'dash');
});

test('decrypts 0.1.x files only with --legacy', () => {
  fs.copyFileSync(path.join(FIXTURES, 'legacy-hello.txt.enc'), path.join(dir, 'legacy-hello.txt.enc'));

  const without = edcrypt(['d', 'legacy-hello.txt.enc', FIXTURE_PASSWORD]);
  assert.equal(without.status, 1);
  assert.match(without.stderr, /--legacy/);
  assert.equal(fs.existsSync(path.join(dir, 'legacy-hello.txt')), false);

  const withFlag = edcrypt(['d', 'legacy-hello.txt.enc', FIXTURE_PASSWORD, '--legacy']);
  assert.equal(withFlag.status, 0, withFlag.stderr);
  assert.equal(read('legacy-hello.txt'), fs.readFileSync(path.join(FIXTURES, 'legacy-hello.txt'), 'utf8'));
});

test('upgrades a batch of files, reporting each one', () => {
  for(const name of ['legacy-hello.txt.enc', 'legacy-empty.txt.enc']) {
    fs.copyFileSync(path.join(FIXTURES, name), path.join(dir, name));
  }
  write('garbage.enc', 'not an edcrypt file at all');

  const result = edcrypt(['upgrade', 'legacy-hello.txt.enc', 'garbage.enc', 'legacy-empty.txt.enc'], `${FIXTURE_PASSWORD}\n`);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Upgraded 'legacy-hello.txt.enc'/);
  assert.match(result.stderr, /'garbage.enc': Wrong password or the file is corrupted/);
  assert.match(result.stderr, /Upgraded 'legacy-empty.txt.enc'/);
  assert.match(result.stderr, /1 of 3 file\(s\) could not be upgraded/);
  assert.equal(read('garbage.enc'), 'not an edcrypt file at all');

  const again = edcrypt(['upgrade', 'legacy-hello.txt.enc'], `${FIXTURE_PASSWORD}\n`);
  assert.equal(again.status, 0);
  assert.match(again.stderr, /already in the current format/);

  const dec = edcrypt(['d', 'legacy-hello.txt.enc', FIXTURE_PASSWORD]);
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('legacy-hello.txt'), fs.readFileSync(path.join(FIXTURES, 'legacy-hello.txt'), 'utf8'));
});

test('upgrade checks every file before asking for a password', () => {
  const result = edcrypt(['upgrade', 'missing.enc']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /not found/);
});

test('warns when encrypting with --legacy', () => {
  write('note.txt', 'old format');

  const result = edcrypt(['e', 'note.txt', 'pw', '--legacy']);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /Warning: --legacy/);
});

test('checks the file before asking for a password', () => {
  const missing = edcrypt(['e', 'missing.txt']);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /not found/);
  assert.doesNotMatch(missing.stderr, /Password/);
});

test('rejects unknown options and stray arguments without encrypting', () => {
  write('note.txt', 'x');

  const typo = edcrypt(['e', 'note.txt', 'pw', '--legasy']);
  assert.equal(typo.status, 1);
  assert.match(typo.stderr, /Unknown option '--legasy'/);

  const extra = edcrypt(['e', 'note.txt', 'two', 'words']);
  assert.equal(extra.status, 1);
  assert.match(extra.stderr, /Unexpected argument 'words'/);

  assert.deepEqual(fs.readdirSync(dir), ['note.txt']);
});

test('rejects an invalid mode', () => {
  const result = edcrypt(['x', 'note.txt']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Mode 'x' invalid/);
});

test('prints help and version', () => {
  const help = edcrypt(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--legacy/);

  const version = edcrypt(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), require('../package.json').version);
});

test('keygen, encrypt to the public key, decrypt with the private key', () => {
  const gen = edcrypt(['keygen', 'alice', 'alice pass']);
  assert.equal(gen.status, 0, gen.stderr);
  assert.match(gen.stderr, /Fingerprint: ([0-9a-f]{4} ){7}[0-9a-f]{4}/);
  const fingerprint = gen.stderr.match(/Fingerprint: (.*)/)[1];

  write('note.txt', 'post-quantum');
  const enc = edcrypt(['e', 'note.txt', '--to', 'alice.pub']);
  assert.equal(enc.status, 0, enc.stderr);
  assert.match(enc.stderr, new RegExp(`${fingerprint}  alice\\.pub`));

  fs.rmSync(path.join(dir, 'note.txt'));
  const noKey = edcrypt(['d', 'note.txt.enc', 'whatever']);
  assert.equal(noKey.status, 1);
  assert.match(noKey.stderr, /decrypt it with --key/);

  const wrong = edcrypt(['d', 'note.txt.enc', '--key', 'alice.key'], 'nope\n');
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /Wrong passphrase for 'alice.key'/);

  const dec = edcrypt(['d', 'note.txt.enc', '--key', 'alice.key'], 'alice pass\n');
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('note.txt'), 'post-quantum');

  write('edcrypt-backup.pub', fs.readFileSync(path.join(dir, 'alice.pub')));
  write('other.txt', 'listed once');
  const listed = edcrypt(['e', 'other.txt', '--to', 'alice.pub', '--to', 'edcrypt-backup.pub']);
  assert.equal(listed.status, 0, listed.stderr);
  assert.equal(listed.stderr.split(fingerprint).length - 1, 1, 'a key given twice is listed once');
  assert.match(listed.stderr, new RegExp(`${fingerprint}  alice\\.pub`));

  const again = edcrypt(['keygen', 'alice', 'other']);
  assert.equal(again.status, 1);
  assert.match(again.stderr, /already exists/);
});

test('rejects mixing password and public-key options', () => {
  write('note.txt', 'x');
  write('alice.pub', 'not checked before the option error');

  const cases = [
    [['e', 'note.txt', 'pw', '--to', 'alice.pub'], /A password is not used with --to/],
    [['e', 'note.txt', '--to', 'alice.pub', '--legacy'], /--legacy cannot be combined with --to/],
    [['e', 'note.txt', '--key', 'alice.key'], /--key is for decrypting/],
    [['d', 'note.txt.enc', '--to', 'alice.pub'], /--to is for encrypting/],
    [['d', 'note.txt.enc', '--key', 'alice.key', '--legacy'], /--legacy cannot be combined with --key/],
    [['keygen', 'bob', 'pw', '--legacy'], /keygen does not take --legacy/],
    [['upgrade', 'note.txt.enc', '--key', 'alice.key'], /upgrade does not take --key/]
  ];

  for(const [args, pattern] of cases) {
    const result = edcrypt(args);
    assert.equal(result.status, 1, args.join(' '));
    assert.match(result.stderr, pattern);
  }

  assert.deepEqual(fs.readdirSync(dir).sort(), ['alice.pub', 'note.txt']);
});
