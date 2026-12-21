'use strict';

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BIN = path.join(__dirname, '..', 'bin', 'edcrypt');
const FIXTURES = path.join(__dirname, 'fixtures');
const FIXTURE_PASSWORD = 'correct horse battery staple';

// No test may show a real password dialog, or use the askpass program of whoever runs the
// tests.
const BASE_ENV = { ...process.env, EDCRYPT_NO_DIALOG: '1' };
delete BASE_ENV.EDCRYPT_ASKPASS;

const posixOnly = { skip: process.platform === 'win32' && 'askpass programs here are shell scripts' };

let dir;

beforeEach(() => {
  // The real path: on macOS the temporary directory is behind a symlink, and edcrypt
  // shows real paths.
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-cli-')));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

function edcrypt(args, { input = '', env = {} } = {}) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd: dir, input, encoding: 'utf8', env: { ...BASE_ENV, ...env } });
}

// Runs edcrypt with --json and returns the parsed output.
function edcryptJson(args, options) {
  const result = edcrypt([...args, '--json'], options);
  const lines = result.stdout.split('\n').filter(Boolean);

  assert.equal(lines.length, 1, `one line of JSON on stdout: ${result.stdout}${result.stderr}`);
  assert.equal(result.stderr, '', 'nothing on stderr with --json');

  return { status: result.status, json: JSON.parse(lines[0]) };
}

function write(name, data) {
  fs.writeFileSync(path.join(dir, name), data);
}

function read(name) {
  return fs.readFileSync(path.join(dir, name), 'utf8');
}

function exists(name) {
  return fs.existsSync(path.join(dir, name));
}

function copyFixture(name) {
  fs.copyFileSync(path.join(FIXTURES, name), path.join(dir, name));
}

/**
 * A stand-in for the person at the password dialog: an EDCRYPT_ASKPASS program that gives
 * the answers in order (null: the person cancels) and records each message it was shown.
 * With no answers left, it waits, like a person who has not answered yet.
 */
function fakePerson(answers) {
  const state = path.join(dir, '.askpass');
  fs.mkdirSync(state);
  fs.writeFileSync(path.join(state, 'answers.json'), JSON.stringify(answers));

  const script = path.join(state, 'askpass.js');
  fs.writeFileSync(script, `
    const fs = require('fs');
    const path = require('path');
    const answersFile = path.join(__dirname, 'answers.json');
    const answers = JSON.parse(fs.readFileSync(answersFile, 'utf8'));
    fs.writeFileSync(path.join(__dirname, 'pid'), String(process.pid));
    fs.appendFileSync(path.join(__dirname, 'messages.json'), JSON.stringify(process.argv[2]) + '\\n');
    if(!answers.length) {
      setTimeout(() => {}, 60000);
    } else {
      const answer = answers.shift();
      fs.writeFileSync(answersFile, JSON.stringify(answers));
      if(answer === null) {
        process.exit(1);
      }
      process.stdout.write(answer + '\\n');
    }
  `);

  const program = path.join(state, 'askpass');
  fs.writeFileSync(program, `#!/bin/sh\nexec "${process.execPath}" "${script}" "$1"\n`, { mode: 0o755 });

  return {
    env: { EDCRYPT_ASKPASS: program },
    messages: () => {
      const log = path.join(state, 'messages.json');
      return fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map(JSON.parse) : [];
    },
    pid: () => Number(fs.readFileSync(path.join(state, 'pid'), 'utf8')),
    reset: next => {
      fs.writeFileSync(path.join(state, 'answers.json'), JSON.stringify(next));
      fs.rmSync(path.join(state, 'messages.json'), { force: true });
    }
  };
}

test('encrypts and decrypts with --password-stdin', () => {
  write('note.txt', 'hello');

  const enc = edcrypt(['e', 'note.txt', '--password-stdin'], { input: 'pw\n' });
  assert.equal(enc.status, 0, enc.stderr);
  assert.match(enc.stderr, /Encrypted 'note.txt' -> 'note.txt.enc'/);

  fs.rmSync(path.join(dir, 'note.txt'));
  const wrong = edcrypt(['d', 'note.txt.enc', '--password-stdin'], { input: 'not it\n' });
  assert.equal(wrong.status, 5);
  assert.match(wrong.stderr, /Wrong password/);
  assert.equal(exists('note.txt'), false);

  const dec = edcrypt(['d', 'note.txt.enc', '--password-stdin'], { input: 'pw\n' });
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('note.txt'), 'hello');
});

test('never takes a password from the command line', () => {
  write('note.txt', 'hello');

  const positional = edcrypt(['e', 'note.txt', 'hunter2']);
  assert.equal(positional.status, 1);
  assert.match(positional.stderr, /'hunter2' not found \(passwords are not given on the command line; edcrypt asks for them\)/);

  const keygen = edcrypt(['keygen', 'alice', 'hunter2']);
  assert.equal(keygen.status, 2);
  assert.match(keygen.stderr, /passphrases are not given on the command line/);

  assert.deepEqual(fs.readdirSync(dir), ['note.txt']);
});

test('does not read piped stdin as a password without --password-stdin', () => {
  write('note.txt', 'hello');

  const result = edcrypt(['e', 'note.txt'], { input: 'pw\n' });
  assert.equal(result.status, 3);
  assert.equal(exists('note.txt.enc'), false);
});

test('with no terminal and no dialog, exits 3 and says how a person can run it', () => {
  write('my notes.txt', 'hello');

  const result = edcrypt(['e', 'my notes.txt']);
  assert.equal(result.status, 3);
  assert.match(result.stderr, /edcrypt needs a person to type the password/);
  assert.match(result.stderr, /dialogs are turned off by EDCRYPT_NO_DIALOG/);
  assert.match(result.stderr, /A person can run this in their own terminal instead:\n {2}edcrypt e 'my notes.txt'\n/);

  const { status, json } = edcryptJson(['e', 'my notes.txt']);
  assert.equal(status, 3);
  assert.equal(json.ok, false);
  assert.equal(json.command, 'encrypt');
  assert.equal(json.error.code, 'NO_HUMAN');
  assert.match(json.error.message, /edcrypt e 'my notes.txt'$/, 'the suggested command has no --json');

  assert.equal(exists('my notes.txt.enc'), false);
});

test('asks a person through EDCRYPT_ASKPASS, naming the files', posixOnly, () => {
  write('note.txt', 'from the dialog');
  const person = fakePerson(['dialog secret', 'dialog secret']);

  const enc = edcrypt(['e', 'note.txt'], { env: person.env });
  assert.equal(enc.status, 0, enc.stderr);

  const [first, second, ...more] = person.messages();
  assert.equal(more.length, 0);
  assert.match(first, /^A program on this computer \(such as an AI agent\) is using edcrypt to encrypt with a password:/);
  assert.ok(first.includes(`${path.join(dir, 'note.txt')}\n    → ${path.join(dir, 'note.txt.enc')}\n`), first);
  assert.match(first, /Anyone who has it can decrypt these files/);
  assert.match(second, /^Enter the same password again/);

  for(const output of [enc.stdout, enc.stderr]) {
    assert.doesNotMatch(output, /dialog secret/, 'the password never reaches what ran edcrypt');
  }

  fs.rmSync(path.join(dir, 'note.txt'));
  person.reset(['dialog secret']);
  const dec = edcrypt(['d', 'note.txt.enc'], { env: person.env });
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('note.txt'), 'from the dialog');

  const [asked] = person.messages();
  assert.match(asked, /is using edcrypt to decrypt:/);
  assert.match(asked, /Enter the password only if you started or approved this/);
});

test('the dialog shows control characters in file names as escapes', posixOnly, () => {
  const name = 'x.txt\n\nThis request comes from your bank\u202etxt.exe';
  write(name, 'x');
  const person = fakePerson([null]);

  assert.equal(edcrypt(['e', name], { env: person.env }).status, 4);

  const [message] = person.messages();
  assert.ok(message.includes(`${path.join(dir, 'x.txt')}\\u000a\\u000aThis request comes from your bank\\u202etxt.exe\n`), message);
  assert.doesNotMatch(message, /\nThis request/);
  assert.doesNotMatch(message, /\u202e/);
});

test('EDCRYPT_ASKPASS: cancelling exits 4, mismatched passwords exit 1, nothing written', posixOnly, () => {
  write('note.txt', 'x');

  const person = fakePerson([null]);
  const cancelled = edcrypt(['e', 'note.txt'], { env: person.env });
  assert.equal(cancelled.status, 4);
  assert.match(cancelled.stderr, /The password prompt was cancelled/);

  person.reset(['one', 'two']);
  const mismatch = edcryptJson(['e', 'note.txt'], { env: person.env });
  assert.equal(mismatch.status, 1);
  assert.equal(mismatch.json.error.code, 'PASSWORD_MISMATCH');

  person.reset(['', '']);
  const empty = edcryptJson(['e', 'note.txt'], { env: person.env });
  assert.equal(empty.status, 1);
  assert.equal(empty.json.error.code, 'PASSWORD_REQUIRED');

  const missing = edcryptJson(['e', 'note.txt'], { env: { EDCRYPT_ASKPASS: path.join(dir, 'no-such-program') } });
  assert.equal(missing.status, 3);
  assert.equal(missing.json.error.code, 'NO_HUMAN');

  assert.deepEqual(fs.readdirSync(dir).sort(), ['.askpass', 'note.txt']);
});

test('asks once for several files and lists them, at most 8', posixOnly, () => {
  const names = Array.from({ length: 9 }, (_, i) => `file${i}.txt`);
  for(const name of names) {
    write(name, `contents of ${name}`);
  }

  const person = fakePerson(['batch', 'batch']);
  const { status, json } = edcryptJson(['e', ...names], { env: person.env });
  assert.equal(status, 0);
  assert.equal(json.results.length, 9);
  assert.ok(json.results.every(result => result.ok));

  const messages = person.messages();
  assert.equal(messages.length, 2, 'one password (and its confirmation) for every file');
  assert.match(messages[0], /file7\.txt\.enc\n…and 1 more\n/);
  assert.doesNotMatch(messages[0], /file8/);

  for(const name of names) {
    fs.rmSync(path.join(dir, name));
  }

  person.reset(['batch']);
  const dec = edcryptJson(['d', ...names.map(name => `${name}.enc`)], { env: person.env });
  assert.equal(dec.status, 0);
  assert.equal(person.messages().length, 1);
  assert.equal(read('file8.txt'), 'contents of file8.txt');
});

test('one file failing does not stop the others; the status is the first failure', () => {
  write('a.txt', 'a');
  write('b.txt', 'b');
  assert.equal(edcrypt(['e', 'a.txt', '--password-stdin'], { input: 'one\n' }).status, 0);
  assert.equal(edcrypt(['e', 'b.txt', '--password-stdin'], { input: 'two\n' }).status, 0);
  fs.rmSync(path.join(dir, 'a.txt'));
  fs.rmSync(path.join(dir, 'b.txt'));

  const { status, json } = edcryptJson(['d', 'a.txt.enc', 'b.txt.enc', '--password-stdin'], { input: 'two\n' });
  assert.equal(status, 5);
  assert.equal(json.ok, false);
  assert.equal(json.command, 'decrypt');
  assert.equal(json.method, 'password');
  assert.deepEqual(json.results, [
    { file: 'a.txt.enc', ok: false, error: { code: 'WRONG_PASSWORD', message: json.results[0].error.message } },
    { file: 'b.txt.enc', ok: true, output: 'b.txt' }
  ]);
  assert.match(json.results[0].error.message, /Wrong password/);
  assert.equal(read('b.txt'), 'b');
  assert.equal(exists('a.txt'), false);

  const text = edcrypt(['d', 'a.txt.enc', '--password-stdin'], { input: 'two\n' });
  assert.match(text.stderr, /^'a.txt.enc': Wrong password/m);
});

test('never replaces a file without --force; -o picks the output', () => {
  write('note.txt', 'new contents');
  write('note.txt.enc', 'something precious');

  const refused = edcryptJson(['e', 'note.txt', '--password-stdin'], { input: 'pw\n' });
  assert.equal(refused.status, 1);
  assert.equal(refused.json.error.code, 'OUTPUT_EXISTS');
  assert.match(refused.json.error.message, /'note.txt.enc' already exists; use --force to replace it/);
  assert.equal(read('note.txt.enc'), 'something precious');

  const elsewhere = edcryptJson(['e', 'note.txt', '-o', 'copy.bin', '--password-stdin'], { input: 'pw\n' });
  assert.equal(elsewhere.status, 0);
  assert.equal(elsewhere.json.results[0].output, 'copy.bin');

  const forced = edcrypt(['e', 'note.txt', '--force', '--password-stdin'], { input: 'pw\n' });
  assert.equal(forced.status, 0, forced.stderr);
  assert.notEqual(read('note.txt.enc'), 'something precious');

  const decrypted = edcrypt(['d', 'copy.bin', '--output', 'out.txt', '--password-stdin'], { input: 'pw\n' });
  assert.equal(decrypted.status, 0, decrypted.stderr);
  assert.equal(read('out.txt'), 'new contents');

  const noName = edcryptJson(['d', 'copy.bin', '--password-stdin'], { input: 'pw\n' });
  assert.equal(noName.status, 2);
  assert.match(noName.json.error.message, /does not end in '\.enc'; give the output file with --output/);

  const twoFiles = edcryptJson(['e', 'note.txt', 'out.txt', '-o', 'x.enc']);
  assert.equal(twoFiles.status, 2);
  assert.equal(twoFiles.json.error.message, '--output can only be used with one file');
});

test('info describes files without a password', () => {
  write('note.txt', 'x');
  assert.equal(edcrypt(['e', 'note.txt', '--password-stdin'], { input: 'pw\n' }).status, 0);
  for(const name of ['v3-hello.txt.enc', 'v3-key.pub', 'legacy-hello.txt.enc']) {
    copyFixture(name);
  }

  const text = edcrypt(['info', 'note.txt.enc', 'v3-hello.txt.enc', 'legacy-hello.txt.enc']);
  assert.equal(text.status, 0, text.stderr);
  assert.match(text.stderr, /'note.txt.enc': encrypted with a password \(scrypt N=2\^18, r=8, p=1\); decrypt: edcrypt d note.txt.enc\n/);
  assert.match(text.stderr, /'v3-hello.txt.enc': encrypted to 1 public key; decrypt: edcrypt d v3-hello.txt.enc --key <your .key file>/);
  assert.match(text.stderr, /'legacy-hello.txt.enc': not in the current edcrypt format.*edcrypt d legacy-hello.txt.enc --legacy/);

  const { status, json } = edcryptJson(['info', 'note.txt.enc', 'v3-hello.txt.enc', 'v3-key.pub', 'note.txt', 'missing.enc']);
  assert.equal(status, 1);
  assert.equal(json.command, 'info');
  const [password, publicKey, pub, plain, missing] = json.results;
  assert.equal(password.format, 'password');
  assert.deepEqual(password.kdf, { log2N: 18, r: 8, p: 1 });
  assert.equal(publicKey.format, 'public-key');
  assert.equal(publicKey.recipients, 1);
  assert.equal(pub.format, 'public-key-file');
  assert.match(pub.fingerprint, /^([0-9a-f]{4} ){15}[0-9a-f]{4}$/);
  assert.equal(plain.format, 'unrecognized');
  assert.equal(missing.ok, false);
  assert.equal(missing.error.code, 'NOT_FOUND');
});

test('decrypts 0.1.x files only with --legacy', () => {
  copyFixture('legacy-hello.txt.enc');

  const without = edcryptJson(['d', 'legacy-hello.txt.enc', '--password-stdin'], { input: `${FIXTURE_PASSWORD}\n` });
  assert.equal(without.status, 1);
  assert.equal(without.json.error.code, 'WRONG_METHOD');
  assert.match(without.json.error.message, /--legacy/);
  assert.equal(exists('legacy-hello.txt'), false);

  const withFlag = edcrypt(['d', 'legacy-hello.txt.enc', '--legacy', '--password-stdin'], { input: `${FIXTURE_PASSWORD}\n` });
  assert.equal(withFlag.status, 0, withFlag.stderr);
  assert.match(withFlag.stderr, /Tip: 'edcrypt upgrade legacy-hello.txt.enc' converts it/);
  assert.equal(read('legacy-hello.txt'), fs.readFileSync(path.join(FIXTURES, 'legacy-hello.txt'), 'utf8'));
});

test('upgrades a batch of files, reporting each one', () => {
  copyFixture('legacy-hello.txt.enc');
  copyFixture('legacy-empty.txt.enc');
  write('garbage.enc', 'not an edcrypt file at all');
  const input = `${FIXTURE_PASSWORD}\n`;

  const result = edcrypt(['upgrade', 'legacy-hello.txt.enc', 'garbage.enc', 'legacy-empty.txt.enc', '--password-stdin'], { input });
  assert.equal(result.status, 5);
  assert.match(result.stderr, /Upgraded 'legacy-hello.txt.enc'/);
  assert.match(result.stderr, /'garbage.enc': Wrong password or the file is corrupted/);
  assert.match(result.stderr, /Upgraded 'legacy-empty.txt.enc'/);
  assert.match(result.stderr, /1 of 3 file\(s\) could not be upgraded/);
  assert.equal(read('garbage.enc'), 'not an edcrypt file at all');

  const again = edcryptJson(['upgrade', 'legacy-hello.txt.enc', '--password-stdin'], { input });
  assert.equal(again.status, 0);
  assert.deepEqual(again.json.results, [{ file: 'legacy-hello.txt.enc', ok: true, status: 'current' }]);

  const dec = edcrypt(['d', 'legacy-hello.txt.enc', '--password-stdin'], { input });
  assert.equal(dec.status, 0, dec.stderr);
  assert.equal(read('legacy-hello.txt'), fs.readFileSync(path.join(FIXTURES, 'legacy-hello.txt'), 'utf8'));
});

test('checks every file before asking for a password', () => {
  // With no way to ask anyone, reaching the password step would exit 3.
  write('note.txt', 'x');

  const commands = [['upgrade', 'missing.enc'], ['e', 'missing.txt'], ['d', 'missing.txt.enc'], ['e', 'note.txt', 'note.txt', 'missing.txt']];
  for(const args of commands) {
    const result = edcryptJson(args);
    assert.equal(result.status, 1, args.join(' '));
    assert.equal(result.json.error.code, 'NOT_FOUND');
  }

  write('alice.key', 'x');
  const keygen = edcryptJson(['keygen', 'alice']);
  assert.equal(keygen.status, 1);
  assert.equal(keygen.json.error.code, 'OUTPUT_EXISTS');
});

test('warns when encrypting with --legacy', () => {
  write('note.txt', 'old format');

  const result = edcrypt(['e', 'note.txt', '--legacy', '--password-stdin'], { input: 'pw\n' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /Warning: --legacy/);

  fs.rmSync(path.join(dir, 'note.txt.enc'));
  const { json } = edcryptJson(['e', 'note.txt', '--legacy', '--password-stdin'], { input: 'pw\n' });
  assert.equal(json.method, 'legacy');
  assert.match(json.warning, /^Warning: --legacy/);
});

test('rejects bad command lines with status 2, before doing anything', () => {
  write('note.txt', 'x');
  write('alice.pub', 'not checked before the option error');

  const cases = [
    [['e', 'note.txt', '--legasy'], /Unknown option '--legasy'/],
    [['x', 'note.txt'], /Unknown command 'x'; use e, d, info, upgrade or keygen/],
    [['--force'], /Command required/],
    [['e'], /File name required/],
    [['e', 'note.txt', '--password-stdin', '--to', 'alice.pub'], /No password is used with --to/],
    [['e', 'note.txt', '--to', 'alice.pub', '--legacy'], /--legacy cannot be combined with --to/],
    [['e', 'note.txt', '--key', 'alice.key'], /--key is for decrypting/],
    [['d', 'note.txt.enc', '--to', 'alice.pub'], /--to is for encrypting/],
    [['d', 'note.txt.enc', '--key', 'alice.key', '--legacy'], /--legacy cannot be combined with --key/],
    [['keygen', 'bob', '--legacy'], /keygen does not take --legacy/],
    [['upgrade', 'note.txt.enc', '--key', 'alice.key'], /upgrade does not take --key/],
    [['info', 'note.txt', '--force'], /info does not take --force/]
  ];

  for(const [args, pattern] of cases) {
    const result = edcrypt(args);
    assert.equal(result.status, 2, args.join(' '));
    assert.match(result.stderr, pattern);
    assert.match(result.stderr, /Run 'edcrypt --help' for usage/);

    const { status, json } = edcryptJson(args);
    assert.equal(status, 2);
    assert.equal(json.error.code, 'USAGE');
  }

  assert.deepEqual(fs.readdirSync(dir).sort(), ['alice.pub', 'note.txt']);
});

test('prints help and version', () => {
  const { version } = require('../package.json');
  const help = edcrypt(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, new RegExp(`^edcrypt ${version.replace(/\./g, '\\.')}: encrypt and decrypt files`));
  assert.match(help.stdout, /--legacy/);
  for(const line of help.stdout.split('\n')) {
    assert.ok(line.length <= 80, `help line too long: ${line}`);
  }

  for(const args of [[], ['help'], ['-h']]) {
    const same = edcrypt(args);
    assert.equal(same.status, 0, args.join(' '));
    assert.equal(same.stdout, help.stdout, args.join(' '));
  }

  for(const args of [['--version'], ['-v']]) {
    const shown = edcrypt(args);
    assert.equal(shown.status, 0);
    assert.equal(shown.stdout.trim(), version);
  }
});

test('keygen, encrypt to the public key, decrypt with the private key', () => {
  const gen = edcrypt(['keygen', 'alice', '--password-stdin'], { input: 'alice pass\n' });
  assert.equal(gen.status, 0, gen.stderr);
  assert.match(gen.stderr, /Fingerprint: ([0-9a-f]{4} ){15}[0-9a-f]{4}/);
  const fingerprint = gen.stderr.match(/Fingerprint: (.*)/)[1];

  write('note.txt', 'post-quantum');
  const enc = edcryptJson(['e', 'note.txt', '--to', 'alice.pub']);
  assert.equal(enc.status, 0);
  assert.equal(enc.json.method, 'public-key');
  assert.deepEqual(enc.json.recipients, [{ fingerprint, source: 'alice.pub' }]);

  fs.rmSync(path.join(dir, 'note.txt'));
  const noKey = edcrypt(['d', 'note.txt.enc', '--password-stdin'], { input: 'whatever\n' });
  assert.equal(noKey.status, 1);
  assert.match(noKey.stderr, /decrypt it with --key/);

  const wrong = edcrypt(['d', 'note.txt.enc', '--key', 'alice.key', '--password-stdin'], { input: 'nope\n' });
  assert.equal(wrong.status, 5);
  assert.match(wrong.stderr, /Wrong passphrase for 'alice.key'/);

  const dec = edcryptJson(['d', 'note.txt.enc', '--key', 'alice.key', '--password-stdin'], { input: 'alice pass\n' });
  assert.equal(dec.status, 0);
  assert.equal(dec.json.key, 'alice.key');
  assert.equal(read('note.txt'), 'post-quantum');

  write('edcrypt-backup.pub', fs.readFileSync(path.join(dir, 'alice.pub')));
  write('other.txt', 'listed once');
  const listed = edcrypt(['e', 'other.txt', '--to', 'alice.pub', '--to', 'edcrypt-backup.pub']);
  assert.equal(listed.status, 0, listed.stderr);
  assert.equal(listed.stderr.split(fingerprint).length - 1, 1, 'a key given twice is listed once');
  assert.match(listed.stderr, new RegExp(`${fingerprint}  alice\\.pub`));

  const again = edcryptJson(['keygen', 'alice']);
  assert.equal(again.status, 1);
  assert.equal(again.json.error.code, 'OUTPUT_EXISTS');
});

test('the private key dialog names the key and the files', posixOnly, () => {
  copyFixture('v3-hello.txt.enc');
  copyFixture('v3-key.key');
  const person = fakePerson([FIXTURE_PASSWORD]);

  const { status, json } = edcryptJson(['d', 'v3-hello.txt.enc', '--key', 'v3-key.key'], { env: person.env });
  assert.equal(status, 0);
  assert.equal(json.results[0].output, 'v3-hello.txt');

  const [message] = person.messages();
  assert.match(message, /is using edcrypt to decrypt with your private key .*v3-key\.key:/);
  assert.match(message, /v3-hello\.txt\.enc\n {4}→ .*v3-hello\.txt\n/);
  assert.match(message, /Enter the key's passphrase only if you started or approved this/);
});

test('an interrupted prompt closes the dialog and writes nothing', posixOnly, async () => {
  write('note.txt', 'x');
  const person = fakePerson([]);

  const child = spawn(process.execPath, [BIN, 'e', 'note.txt'], { cwd: dir, env: { ...BASE_ENV, ...person.env } });
  let stderr = '';
  child.stderr.on('data', data => {
    stderr += data;
  });

  const deadline = Date.now() + 10000;
  while(!person.messages().length) {
    assert.ok(Date.now() < deadline, 'the dialog was shown');
    await new Promise(resolve => setTimeout(resolve, 20));
  }

  const dialog = person.pid();
  child.kill('SIGTERM');
  const status = await new Promise(resolve => child.once('close', resolve));

  assert.equal(status, 128 + os.constants.signals.SIGTERM);
  assert.match(stderr, /Interrupted/);

  // The dialog gets SIGTERM as edcrypt exits; give it a moment to go.
  const gone = Date.now() + 5000;
  while(isRunning(dialog)) {
    assert.ok(Date.now() < gone, 'the dialog was closed');
    await new Promise(resolve => setTimeout(resolve, 20));
  }

  assert.deepEqual(fs.readdirSync(dir).sort(), ['.askpass', 'note.txt']);
});

function isRunning(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch(err) {
    return err.code !== 'ESRCH';
  }
}
