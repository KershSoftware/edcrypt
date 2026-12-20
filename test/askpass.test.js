'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { askHuman, dialogCommands, TIMEOUT_SECONDS } = require('../lib/askpass');

const posixOnly = { skip: process.platform === 'win32' && 'uses shell scripts' };
const ask = { message: 'Decrypt?', button: 'Decrypt', fallback: 'Run it yourself.' };

test('macOS: the message is passed to osascript as an argument, not put in the script', () => {
  const message = 'file "x" & do shell script "touch /tmp/pwned" & "\nsecond line';
  const [dialog, ...others] = dialogCommands({ message, button: 'Decrypt' }, 'darwin', {});

  assert.equal(others.length, 0);
  assert.equal(dialog.command, 'osascript');
  assert.deepEqual(dialog.args.slice(-2), [message, 'Decrypt']);

  const script = dialog.args.slice(0, -2);
  for(let i = 0; i < script.length; i += 2) {
    assert.equal(script[i], '-e');
    assert.doesNotMatch(script[i + 1], /pwned|Decrypt/);
  }

  assert.match(script.join(' '), /with hidden answer/);
  assert.match(script.join(' '), new RegExp(`giving up after ${TIMEOUT_SECONDS}`));
});

test('macOS: Cancel (AppleScript error -128) is a cancel; other failures are not', () => {
  const [{ classify }] = dialogCommands({ message: 'm', button: 'b' }, 'darwin', {});

  assert.deepEqual(classify(0, ''), { status: 'ok' });
  assert.deepEqual(classify(1, '0:120: execution error: User canceled. (-128)\n'), { status: 'cancelled' });
  assert.deepEqual(classify(1, 'No user interaction allowed. (-1713)\n'),
    { status: 'unavailable', detail: 'No user interaction allowed. (-1713)' });
});

test('Linux: zenity then kdialog, only with a display', () => {
  assert.deepEqual(dialogCommands({ message: 'm', button: 'b' }, 'linux', {}), []);
  assert.deepEqual(dialogCommands({ message: 'm', button: 'b' }, 'win32', { DISPLAY: ':0' }), []);

  const commands = dialogCommands({ message: '<b>a & b</b>', button: 'Go' }, 'linux', { WAYLAND_DISPLAY: 'wayland-0' });
  assert.deepEqual(commands.map(({ command }) => command), ['zenity', 'kdialog']);

  const [zenity, kdialog] = commands;
  assert.ok(zenity.args.includes('--hide-text'));
  assert.ok(zenity.args.includes('--text=&lt;b&gt;a &amp; b&lt;/b&gt;'), 'zenity markup is escaped');
  assert.ok(zenity.args.includes('--ok-label=Go'));
  assert.deepEqual(zenity.classify(5, ''), { status: 'cancelled' }, 'timed out');
  assert.deepEqual(zenity.classify(1, ''), { status: 'cancelled' });
  assert.equal(zenity.classify(255, 'cannot open display').status, 'unavailable');

  assert.deepEqual(kdialog.args, ['--title', 'edcrypt', '--password', '<b>a & b</b>']);
});

test('no dialog: NO_HUMAN, with the reason and what to do instead', async () => {
  await assert.rejects(askHuman(ask, 'linux', {}), err => {
    assert.equal(err.code, 'NO_HUMAN');
    assert.match(err.message, /could not show a password dialog \(no graphical display\)\. Run it yourself\.$/);
    return true;
  });

  await assert.rejects(askHuman(ask, 'win32', {}), /no built-in dialog on Windows; set EDCRYPT_ASKPASS/);
  await assert.rejects(askHuman(ask, 'darwin', { EDCRYPT_NO_DIALOG: '1' }), /dialogs are turned off by EDCRYPT_NO_DIALOG/);

  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-path-'));
  try {
    await assert.rejects(askHuman(ask, 'linux', { DISPLAY: ':0', PATH: empty }),
      { code: 'NO_HUMAN', message: /\(zenity: not found; kdialog: not found\)/ });
  } finally {
    fs.rmSync(empty, { recursive: true });
  }
});

test('EDCRYPT_ASKPASS: the answer without its newline; non-zero is a cancel', posixOnly, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-askpass-'));
  const program = (name, body) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    return file;
  };

  try {
    const echo = program('echo', 'printf "%s \\n" "$1"');
    assert.equal(await askHuman(ask, 'linux', { EDCRYPT_ASKPASS: echo }), 'Decrypt? ', 'only the newline is removed');

    const crlf = program('crlf', 'printf "pw\\r\\n"');
    assert.equal(await askHuman(ask, 'linux', { EDCRYPT_ASKPASS: crlf }), 'pw');

    // EDCRYPT_ASKPASS wins over EDCRYPT_NO_DIALOG.
    const cancel = program('cancel', 'exit 1');
    await assert.rejects(askHuman(ask, 'linux', { EDCRYPT_ASKPASS: cancel, EDCRYPT_NO_DIALOG: '1' }),
      { code: 'CANCELLED', message: 'The password prompt was cancelled' });

    await assert.rejects(askHuman(ask, 'linux', { EDCRYPT_ASKPASS: path.join(dir, 'missing') }),
      { code: 'NO_HUMAN', message: /\(EDCRYPT_ASKPASS program '.*missing': not found\)/ });
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
