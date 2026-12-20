'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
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

test('Windows: the message is passed in environment variables, not put in the script', () => {
  const message = "x'; Remove-Item -Recurse ~; '\n$(calc)\nthird line";
  const commands = dialogCommands({ message, button: 'Decrypt' }, 'win32', { SystemRoot: 'D:\\Win' });
  assert.deepEqual(commands.map(({ name }) => name), ['Windows PowerShell', 'pwsh']);

  const [windowsPowerShell, pwsh] = commands;
  assert.equal(windowsPowerShell.command, 'D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  assert.equal(pwsh.command, 'pwsh');

  for(const { args, env } of commands) {
    assert.deepEqual(args.slice(0, -1), ['-NoProfile', '-NonInteractive', '-STA', '-OutputFormat', 'Text', '-Command']);
    assert.deepEqual(env, {
      EDCRYPT_DIALOG_MESSAGE: "x'; Remove-Item -Recurse ~; '\r\n$(calc)\r\nthird line",
      EDCRYPT_DIALOG_BUTTON: 'Decrypt'
    });

    const script = args.at(-1);
    assert.doesNotMatch(script, /Remove-Item|calc|Decrypt/);
    assert.doesNotMatch(script, /"/, 'no double quotes, which Windows command lines would need escaped');
    assert.match(script, /\$text\.Text = \$env:EDCRYPT_DIALOG_MESSAGE/);
    assert.match(script, /\$text\.ReadOnly = \$true/);
    assert.match(script, /\$box\.UseSystemPasswordChar = \$true/);
    assert.match(script, new RegExp(`\\$timer\\.Interval = ${TIMEOUT_SECONDS * 1000}\\b`));
  }
});

test('Windows: Cancel is exit status 10; an error gives its first line', () => {
  const [{ classify }] = dialogCommands({ message: 'm', button: 'b' }, 'win32', {});

  assert.deepEqual(classify(0, ''), { status: 'ok' });
  assert.deepEqual(classify(10, ''), { status: 'cancelled' });
  assert.deepEqual(classify(1, ''), { status: 'unavailable', detail: 'exit status 1' });

  // Windows PowerShell 5.1
  assert.deepEqual(classify(1, [
    'there is no interactive desktop',
    'At line:4 char:71',
    "+ ... ]::UserInteractive) { throw 'there is no interactive desktop' }",
    '    + CategoryInfo          : OperationStopped: (there is no interactive desktop:String) [], RuntimeException',
    ''
  ].join('\r\n')), { status: 'unavailable', detail: 'there is no interactive desktop' });

  // PowerShell 7, in colour
  assert.deepEqual(classify(1, [
    '\u001b[31;1mException: \u001b[0m',
    '\u001b[31;1m\u001b[36;1mLine |\u001b[0m',
    "\u001b[36;1m   4 | \u001b[0m if (-not [System.Windows.Forms.SystemInformation]::UserInteractive) { throw 'there …",
    '\u001b[36;1m     | \u001b[31;1m ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\u001b[0m',
    '\u001b[36;1m     | \u001b[31;1mthere is no interactive desktop\u001b[0m',
    ''
  ].join('\n')), { status: 'unavailable', detail: 'there is no interactive desktop' });
});

// PowerShell, if this computer has it: on Windows, or pwsh installed elsewhere.
function findPowerShell() {
  for(const command of ['powershell', 'pwsh']) {
    const result = spawnSync(command, ['-NoProfile', '-NonInteractive', '-Command', 'exit 0']);
    if(result.status === 0) {
      return command;
    }
  }

  return null;
}

const powershell = findPowerShell();

test('Windows: the dialog script is valid PowerShell', { skip: !powershell && 'PowerShell is not installed' }, () => {
  const [{ args }] = dialogCommands({ message: 'm', button: 'b' }, 'win32', {});
  const check = '$tokens = $null; $errors = $null; ' +
    '[void][System.Management.Automation.Language.Parser]::ParseInput($env:EDCRYPT_TEST_SCRIPT, [ref]$tokens, [ref]$errors); ' +
    'foreach ($e in $errors) { [Console]::Out.WriteLine($e.Message) }';
  const result = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', check], {
    env: { ...process.env, EDCRYPT_TEST_SCRIPT: args.at(-1) },
    encoding: 'utf8'
  });

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '', 'no parse errors');
});

test('no dialog: NO_HUMAN, with the reason and what to do instead', async () => {
  await assert.rejects(askHuman(ask, 'linux', {}), err => {
    assert.equal(err.code, 'NO_HUMAN');
    assert.match(err.message, /could not show a password dialog \(no graphical display\)\. Run it yourself\.$/);
    return true;
  });

  await assert.rejects(askHuman(ask, 'darwin', { EDCRYPT_NO_DIALOG: '1' }), /dialogs are turned off by EDCRYPT_NO_DIALOG/);
  await assert.rejects(askHuman(ask, 'win32', { EDCRYPT_NO_DIALOG: '1' }), /dialogs are turned off by EDCRYPT_NO_DIALOG/);

  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'edcrypt-path-'));
  try {
    await assert.rejects(askHuman(ask, 'linux', { DISPLAY: ':0', PATH: empty }),
      { code: 'NO_HUMAN', message: /\(zenity: not found; kdialog: not found\)/ });
    await assert.rejects(askHuman(ask, 'win32', { SystemRoot: empty, PATH: empty }),
      { code: 'NO_HUMAN', message: /\(Windows PowerShell: not found; pwsh: not found\)/ });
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
