'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { PassThrough } = require('stream');
const { readPassword } = require('../lib/prompt');

// A stand-in for a TTY stdin: keystrokes arrive as the given chunks.
function fakeTerminal() {
  const input = new PassThrough();
  input.isTTY = true;
  input.isRaw = false;
  input.setRawMode = mode => {
    input.isRaw = mode;
    return input;
  };

  const output = new PassThrough();
  let written = '';
  output.on('data', data => {
    written += data;
  });

  return { input, output, written: () => written };
}

async function typed(...chunks) {
  const { input, output, written } = fakeTerminal();
  const result = readPassword('Password: ', { input, output });

  for(const chunk of chunks) {
    input.write(chunk);
    await new Promise(resolve => setImmediate(resolve));
  }

  const password = await result;
  assert.equal(input.isRaw, false, 'raw mode is restored');
  assert.equal(written(), 'Password: \n', 'nothing typed is echoed');

  return password;
}

test('reads a line without echoing it', async () => {
  assert.equal(await typed('hunter2\r'), 'hunter2');
  assert.equal(await typed('pass', 'word', '\n'), 'password');
});

test('handles backspace, Ctrl+U and multi-byte characters', async () => {
  assert.equal(await typed('hunterX\u007f2\r'), 'hunter2');
  assert.equal(await typed('wrong\u0015right\r'), 'right');
  assert.equal(await typed('pässwörd🔑\u007f\r'), 'pässwörd');
});

test('skips escape sequences wherever they appear', async () => {
  assert.equal(await typed('abc\u001b[3~def\r'), 'abcdef'); // Delete key mid-chunk
  assert.equal(await typed('\u001b[Dxyz\r'), 'xyz'); // arrow key, then text, in one chunk
  assert.equal(await typed('ab\u001b', '[1;5', 'C', 'cd\r'), 'abcd'); // split across chunks
  assert.equal(await typed('a\u001bOAb\r'), 'ab'); // SS3 arrow key
  assert.equal(await typed('a\u001bxb\r'), 'ab'); // Alt+x
});

test('keeps tabs, as edcrypt 0.1.x did', async () => {
  assert.equal(await typed('tab\there\r'), 'tab\there');
});

test('Ctrl+C aborts', async () => {
  const { input, output } = fakeTerminal();
  const result = readPassword('Password: ', { input, output });
  input.write('abc\u0003');

  await assert.rejects(result, /Aborted/);
});

test('reads the first line of a non-terminal stdin', async () => {
  const input = new PassThrough();
  const result = readPassword('Password: ', { input, output: new PassThrough() });
  input.end('piped secret\r\nsecond line\n');

  assert.equal(await result, 'piped secret');
});
