'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { shellQuote } = require('../lib/shell');

test('quotes for a POSIX shell', () => {
  assert.equal(shellQuote('notes.txt.enc', 'darwin'), 'notes.txt.enc');
  assert.equal(shellQuote('--key', 'linux'), '--key');
  assert.equal(shellQuote('my notes.txt', 'linux'), "'my notes.txt'");
  assert.equal(shellQuote("it's $HOME", 'linux'), "'it'\\''s $HOME'");
});

test('quotes for PowerShell on Windows', () => {
  assert.equal(shellQuote('C:\\Users\\me\\notes.txt.enc', 'win32'), 'C:\\Users\\me\\notes.txt.enc');
  assert.equal(shellQuote('my notes.txt', 'win32'), "'my notes.txt'");
  assert.equal(shellQuote("it's $HOME", 'win32'), "'it''s $HOME'");
  assert.equal(shellQuote('a’b', 'win32'), "'a’’b'", 'PowerShell treats curly quotes as quotes too');
  assert.equal(shellQuote('a,b', 'win32'), "'a,b'", 'a comma would make an array');
  assert.equal(shellQuote('@a', 'win32'), "'@a'", 'an @ would splat');
});
