'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { MIN_NODE_MAJOR, unsupportedNodeMessage } = require('../lib/runtime');

test('requires Node.js 26 or later', () => {
  assert.equal(MIN_NODE_MAJOR, 26);

  for(const version of ['v26.0.0', 'v26.15.1', 'v27.1.0', 'v30.0.0']) {
    assert.equal(unsupportedNodeMessage(version), null, version);
  }

  for(const version of ['v24.11.0', 'v25.9.0', 'v22.22.0', 'v18.20.8', 'v0.12.18']) {
    assert.match(unsupportedNodeMessage(version), new RegExp(`requires Node\\.js 26 .*this is Node\\.js ${version}\\.`), version);
  }
});

test('the running Node.js is supported', () => {
  assert.equal(unsupportedNodeMessage(process.version), null);
});
