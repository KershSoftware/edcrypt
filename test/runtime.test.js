'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { MIN_NODE_VERSION, unsupportedNodeMessage } = require('../lib/runtime');

test('requires Node.js 24.22 or later', () => {
  assert.deepEqual(MIN_NODE_VERSION, [24, 22]);

  for(const version of ['v24.22.0', 'v24.22.3', 'v24.23.0', 'v25.0.0', 'v26.15.1', 'v30.0.0']) {
    assert.equal(unsupportedNodeMessage(version), null, version);
  }

  for(const version of ['v24.21.9', 'v24.0.0', 'v23.99.0', 'v22.22.0', 'v18.20.8', 'v0.12.18']) {
    assert.match(unsupportedNodeMessage(version), new RegExp(`requires Node\\.js 24\\.22 or later; this is Node\\.js ${version}\\.`), version);
  }
});

test('the running Node.js is supported', () => {
  assert.equal(unsupportedNodeMessage(process.version), null);
});
