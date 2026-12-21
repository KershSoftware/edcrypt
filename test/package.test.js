'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const pkg = require('../package.json');

test('package.json needs no correction by npm publish', () => {
  for(const [name, target] of Object.entries(pkg.bin)) {
    // npm rewrites "./bin/x" to "bin/x" when publishing, with a warning that calls it
    // invalid and removed.
    assert.doesNotMatch(target, /^\.\//, `bin[${name}]`);
    assert.ok(fs.existsSync(path.join(__dirname, '..', target)), `bin[${name}] exists`);
  }

  assert.match(pkg.repository.url, /^git\+https:\/\//);
});
