'use strict';

// The oldest Node.js edcrypt supports. Kept free of modern syntax so it can report the
// problem on any Node.
var MIN_NODE_VERSION = [24, 22];

function unsupportedNodeMessage(version) {
  var parts = String(version).replace(/^v/, '').split('.').map(Number);
  var major = parts[0];
  var minor = parts[1] || 0;

  if(major > MIN_NODE_VERSION[0] || (major === MIN_NODE_VERSION[0] && minor >= MIN_NODE_VERSION[1])) {
    return null;
  }

  return 'edcrypt requires Node.js ' + MIN_NODE_VERSION.join('.') + ' or later; this is Node.js ' + version + '.';
}

module.exports = {
  MIN_NODE_VERSION: MIN_NODE_VERSION,
  unsupportedNodeMessage: unsupportedNodeMessage
};
