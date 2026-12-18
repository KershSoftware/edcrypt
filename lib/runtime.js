'use strict';

// edcrypt supports only the current Node.js LTS line, for its security fixes and its
// built-in ML-KEM. Kept free of modern syntax so it can report the problem on any Node.
var MIN_NODE_MAJOR = 26;

function unsupportedNodeMessage(version) {
  var major = Number(String(version).replace(/^v/, '').split('.')[0]);

  if(major >= MIN_NODE_MAJOR) {
    return null;
  }

  return 'edcrypt requires Node.js ' + MIN_NODE_MAJOR + ' (the current LTS) or later; this is Node.js ' + version + '.';
}

module.exports = {
  MIN_NODE_MAJOR: MIN_NODE_MAJOR,
  unsupportedNodeMessage: unsupportedNodeMessage
};
