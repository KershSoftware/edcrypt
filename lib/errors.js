'use strict';

// An expected, user-facing failure (wrong password, corrupted file, bad input). The CLI
// prints only the message for these; anything else is an unexpected error.
//
// `code` is a stable identifier for scripts and agents (the CLI's --json output and exit
// status are based on it); the message may change between versions.
class EdcryptError extends Error {
  constructor(message, code = 'ERROR') {
    super(message);
    this.name = 'EdcryptError';
    this.code = code;
  }
}

// Exit status for each code; any code not listed exits with 1.
const EXIT_CODES = {
  USAGE: 2,
  NO_HUMAN: 3,
  CANCELLED: 4,
  WRONG_PASSWORD: 5,
  WRONG_KEY: 5
};

function exitCodeFor(code) {
  return EXIT_CODES[code] || 1;
}

module.exports = { EdcryptError, exitCodeFor };
