'use strict';

// An expected, user-facing failure (wrong password, corrupted file, bad input).
// The CLI prints only the message for these; anything else is an unexpected error.
class EdcryptError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EdcryptError';
  }
}

module.exports = { EdcryptError };
