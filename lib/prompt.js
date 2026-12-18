'use strict';

const readline = require('readline');
const { EdcryptError } = require('./errors');

// Reads the first line of a non-interactive stdin (e.g. `echo pass | edcrypt ...`).
function readLine(input) {
  return new Promise((resolve, reject) => {
    const rl = readline.createInterface({ input, terminal: false, crlfDelay: Infinity });
    let answer = '';

    rl.once('line', line => {
      answer = line;
      rl.close();
    });
    rl.once('close', () => resolve(answer));
    input.once('error', reject);
  });
}

// Reads a line from a TTY in raw mode without echoing it.
function readHidden(prompt, input, output) {
  return new Promise((resolve, reject) => {
    const wasRaw = input.isRaw;
    let password = '';

    const finish = err => {
      input.removeListener('data', onData);
      input.setRawMode(wasRaw);
      input.pause();
      output.write('\n');

      if(err) {
        reject(err);
      } else {
        resolve(password);
      }
    };

    function onData(chunk) {
      // Ignore escape sequences such as arrow keys.
      if(chunk.startsWith('\u001b')) {
        return;
      }

      for(const ch of chunk) {
        switch(ch) {
          case '\r':
          case '\n':
          case '\u0004': // Ctrl+D
            return finish();
          case '\u0003': // Ctrl+C
            return finish(new EdcryptError('Aborted'));
          case '\u007f': // Backspace
          case '\b':
            password = Array.from(password).slice(0, -1).join('');
            break;
          case '\u0015': // Ctrl+U clears the line
            password = '';
            break;
          default:
            if(ch >= ' ') {
              password += ch;
            }
        }
      }
    }

    output.write(prompt);
    input.setRawMode(true);
    input.setEncoding('utf8');
    input.on('data', onData);
    input.resume();
  });
}

function readPassword(prompt, { input = process.stdin, output = process.stderr } = {}) {
  return input.isTTY ? readHidden(prompt, input, output) : readLine(input);
}

module.exports = { readPassword };
