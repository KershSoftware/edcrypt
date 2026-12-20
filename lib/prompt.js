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

    // Escape sequences sent by keys such as arrows, Delete or Alt+letter are skipped
    // whole, even when split across chunks:
    //   ESC [ <parameters> <final byte @..~>   (CSI, e.g. ESC [ 3 ~ for Delete)
    //   ESC O <one character>                  (SS3, e.g. ESC O A for an arrow)
    //   ESC <one character>                    (Alt+key)
    let escape = null;

    function onData(chunk) {
      for(const ch of chunk) {
        if(escape === 'start') {
          escape = ch === '[' ? 'csi' : ch === 'O' ? 'ss3' : null;
          continue;
        }

        if(escape === 'ss3') {
          escape = null;
          continue;
        }

        if(escape === 'csi') {
          if(ch >= '@' && ch <= '~') {
            escape = null;
          }
          continue;
        }

        switch(ch) {
          case '\u001b':
            escape = 'start';
            break;
          case '\r':
          case '\n':
          case '\u0004': // Ctrl+D
            return finish();
          case '\u0003': // Ctrl+C
            return finish(new EdcryptError('Aborted', 'CANCELLED'));
          case '\u007f': // Backspace
          case '\b':
            password = Array.from(password).slice(0, -1).join('');
            break;
          case '\u0015': // Ctrl+U clears the line
            password = '';
            break;
          default:
            // Tab is kept: edcrypt 0.1.x accepted it in passwords.
            if(ch >= ' ' || ch === '\t') {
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
