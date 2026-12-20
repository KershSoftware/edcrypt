'use strict';

// Asks a person for a password when edcrypt has no terminal, for example when an AI agent
// or another program runs it. The password goes straight from the person to edcrypt: the
// program that ran edcrypt never sees it.
//
//   EDCRYPT_ASKPASS=<program>  run <program> with the message as its only argument; it
//                              prints the password on stdout and exits 0, or exits non-zero
//                              if the person cancels (like SSH_ASKPASS)
//   EDCRYPT_NO_DIALOG=1        never show a dialog
//   otherwise                  a system dialog: osascript on macOS; zenity or kdialog on
//                              Linux and other Unix desktops with a display

const { spawn } = require('child_process');
const { EdcryptError } = require('./errors');

// How long a dialog waits for an answer before it counts as cancelled.
const TIMEOUT_SECONDS = 300;

const activeDialogs = new Set();

/**
 * Closes any dialogs still open. Call it from a signal handler before exiting.
 */
function closeDialogsSync() {
  for(const child of activeDialogs) {
    try {
      child.kill();
    } catch(err) {
      // Best effort: the process is exiting anyway.
    }
  }

  activeDialogs.clear();
}

// Runs a dialog program. Resolves to {status: 'ok', answer}, {status: 'cancelled'} or
// {status: 'unavailable', detail}; `classify` interprets the exit status and stderr.
function runDialog(command, args, classify, env) {
  return new Promise(resolve => {
    const stdout = [];
    const stderr = [];
    let child;

    try {
      child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env });
    } catch(err) {
      resolve({ status: 'unavailable', detail: err.message });
      return;
    }

    activeDialogs.add(child);
    child.stdout.on('data', chunk => stdout.push(chunk));
    child.stderr.on('data', chunk => stderr.push(chunk));

    child.once('error', err => {
      activeDialogs.delete(child);
      resolve({ status: 'unavailable', detail: err.code === 'ENOENT' ? 'not found' : err.message });
    });

    child.once('close', code => {
      activeDialogs.delete(child);
      const result = classify(code, Buffer.concat(stderr).toString('utf8'));

      if(result.status === 'ok') {
        // The program ends the password with a newline; a password cannot contain one.
        result.answer = Buffer.concat(stdout).toString('utf8').replace(/\r?\n$/, '');
      }

      resolve(result);
    });
  });
}

const zeroIsOk = cancelCodes => (code, stderr) => {
  if(code === 0) {
    return { status: 'ok' };
  }

  return cancelCodes.includes(code)
    ? { status: 'cancelled' }
    : { status: 'unavailable', detail: stderr.trim() || `exit status ${code}` };
};

// The message and button label are passed as arguments, never inserted into the script,
// so a file name cannot change what the script does.
const APPLESCRIPT = [
  'on run argv',
  `  set answer to display dialog (item 1 of argv) default answer "" with hidden answer ` +
    `buttons {"Cancel", (item 2 of argv)} default button 2 cancel button 1 ` +
    `with title "edcrypt" with icon caution giving up after ${TIMEOUT_SECONDS}`,
  '  if gave up of answer then error number -128',
  '  return text returned of answer',
  'end run'
];

function escapeMarkup(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * The dialog programs to try on this system, in order.
 *
 * @returns {Array<{command: string, args: string[], classify: Function}>}
 */
function dialogCommands({ message, button }, platform = process.platform, env = process.env) {
  if(platform === 'darwin') {
    return [{
      command: 'osascript',
      // osascript passes the arguments after the script to its run handler.
      args: [...APPLESCRIPT.flatMap(line => ['-e', line]), message, button],
      // Cancelling, or giving up, is AppleScript error -128.
      classify: (code, stderr) => code === 0 ? { status: 'ok' }
        : /\(-128\)/.test(stderr) ? { status: 'cancelled' }
        : { status: 'unavailable', detail: stderr.trim() || `exit status ${code}` }
    }];
  }

  if(platform === 'win32' || !(env.DISPLAY || env.WAYLAND_DISPLAY)) {
    return [];
  }

  return [
    {
      command: 'zenity',
      args: ['--entry', '--hide-text', '--title=edcrypt', `--text=${escapeMarkup(message)}`,
        `--ok-label=${button}`, `--timeout=${TIMEOUT_SECONDS}`],
      classify: zeroIsOk([1, 5]) // 1: Cancel, 5: timed out
    },
    {
      command: 'kdialog',
      args: ['--title', 'edcrypt', '--password', message],
      classify: zeroIsOk([1])
    }
  ];
}

/**
 * Asks a person for a password without a terminal.
 *
 * @param {object} options
 * @param {string} options.message what is being asked for and why, shown to the person
 * @param {string} options.button label of the button that confirms
 * @param {string} options.fallback what the person can do instead if nobody can be asked,
 *   added to the error message
 * @returns {Promise<string>} the password (possibly empty)
 * @throws {EdcryptError} CANCELLED if the person cancels or does not answer in time;
 *   NO_HUMAN if no dialog could be shown
 */
async function askHuman({ message, button, fallback }, platform = process.platform, env = process.env) {
  const noHuman = detail => new EdcryptError(
    'edcrypt needs a person to type the password, but it has no terminal to ask on ' +
    `and could not show a password dialog (${detail}). ${fallback}`,
    'NO_HUMAN'
  );
  const cancelled = new EdcryptError('The password prompt was cancelled', 'CANCELLED');

  if(env.EDCRYPT_ASKPASS) {
    // Any non-zero exit of an askpass program means the person did not give a password;
    // only failing to start it means nobody could be asked.
    const classify = code => ({ status: code === 0 ? 'ok' : 'cancelled' });
    const result = await runDialog(env.EDCRYPT_ASKPASS, [message], classify, env);

    if(result.status === 'unavailable') {
      throw noHuman(`EDCRYPT_ASKPASS program '${env.EDCRYPT_ASKPASS}': ${result.detail}`);
    }

    if(result.status === 'cancelled') {
      throw cancelled;
    }

    return result.answer;
  }

  if(env.EDCRYPT_NO_DIALOG) {
    throw noHuman('dialogs are turned off by EDCRYPT_NO_DIALOG');
  }

  const details = [];

  for(const { command, args, classify } of dialogCommands({ message, button }, platform, env)) {
    const result = await runDialog(command, args, classify, env);

    if(result.status === 'ok') {
      return result.answer;
    }

    if(result.status === 'cancelled') {
      throw cancelled;
    }

    details.push(`${command}: ${result.detail}`);
  }

  if(!details.length) {
    details.push(platform === 'win32'
      ? 'edcrypt has no built-in dialog on Windows; set EDCRYPT_ASKPASS'
      : 'no graphical display');
  }

  throw noHuman(details.join('; '));
}

module.exports = {
  TIMEOUT_SECONDS,
  askHuman,
  dialogCommands,
  closeDialogsSync
};
