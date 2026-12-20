'use strict';

// Asks a person for a password when edcrypt has no terminal, for example when an AI agent
// or another program runs it. The password goes straight from the person to edcrypt: the
// program that ran edcrypt never sees it.
//
//   EDCRYPT_ASKPASS=<program>  run <program> with the message as its only argument; it
//                              prints the password on stdout and exits 0, or exits non-zero
//                              if the person cancels (like SSH_ASKPASS)
//   EDCRYPT_NO_DIALOG=1        never show a dialog
//   otherwise                  a system dialog: osascript on macOS; Windows PowerShell on
//                              Windows; zenity or kdialog on Linux and other Unix desktops
//                              with a display

const { spawn } = require('child_process');
const path = require('path');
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
function runDialog({ command, args, classify, env: extraEnv }, env) {
  return new Promise(resolve => {
    const stdout = [];
    const stderr = [];
    let child;

    try {
      child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { ...env, ...extraEnv } });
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

// Windows: a WinForms dialog, shown by Windows PowerShell (part of Windows 10 and 11) or
// PowerShell 7. The message and button label are read from environment variables, never
// put in the script, so a file name cannot change what the script does. The script has no
// double quotes, so Windows command-line quoting passes it through unchanged. The password
// is written to stdout as UTF-8 bytes, whatever the console's code page.
const WINDOWS_CANCELLED = 10;
const POWERSHELL = [
  "$ErrorActionPreference = 'Stop'",
  "$ProgressPreference = 'SilentlyContinue'",
  'Add-Type -AssemblyName System.Windows.Forms, System.Drawing',
  "if (-not [System.Windows.Forms.SystemInformation]::UserInteractive) { throw 'there is no interactive desktop' }",
  '[System.Windows.Forms.Application]::EnableVisualStyles()',
  '$form = New-Object System.Windows.Forms.Form',
  "$form.Text = 'edcrypt'",
  '$form.Font = [System.Drawing.SystemFonts]::MessageBoxFont',
  "$form.FormBorderStyle = 'FixedDialog'",
  '$form.MaximizeBox = $false',
  '$form.MinimizeBox = $false',
  "$form.StartPosition = 'CenterScreen'",
  '$form.TopMost = $true',
  '$form.AutoSize = $true',
  "$form.AutoSizeMode = 'GrowAndShrink'",
  '$form.Padding = New-Object System.Windows.Forms.Padding 12',
  '$layout = New-Object System.Windows.Forms.TableLayoutPanel',
  '$layout.AutoSize = $true',
  '$layout.ColumnCount = 1',
  // The message is in a read-only text box rather than a label: a label breaks lines only
  // at spaces, so the end of a long path, the file name, could be cut off.
  '$text = New-Object System.Windows.Forms.TextBox',
  '$text.Multiline = $true',
  '$text.ReadOnly = $true',
  "$text.BorderStyle = 'None'",
  '$text.TabStop = $false',
  '$text.Width = 560',
  '$text.Text = $env:EDCRYPT_DIALOG_MESSAGE',
  "$flags = [System.Windows.Forms.TextFormatFlags]'WordBreak, TextBoxControl'",
  '$height = [System.Windows.Forms.TextRenderer]::MeasureText($text.Text, $form.Font, (New-Object System.Drawing.Size 560, 10000), $flags).Height + $form.Font.Height',
  '$text.Height = [Math]::Min($height, 480)',
  "if ($height -gt 480) { $text.ScrollBars = 'Vertical' }",
  '$text.Margin = New-Object System.Windows.Forms.Padding 0, 0, 0, 12',
  '$box = New-Object System.Windows.Forms.TextBox',
  '$box.UseSystemPasswordChar = $true',
  '$box.Width = 560',
  '$ok = New-Object System.Windows.Forms.Button',
  '$ok.Text = $env:EDCRYPT_DIALOG_BUTTON',
  "$ok.DialogResult = 'OK'",
  '$ok.AutoSize = $true',
  '$cancel = New-Object System.Windows.Forms.Button',
  "$cancel.Text = 'Cancel'",
  "$cancel.DialogResult = 'Cancel'",
  '$cancel.AutoSize = $true',
  '$buttons = New-Object System.Windows.Forms.FlowLayoutPanel',
  '$buttons.AutoSize = $true',
  "$buttons.FlowDirection = 'RightToLeft'",
  "$buttons.Anchor = 'Right'",
  '$buttons.Margin = New-Object System.Windows.Forms.Padding 0, 12, 0, 0',
  '$buttons.Controls.AddRange(@($cancel, $ok))',
  '$layout.Controls.AddRange(@($text, $box, $buttons))',
  '$form.Controls.Add($layout)',
  '$form.AcceptButton = $ok',
  '$form.CancelButton = $cancel',
  '$form.ActiveControl = $box',
  '$timer = New-Object System.Windows.Forms.Timer',
  `$timer.Interval = ${TIMEOUT_SECONDS * 1000}`,
  '$timer.add_Tick({ $timer.Stop(); $form.Close() })',
  '$form.add_Shown({ $form.Activate(); [void]$box.Focus() })',
  '$timer.Start()',
  '$result = $form.ShowDialog()',
  '$timer.Dispose()',
  `if ($result -ne [System.Windows.Forms.DialogResult]::OK) { exit ${WINDOWS_CANCELLED} }`,
  '$bytes = [System.Text.Encoding]::UTF8.GetBytes($box.Text + [char]10)',
  '$out = [Console]::OpenStandardOutput()',
  '$out.Write($bytes, 0, $bytes.Length)',
  '$out.Flush()',
  'exit 0'
].join('\n');

// PowerShell prints an error over several lines, in colour in PowerShell 7; the first
// line that is not just a label says what went wrong.
function powershellResult(code, stderr) {
  if(code === 0) {
    return { status: 'ok' };
  }

  if(code === WINDOWS_CANCELLED) {
    return { status: 'cancelled' };
  }

  const lines = stderr.replace(/\u001b\[[0-9;]*m/g, '').split(/\r?\n/)
    .map(line => line.trim().replace(/^\|\s*/, ''))
    .filter(line => line && !/^(Line \||\d+ \||~+$)|:$/.test(line));

  return { status: 'unavailable', detail: lines[0] || `exit status ${code}` };
}

function windowsDialogs({ message, button }, env) {
  const args = ['-NoProfile', '-NonInteractive', '-STA', '-OutputFormat', 'Text', '-Command', POWERSHELL];
  const dialogEnv = {
    EDCRYPT_DIALOG_MESSAGE: message.replace(/\r?\n/g, '\r\n'), // a text box needs CRLF
    EDCRYPT_DIALOG_BUTTON: button
  };
  const systemRoot = env.SystemRoot || env.SYSTEMROOT || env.windir || 'C:\\Windows';

  return [
    {
      name: 'Windows PowerShell',
      // By full path, so that another program called powershell.exe is not run instead.
      command: path.win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      args,
      env: dialogEnv,
      classify: powershellResult
    },
    { name: 'pwsh', command: 'pwsh', args, env: dialogEnv, classify: powershellResult }
  ];
}

function escapeMarkup(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * The dialog programs to try on this system, in order.
 *
 * @returns {Array<{command: string, args: string[], classify: Function, name?: string,
 *   env?: object}>} `env`: variables to add to the program's environment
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

  if(platform === 'win32') {
    return windowsDialogs({ message, button }, env);
  }

  if(!(env.DISPLAY || env.WAYLAND_DISPLAY)) {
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
    const result = await runDialog({ command: env.EDCRYPT_ASKPASS, args: [message], classify }, env);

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

  for(const dialog of dialogCommands({ message, button }, platform, env)) {
    const result = await runDialog(dialog, env);

    if(result.status === 'ok') {
      return result.answer;
    }

    if(result.status === 'cancelled') {
      throw cancelled;
    }

    details.push(`${dialog.name || dialog.command}: ${result.detail}`);
  }

  if(!details.length) {
    details.push('no graphical display');
  }

  throw noHuman(details.join('; '));
}

module.exports = {
  TIMEOUT_SECONDS,
  askHuman,
  dialogCommands,
  closeDialogsSync
};
