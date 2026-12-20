'use strict';

/**
 * Quotes an argument for a command shown to a person to run in a shell: a POSIX shell, or
 * PowerShell (the default shell of Windows Terminal) on Windows.
 *
 * @param {string} arg
 * @param {string} [platform]
 * @returns {string}
 */
function shellQuote(arg, platform = process.platform) {
  if(platform === 'win32') {
    return /^[\w.:\\/-]+$/.test(arg) ? arg : `'${arg.replace(/['‘’‚‛]/g, '$&$&')}'`;
  }

  return /^[\w@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replace(/'/g, `'\\''`)}'`;
}

module.exports = { shellQuote };
