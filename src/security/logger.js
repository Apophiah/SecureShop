'use strict';
/**
 * Private application/error log (SR-15).
 * Users only ever see a generic message and a reference id; the technical
 * details (stack traces, SQL errors) go here.
 *
 * Sensitive fields are redacted so passwords, tokens and card numbers never
 * reach the log files.
 */
const fs = require('fs');
const path = require('path');

const SENSITIVE_KEYS = /pass(word)?|token|secret|card|cvc|cvv|_csrf|cookie|authorization/i;
const CARD_LIKE = /\b(?:\d[ -]?){13,19}\b/g;

function redact(value, depth = 0) {
  if (depth > 4 || value == null) return value;
  if (typeof value === 'string') return value.replace(CARD_LIKE, '[REDACTED-NUMBER]');
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEYS.test(k) ? '[REDACTED]' : redact(v, depth + 1);
    }
    return out;
  }
  return value;
}

function createLogger(logDir, { silent = false } = {}) {
  fs.mkdirSync(logDir, { recursive: true });
  const file = path.join(logDir, 'app.log');

  function write(level, message, meta = {}) {
    const line = JSON.stringify({ ts: new Date().toISOString(), level, message, ...redact(meta) });
    fs.appendFile(file, line + '\n', { mode: 0o600 }, () => {});
    if (!silent && level !== 'debug') console.log(`[${level}] ${message}`);
  }

  return {
    info: (m, meta) => write('info', m, meta),
    warn: (m, meta) => write('warn', m, meta),
    error: (m, meta) => write('error', m, meta),
    file,
  };
}

module.exports = { createLogger, redact };
