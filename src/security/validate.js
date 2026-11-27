'use strict';
/**
 * Server-side input validation (SR-09).
 *
 * Every value from the client is checked for type, length, format and allowed
 * values before it is used. Browser-side checks (HTML "required", "maxlength")
 * are only for convenience; these functions are the real control.
 */

const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
// Letters (any language), spaces, apostrophes, dots and hyphens.
const NAME_RE = /^[\p{L}\p{M}][\p{L}\p{M} .'-]*$/u;
// Control characters are never allowed in text fields.
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

function str(value) {
  return typeof value === 'string' ? value : '';
}

function email(value, errors) {
  const v = str(value).trim().toLowerCase();
  if (!v || v.length > 254 || !EMAIL_RE.test(v)) errors.push('Enter a valid email address.');
  return v;
}

function personName(value, errors) {
  const v = str(value).trim().replace(/\s+/g, ' ');
  if (v.length < 2 || v.length > 80 || !NAME_RE.test(v)) {
    errors.push('Enter a name of 2–80 letters (spaces, apostrophes and hyphens are allowed).');
  }
  return v;
}

function text(value, errors, { field, min = 0, max }) {
  const v = str(value).trim().replace(/\r\n/g, '\n');
  if (v.length < min || v.length > max || CONTROL_RE.test(v)) {
    errors.push(min > 0 ? `${field} must be between ${min} and ${max} characters.` : `${field} must be at most ${max} characters.`);
  }
  return v;
}

function intInRange(value, errors, { field, min, max }) {
  const s = str(value).trim();
  const n = /^-?\d{1,10}$/.test(s) ? Number(s) : NaN;
  if (!Number.isSafeInteger(n) || n < min || n > max) errors.push(`${field} must be a whole number from ${min} to ${max}.`);
  return n;
}

/** Route parameter ids: positive integers only. Returns null when invalid. */
function id(value) {
  const s = str(value);
  if (!/^\d{1,10}$/.test(s)) return null;
  const n = Number(s);
  return n > 0 && Number.isSafeInteger(n) ? n : null;
}

function oneOf(value, allowed, errors, field) {
  const v = str(value);
  if (!allowed.includes(v)) errors.push(`${field} is not a valid choice.`);
  return v;
}

module.exports = { email, personName, text, intInRange, id, oneOf, str };
