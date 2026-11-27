'use strict';
/**
 * Password storage and password policy.
 *
 * SR-01: passwords are stored only as salted bcrypt hashes (bcrypt generates
 *        a random salt per password and is deliberately slow).
 * SR-02: minimum length, letters + digits, maximum 72 bytes (bcrypt limit),
 *        and a block-list of common passwords.
 */
const bcrypt = require('bcryptjs');

// Short list of very common passwords. A production system would check a
// larger list (e.g. the "Have I Been Pwned" k-anonymity API).
const COMMON = new Set([
  '123456', '123456789', '12345678', 'password', 'qwerty123', 'qwerty', '1234567890', '111111', '123123',
  'password1', 'password12', 'password123', 'passw0rd', 'iloveyou', 'admin', 'admin123', 'administrator',
  'welcome', 'welcome1', 'welcome123', 'letmein', 'monkey', 'dragon', 'football', 'baseball', 'abc123',
  'abcd1234', 'qwertyuiop', '1q2w3e4r', '1q2w3e4r5t', 'zaq12wsx', 'sunshine', 'princess', 'trustno1',
  'superman', 'starwars', 'master', 'shadow', 'michael', 'secret', 'changeme', 'changeme123', 'login',
  'qwerty12345', 'asdfghjkl', 'asdf1234', 'test1234', 'testtest', '000000', '987654321', 'p@ssw0rd',
  'p@ssword', 'secureshop', 'secureshop1', 'secureshop123', 'shopping123', 'summer2026', 'winter2026',
  'kigali123', 'rwanda123', 'rwanda2026', 'student123', 'university1',
]);

const MIN_LENGTH = 10;
const MAX_BYTES = 72;

function checkPasswordPolicy(password, { email = '', name = '' } = {}) {
  const errors = [];
  if (typeof password !== 'string' || password.length < MIN_LENGTH) {
    errors.push(`Password must be at least ${MIN_LENGTH} characters long.`);
    return errors;
  }
  if (Buffer.byteLength(password, 'utf8') > MAX_BYTES) errors.push('Password is too long (maximum 72 bytes).');
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) errors.push('Password must contain both letters and numbers.');
  const lower = password.toLowerCase();
  if (COMMON.has(lower)) errors.push('This password is too common. Please choose another one.');
  const local = String(email).split('@')[0].toLowerCase();
  if (local.length >= 4 && lower.includes(local)) errors.push('Password must not contain your email address.');
  if (name && name.length >= 4 && lower.includes(String(name).toLowerCase())) errors.push('Password must not contain your name.');
  return errors;
}

function hashPassword(password, rounds) {
  return bcrypt.hash(password, rounds);
}

function verifyPassword(password, hash) {
  return bcrypt.compare(String(password), hash);
}

// Used when the email does not exist, so a failed login takes the same time
// whether or not the account exists (reduces user enumeration by timing).
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing-1', 12);

module.exports = { checkPasswordPolicy, hashPassword, verifyPassword, DUMMY_HASH, MIN_LENGTH };
