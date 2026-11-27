'use strict';
/**
 * Two-factor authentication with an authenticator app (TOTP, RFC 6238).
 *
 * Written with Node's built-in crypto instead of adding a dependency (SR-18).
 * - 6-digit codes, 30-second steps, HMAC-SHA1 (what every authenticator app
 *   supports), one step of clock drift allowed either way.
 * - A code can be used only once: the last accepted time step is stored.
 * - The shared secret is stored encrypted (AES-256-GCM) with a key derived
 *   from SESSION_SECRET, so a leaked database or backup alone does not reveal
 *   it. Rotating SESSION_SECRET therefore means admins must set up 2FA again
 *   (or use a recovery code, then `npm run reset-2fa`).
 * - Recovery codes are random, shown once, stored only as SHA-256 hashes, and
 *   each works once.
 */
const crypto = require('crypto');

const STEP_SECONDS = 30;
const DIGITS = 6;
const DRIFT_STEPS = 1;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // RFC 4648 base32

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** HOTP (RFC 4226) code for one counter value. */
function hotp(secret, counter, digits = DIGITS) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', secret).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const code = (h.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return String(code).padStart(digits, '0');
}

function timeStep(nowMs = Date.now()) {
  return Math.floor(nowMs / 1000 / STEP_SECONDS);
}

/**
 * Checks a 6-digit code. Returns the matching time step, or null.
 * Steps at or before `lastStep` are refused, so a code cannot be replayed.
 */
function verifyTotp(secret, code, { nowMs = Date.now(), lastStep = 0 } = {}) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const current = timeStep(nowMs);
  let match = null;
  // Check every candidate (no early exit) so timing does not reveal which matched.
  for (let s = current - DRIFT_STEPS; s <= current + DRIFT_STEPS; s++) {
    if (s <= lastStep) continue;
    if (crypto.timingSafeEqual(Buffer.from(hotp(secret, s)), Buffer.from(code)) && match === null) match = s;
  }
  return match;
}

function newSecret() {
  return crypto.randomBytes(20); // 160 bits, the RFC 4226 recommended length
}

/** otpauth:// link understood by authenticator apps (for manual entry or a QR code). */
function otpauthUri(secret, accountName, issuer = 'SecureShop') {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const params = new URLSearchParams({ secret: base32Encode(secret), issuer, algorithm: 'SHA1', digits: String(DIGITS), period: String(STEP_SECONDS) });
  return `otpauth://totp/${label}?${params}`;
}

/** Secret shown to the user in groups of four for easier typing. */
function formatSecret(secret) {
  return base32Encode(secret).match(/.{1,4}/g).join(' ');
}

// ------------------------------------------------------- secret encryption
function createSecretBox(sessionSecret) {
  const key = Buffer.from(crypto.hkdfSync('sha256', sessionSecret, Buffer.alloc(0), 'secureshop:totp-secret', 32));
  return {
    seal(plain) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([cipher.update(plain), cipher.final()]);
      return `v1:${Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64')}`;
    },
    /** Returns the secret, or null if it cannot be decrypted (e.g. the key changed). */
    open(sealed) {
      try {
        if (typeof sealed !== 'string' || !sealed.startsWith('v1:')) return null;
        const raw = Buffer.from(sealed.slice(3), 'base64');
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
        decipher.setAuthTag(raw.subarray(12, 28));
        return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
      } catch {
        return null;
      }
    },
  };
}

// ----------------------------------------------------------- recovery codes
const RECOVERY_RE = /^[A-Z2-7]{5}-[A-Z2-7]{5}$/;

function newRecoveryCodes(count = 10) {
  return Array.from({ length: count }, () => {
    const s = base32Encode(crypto.randomBytes(7)).slice(0, 10); // 50 random bits
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
}

function normaliseRecoveryCode(input) {
  const s = String(input || '').toUpperCase().replace(/[\s-]/g, '');
  return s.length === 10 ? `${s.slice(0, 5)}-${s.slice(5)}` : '';
}

function hashRecoveryCode(code) {
  return crypto.createHash('sha256').update(code).digest('hex');
}

module.exports = {
  base32Encode, base32Decode, hotp, timeStep, verifyTotp, newSecret, otpauthUri, formatSecret,
  createSecretBox, newRecoveryCodes, normaliseRecoveryCode, hashRecoveryCode, RECOVERY_RE, STEP_SECONDS,
};
