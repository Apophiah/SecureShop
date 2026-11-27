'use strict';
/**
 * Safe product-image uploads (SR-17).
 *
 * - Size limited (default 2 MB) and only one file per request.
 * - The file's real type is detected from its first bytes ("magic numbers"),
 *   not from the file name or the browser-supplied MIME type.
 * - Only PNG, JPEG and WebP are accepted.
 * - The file is saved under a new random name in /uploads, which is outside
 *   the public folder and is never executed; images are served by a route
 *   that checks the name and sends them with a fixed image Content-Type.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const multer = require('multer');

const IMAGE_NAME_RE = /^[a-f0-9]{32}\.(png|jpg|webp)$/;

function detectImageType(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'webp';
  return null;
}

function createUploader(config) {
  return multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxUploadBytes, files: 1, fields: 20, fieldSize: 10 * 1024 },
  }).single('image');
}

/** Validates the uploaded buffer and writes it to disk. Returns the stored name. */
function saveImage(file, uploadDir) {
  const type = detectImageType(file.buffer);
  if (!type) {
    const err = new Error('Only PNG, JPEG or WebP images are allowed.');
    err.userMessage = err.message;
    throw err;
  }
  fs.mkdirSync(uploadDir, { recursive: true });
  const name = `${crypto.randomBytes(16).toString('hex')}.${type}`;
  fs.writeFileSync(path.join(uploadDir, name), file.buffer, { mode: 0o640 });
  return name;
}

function isSafeImageName(name) {
  return typeof name === 'string' && IMAGE_NAME_RE.test(name);
}

module.exports = { createUploader, saveImage, isSafeImageName, detectImageType };
