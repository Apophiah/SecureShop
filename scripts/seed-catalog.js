'use strict';
/**
 * Fills the shop with the demo catalogue (categories, brands, discounts and
 * real product photos from scripts/catalog-images, resized Unsplash photos).
 *
 *   npm run seed-catalog
 *
 * Safe to run again: products are matched by name, so existing products are
 * updated (category, brand, prices shown as discounts) and missing ones are
 * added. Stock levels of existing products are never changed. Images are
 * copied into /uploads under a new random name, exactly like admin uploads.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const IMAGES = path.join(__dirname, 'catalog-images');

// [name, category, brand, price, old price (or null), stock, image, featured, description, renamedFrom]
const CATALOGUE = [
  // ---- the original eight demo products (kept, now with categories) ----
  ['Wireless Mouse', 'accessories', 'Clikr', 15000, 18000, 40, null, 0, 'Quiet ergonomic wireless mouse with USB receiver and 12-month battery life.'],
  ['Mechanical Keyboard', 'computers', 'KeyForge', 65000, 79000, 15, 'keyboard-75', 1, 'Compact 75% keyboard with tactile switches, a volume knob and a detachable USB-C cable.'],
  ['USB-C Charger 65W', 'accessories', 'Voltix', 32000, null, 25, null, 0, 'Fast charger for laptops and phones, with overheating protection.'],
  ['Laptop Backpack', 'accessories', 'Trekline', 28000, 35000, 30, null, 0, 'Water-resistant backpack with a padded 15.6" laptop pocket.'],
  ['Noise-Cancelling Headphones', 'audio', 'NovaSound', 89000, 110000, 10, null, 1, 'Over-ear Bluetooth headphones with up to 30 hours of playback.'],
  ['32 GB USB Flash Drive', 'accessories', 'Voltix', 7000, null, 100, null, 0, 'USB 3.0 flash drive with a key-ring cap.'],
  ['Webcam 1080p', 'cameras', 'ClearView', 38000, 45000, 12, null, 0, 'Full-HD webcam with built-in microphone and privacy shutter.'],
  ['Mini Tripod Phone Stand', 'accessories', 'Trekline', 9500, 12500, 50, 'tripod-stand', 0, 'Pocket tripod with an adjustable phone clamp, for video calls, vlogs and desk use.', 'Phone Stand'],

  // ---- new products ----
  ['Galaxion X12 Smartphone 128 GB', 'phones', 'Galaxion', 420000, 480000, 18, 'smartphone', 1, '6.5" OLED display, 50 MP triple camera, 5000 mAh battery and fast charging. Dual SIM.'],
  ['Lumo S8 Smartphone 64 GB', 'phones', 'Lumo', 185000, null, 25, 'smartphone-silver', 0, 'Everyday smartphone with a 6.1" display, 4 GB RAM, 13 MP camera and two-day battery life.'],
  ['Slate 11 Tablet with Stylus', 'phones', 'Galaxion', 365000, 399000, 9, 'tablet', 1, '11" 2K display tablet, 128 GB storage, with a pressure-sensitive stylus for notes and drawing.'],
  ['AirBook 14 Ultrabook', 'computers', 'Zentra', 890000, 990000, 6, 'laptop', 1, '14" ultrabook, Intel Core i5, 16 GB RAM, 512 GB SSD, backlit keyboard and 12-hour battery.'],
  ['OneDesk 24 All-in-One PC', 'computers', 'Zentra', 1150000, null, 4, 'all-in-one', 0, '24" all-in-one desktop with 4.5K display, 8-core processor, 16 GB RAM, wireless keyboard and mouse.'],
  ['UltraWide 34" Curved Monitor', 'computers', 'ClearView', 520000, 590000, 7, 'monitor', 1, '34" curved ultra-wide WQHD monitor, 144 Hz, HDR and height-adjustable stand.'],
  ['Compact 68-Key Keyboard', 'computers', 'KeyForge', 48000, null, 20, 'keyboard-68', 0, '65% wireless mechanical keyboard with hot-swappable switches and Bluetooth multi-device pairing.'],
  ['Portable SSD 1 TB', 'computers', 'Voltix', 115000, 135000, 22, 'portable-ssd', 0, 'Rugged pocket SSD with read speeds up to 1050 MB/s, USB-C and a carabiner loop.'],
  ['PulseBuds Pro Wireless Earbuds', 'audio', 'NovaSound', 99000, 125000, 30, 'earbuds', 1, 'True wireless earbuds with active noise cancelling, transparency mode and wireless charging case.'],
  ['Studio Wired Headphones', 'audio', 'NovaSound', 35000, null, 16, 'headphones-studio', 0, 'Lightweight closed-back headphones with a 3.5 mm cable, tuned for music and monitoring.'],
  ['Silence ANC Over-Ear Headphones', 'audio', 'NovaSound', 145000, 169000, 8, 'headphones-anc-pro', 0, 'Premium over-ear headphones with adaptive noise cancelling and 40-hour battery.'],
  ['BoomTube Portable Speaker', 'audio', 'Rhythmix', 78000, 92000, 14, 'speaker-black', 1, 'Waterproof (IP67) Bluetooth speaker with deep bass and 20 hours of playtime.'],
  ['Pebble Mini Bluetooth Speaker', 'audio', 'Rhythmix', 32000, null, 35, 'speaker-grey', 0, 'Pocket-size speaker with a wrist strap, 12-hour battery and hands-free calls.'],
  ['Orbit Smartwatch Series 5', 'wearables', 'Orbit', 210000, 245000, 12, 'smartwatch', 1, 'Smartwatch with always-on display, heart-rate and SpO2 sensors, GPS and 2-day battery.'],
  ['FitBand 6 Activity Tracker', 'wearables', 'Orbit', 39000, 49000, 40, 'fitness-band', 0, 'Slim fitness band with colour display, sleep tracking, step counter and 14-day battery.'],
  ['Nebula Wireless Controller', 'gaming', 'Arcadia', 59000, 69000, 25, 'controller-neon', 1, 'Wireless game controller for PC, Android and consoles, with hall-effect sticks and RGB lighting.'],
  ['Arctic Wireless Controller', 'gaming', 'Arcadia', 49000, null, 18, 'controller-white', 0, 'Ergonomic wireless controller with rumble, 3.5 mm headset jack and 30-hour battery.'],
  ['Viper Pro Gaming Mouse', 'gaming', 'Clikr', 42000, 52000, 24, 'gaming-mouse', 0, 'Ultra-light 63 g gaming mouse with 26,000 DPI sensor and wireless 2.4 GHz connection.'],
  ['Lumix Alpha Mirrorless Camera', 'cameras', 'Lumix', 1350000, 1490000, 5, 'camera', 1, '24 MP full-frame mirrorless camera with 4K video, 5-axis stabilisation, sold with a 28-70 mm lens.'],
  ['SkyHawk 4K Camera Drone', 'cameras', 'SkyHawk', 780000, 850000, 6, 'drone', 1, 'Foldable drone with 4K/60fps gimbal camera, 34-minute flight time and obstacle sensing.'],
  ['Webcam 2K Pro', 'cameras', 'ClearView', 62000, null, 15, 'webcam-2k', 0, '2K QHD webcam with autofocus, dual stereo microphones and light correction.'],
  ['Echo Home Smart Speaker', 'smart-home', 'Rhythmix', 89000, 99000, 20, 'smart-speaker', 0, 'Voice-controlled smart speaker with 360° sound; controls lights, plugs and music.'],
  ['Hard-Shell Tech Backpack', 'accessories', 'Trekline', 69000, 79000, 12, 'backpack-hardshell', 0, 'Moulded hard-shell backpack, water-resistant, with a padded 16" laptop compartment.'],
  ['Tech Backpack + Sling Set', 'accessories', 'Trekline', 95000, 115000, 8, 'backpack-set', 0, 'Matching hard-shell backpack and sling bag set with cable organiser pouch.'],
  ['Nano USB-C Drive 128 GB', 'accessories', 'Voltix', 18000, null, 60, 'nano-drive', 0, 'Tiny plug-and-stay USB-C drive for laptops and phones, 400 MB/s.'],
];

function copyImage(file, uploadDir, stableNames) {
  const src = path.join(IMAGES, `${file}.jpg`);
  if (!fs.existsSync(src)) return null;
  fs.mkdirSync(uploadDir, { recursive: true });
  // Same naming rule as admin uploads (SR-17). The online demo needs names that
  // stay the same when the app restarts; these photos are public, not uploads.
  const id = stableNames
    ? crypto.createHash('sha256').update(file).digest('hex').slice(0, 32)
    : crypto.randomBytes(16).toString('hex');
  const name = `${id}.jpg`;
  fs.copyFileSync(src, path.join(uploadDir, name));
  return name;
}

function sameFile(a, b) {
  try {
    const hash = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
    return hash(a) === hash(b);
  } catch {
    return false;
  }
}

/** Inserts or updates the demo catalogue. Returns { added, updated }. */
function seedCatalog(db, uploadDir, { stableNames = false } = {}) {
  const byName = db.prepare('SELECT id, image FROM products WHERE name = ?');
  const insert = db.prepare(
    `INSERT INTO products (name, description, price, old_price, stock, image, category, brand, featured, active, created_at, updated_at)
     VALUES (@name, @description, @price, @old_price, @stock, @image, @category, @brand, @featured, 1, @now, @now)`
  );
  const update = db.prepare(
    `UPDATE products SET name = @name, description = @description, price = @price, old_price = @old_price, category = @category,
       brand = @brand, featured = @featured, image = COALESCE(@image, image), created_at = MIN(created_at, @now), updated_at = @now WHERE id = @id`
  );
  let added = 0;
  let updated = 0;
  const now = Date.now();
  db.transaction(() => {
    CATALOGUE.forEach(([name, category, brand, price, oldPrice, stock, image, featured, description, renamedFrom], i) => {
      // Spread "added" dates over the past weeks so only the last few count as new arrivals.
      const addedAt = now - (CATALOGUE.length - 1 - i) * 2 * 24 * 3600 * 1000;
      const row = { name, category, brand, price, old_price: oldPrice, stock, featured, description, now: addedAt };
      const existing = byName.get(name) || (renamedFrom && byName.get(renamedFrom));
      if (existing) {
        const keep = !image || sameFile(path.join(uploadDir, existing.image || '-'), path.join(IMAGES, `${image}.jpg`));
        update.run({ ...row, id: existing.id, image: keep ? null : copyImage(image, uploadDir, stableNames) });
        updated++;
      } else {
        insert.run({ ...row, image: image ? copyImage(image, uploadDir, stableNames) : null });
        added++;
      }
    });
  })();
  return { added, updated };
}

module.exports = { seedCatalog, CATALOGUE };

if (require.main === module) {
  const { buildConfig } = require('../src/config');
  const { openDatabase } = require('../src/db');
  const config = buildConfig();
  const db = openDatabase(config.dbPath);
  const { added, updated } = seedCatalog(db, config.uploadDir);
  db.close();
  console.log(`✔ Catalogue ready: ${added} products added, ${updated} updated.`);
}
