'use strict';
/**
 * Fixed list of shop categories. The slug is what is stored in the database
 * and accepted from the browser (validated against this list, SR-09); the
 * icon is the id of an SVG symbol in views/partials/icons.ejs.
 */
const CATEGORIES = [
  { slug: 'phones', name: 'Phones & Tablets', icon: 'phone' },
  { slug: 'computers', name: 'Computers', icon: 'laptop' },
  { slug: 'audio', name: 'Audio', icon: 'headphones' },
  { slug: 'wearables', name: 'Wearables', icon: 'watch' },
  { slug: 'gaming', name: 'Gaming', icon: 'gamepad' },
  { slug: 'cameras', name: 'Cameras & Drones', icon: 'camera' },
  { slug: 'smart-home', name: 'Smart Home', icon: 'home' },
  { slug: 'accessories', name: 'Accessories', icon: 'plug' },
];

const CATEGORY_SLUGS = CATEGORIES.map((c) => c.slug);

function categoryName(slug) {
  const c = CATEGORIES.find((x) => x.slug === slug);
  return c ? c.name : 'Other';
}

module.exports = { CATEGORIES, CATEGORY_SLUGS, categoryName };
