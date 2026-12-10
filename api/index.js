'use strict';
// Entry point on Vercel. On your own computer, use "npm start" instead.
require('ejs'); // loaded by name inside Express, so name it here to include it in the deployment
const { createDemoApp } = require('../src/demo');

module.exports = createDemoApp();
