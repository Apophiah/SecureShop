'use strict';
/**
 * Starts SecureShop.
 *
 * SR-04: the shop is served only over HTTPS (TLS 1.2 or newer). A second,
 * plain-HTTP listener does nothing except permanently redirect to HTTPS.
 */
const fs = require('fs');
const http = require('http');
const https = require('https');
const { buildConfig } = require('./config');
const { openDatabase } = require('./db');
const { createApp } = require('./app');
const { createLogger } = require('./security/logger');

function createRedirectServer(config) {
  return http.createServer((req, res) => {
    // Use the configured host, never the request's Host header (prevents
    // redirecting users to an attacker-chosen site).
    const port = config.httpsPort === 443 ? '' : `:${config.httpsPort}`;
    const pathPart = typeof req.url === 'string' && req.url.startsWith('/') ? req.url : '/';
    res.writeHead(301, { Location: `https://${config.host}${port}${pathPart}` });
    res.end();
  });
}

function tlsOptions(config) {
  return {
    key: fs.readFileSync(config.tlsKeyPath),
    cert: fs.readFileSync(config.tlsCertPath),
    minVersion: 'TLSv1.2',
  };
}

function main() {
  let config;
  try {
    config = buildConfig();
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  if (!fs.existsSync(config.tlsKeyPath) || !fs.existsSync(config.tlsCertPath)) {
    console.error('TLS certificate not found. Run "npm run setup" first (it creates a development certificate in ./certs).');
    process.exit(1);
  }

  const logger = createLogger(config.logDir);
  const db = openDatabase(config.dbPath);
  const app = createApp({ config, db, logger });

  https.createServer(tlsOptions(config), app).listen(config.httpsPort, () => {
    logger.info(`SecureShop running at https://${config.host}:${config.httpsPort} (${config.env})`);
  });
  createRedirectServer(config).listen(config.httpPort, () => {
    logger.info(`HTTP on port ${config.httpPort} redirects to HTTPS`);
  });

  const shutdown = () => {
    logger.info('Shutting down');
    db.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (require.main === module) main();

module.exports = { createRedirectServer, tlsOptions };
