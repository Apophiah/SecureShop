'use strict';
/** Checks that the audit log hash chain is intact (SR-16). Usage: npm run verify-audit-log */
const { buildConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { createAudit } = require('../src/security/audit');

const db = openDatabase(buildConfig().dbPath);
const result = createAudit(db).verify();
db.close();
if (result.ok) {
  console.log(`✔ Audit log intact: ${result.count} entries verified.`);
} else {
  console.error(`✘ Audit log has been tampered with at entry #${result.brokenAt} (after ${result.count} valid entries).`);
  process.exit(1);
}
