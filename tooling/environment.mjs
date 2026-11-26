import { DatabaseSync } from 'node:sqlite';

export const baseUrl = process.env.SIGNET_VERIFICATION_URL;
export const databaseFile = process.env.SIGNET_VERIFICATION_DB;

if (!baseUrl || !databaseFile) {
  throw new Error('Run this check with node tooling/check.mjs.');
}

export function resetRateLimits() {
  const db = new DatabaseSync(databaseFile);
  try {
    db.exec(`
      PRAGMA busy_timeout = 1000;
      BEGIN IMMEDIATE;
      DELETE FROM login_account_ip_attempts;
      DELETE FROM login_account_ip_pending;
      DELETE FROM login_account_attempts;
      DELETE FROM login_ip_attempts;
      DELETE FROM register_attempts;
      COMMIT;
    `);
  } finally {
    db.close();
  }
}
