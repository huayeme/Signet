import fs from 'node:fs';
import path from 'node:path';

// This demo uses Node's built-in node:sqlite. Consider MySQL or PostgreSQL for production.
// This demo creates the required unique keys and a sessions(user_id) index.
// In production, index sessions(expires_at) for cleanup.

export function openDatabase(file) {
  return import('node:sqlite').then(({ DatabaseSync }) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const db = new DatabaseSync(file);
    db.exec('PRAGMA busy_timeout = 1000');
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA foreign_keys = ON');
    db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        username     TEXT    NOT NULL UNIQUE,
        password_hash TEXT   NOT NULL,
        created_at   INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        sid        TEXT    PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS login_events (
        id           INTEGER PRIMARY KEY,
        occurred_at  INTEGER NOT NULL,
        username     TEXT,
        ip           TEXT    NOT NULL,
        result       TEXT    NOT NULL CHECK (result IN (
          'success', 'invalid_credentials', 'account_rate_limited', 'ip_rate_limited'
        ))
      );
      CREATE INDEX IF NOT EXISTS idx_login_events_failed_ip_time
        ON login_events(ip, occurred_at) WHERE username IS NOT NULL AND result <> 'success';
      CREATE TABLE IF NOT EXISTS login_risk_signals (
        login_event_id INTEGER NOT NULL REFERENCES login_events(id) ON DELETE CASCADE,
        signal         TEXT    NOT NULL,
        PRIMARY KEY (login_event_id, signal)
      );
      CREATE TABLE IF NOT EXISTS login_account_ip_attempts (
        username     TEXT    NOT NULL,
        ip           TEXT    NOT NULL,
        failures     INTEGER NOT NULL,
        first_at     INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (username, ip)
      );
      CREATE TABLE IF NOT EXISTS login_account_ip_pending (
        id           TEXT    PRIMARY KEY,
        username     TEXT    NOT NULL,
        ip           TEXT    NOT NULL,
        expires_at   INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_login_pending_account_ip
        ON login_account_ip_pending(username, ip, expires_at);
      CREATE TABLE IF NOT EXISTS login_ip_attempts (
        ip           TEXT    PRIMARY KEY,
        count        INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS register_attempts (
        ip       TEXT    PRIMARY KEY,
        count    INTEGER NOT NULL,
        first_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS login_account_attempts (
        username     TEXT    PRIMARY KEY,
        failures     INTEGER NOT NULL,
        first_at     INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    `);
    return db;
  });
}
