import fs from 'node:fs';
import path from 'node:path';

// This demo uses Node's built-in node:sqlite. Consider MySQL or PostgreSQL for production.
// This demo creates the required unique keys and a sessions(user_id) index.
// In production, index sessions(expires_at) for cleanup and consider adding login audit fields.

export function openDatabase(file) {
  return import('node:sqlite').then(({ DatabaseSync }) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const db = new DatabaseSync(file);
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
      CREATE TABLE IF NOT EXISTS login_account_attempts (
        username     TEXT    PRIMARY KEY,
        failures     INTEGER NOT NULL,
        first_at     INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0
      );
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
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    `);
    return db;
  });
}
