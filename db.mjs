import fs from 'node:fs';
import path from 'node:path';

// 说明：demo 使用 Node 内置 node:sqlite，生产环境务必换成 MySQL/PostgreSQL 等，
// 并给 users.ip、sessions.sid 建索引；这里保留最小表结构意在清晰。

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
      CREATE TABLE IF NOT EXISTS login_attempts (
        ip         TEXT    PRIMARY KEY,
        failures   INTEGER NOT NULL,
        first_at   INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0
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
