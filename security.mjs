import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { config } from './config.mjs';

// Usernames and passwords use ASCII letters, digits, and permitted symbols.
// ASCII-only usernames avoid lookalike characters from other scripts.
// Password prehashing below handles bcrypt's byte limit independently.
const USERNAME_PATTERN = /^[A-Za-z0-9_.-]{3,32}$/;
const PASSWORD_PATTERN = /^[!-~]+$/; // Visible ASCII, excluding spaces
const ALLOWED_HINT = 'ASCII letters, numbers, and symbols';

// bcrypt ignores bytes after the first 72. Hash with SHA-256 first, then
// encode the digest as 44 Base64 characters so nothing is truncated.
function prehash(plain) {
  return crypto.createHash('sha256').update(plain, 'utf8').digest('base64');
}

export function hashPassword(plain) {
  return bcrypt.hash(prehash(plain), config.bcryptRounds);
}

export function hashPasswordSync(plain) {
  return bcrypt.hashSync(prehash(plain), config.bcryptRounds);
}

export function verifyPassword(plain, hash) {
  return bcrypt.compare(prehash(plain), hash);
}

export function newSessionId() {
  return crypto.randomBytes(32).toString('base64url');
}

export function timingSafeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

// Common weak passwords (case-insensitive). Use a larger breach corpus in production.
const weakPasswords = new Set([
  'password', 'password1', 'password123', '12345678', '123456789', '1234567890',
  'qwertyui', 'qwerty123', 'abc12345', 'abcd1234', 'admin123', 'iloveyou',
  'a1234567', 'qq123456', 'aa123456', '1qaz2wsx', 'zxcvbnm1', 'passw0rd',
]);

// Enforce password length and character rules, and reject obvious weak passwords.
export function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) return 'Enter a password.';
  if (!PASSWORD_PATTERN.test(password)) return `Use only ${ALLOWED_HINT}. Spaces are not allowed.`;
  if (password.length < config.passwordMinLength) return `Password must be at least ${config.passwordMinLength} characters.`;
  if (password.length > config.passwordMaxLength) return `Password must be at most ${config.passwordMaxLength} characters.`;
  if (/^\d+$/.test(password)) return 'Password cannot contain only digits.';
  if (new Set(password).size === 1) return 'Password cannot repeat a single character.';
  if (weakPasswords.has(password.toLowerCase())) return 'This password is too common. Choose another.';
  return null;
}

export function validateUsername(username) {
  if (typeof username !== 'string') return 'Enter a username.';
  const value = username.trim();
  if (!USERNAME_PATTERN.test(value)) {
    return 'Username must be 3–32 characters: letters, numbers, underscores, periods, or hyphens.';
  }
  return null;
}
