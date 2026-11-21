import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { config } from './config.mjs';

// 账号体系统一用 ASCII：字母、数字、常用符号。
// 只放行可见 ASCII 能同时避免两类问题：多字节字符被 bcrypt 按字节截断，
// 以及看起来一样、实际不同的同形字账号（如全角与半角）。
const USERNAME_PATTERN = /^[A-Za-z0-9_.-]{3,20}$/;
const PASSWORD_PATTERN = /^[!-~]+$/; // ASCII 可见字符，不含空格
const ALLOWED_HINT = '字母、数字和常用符号';

// bcrypt 只处理前 72 字节，超过部分会被静默丢弃。先做 SHA-256 再 base64
// （定长 44 字符），无论密码多长都不会被截断。
function prehash(plain) {
  return crypto.createHash('sha256').update(plain, 'utf8').digest('base64');
}

export function hashPassword(plain) {
  return bcrypt.hash(prehash(plain), config.bcryptRounds);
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

// 高频弱口令（小写比较）。生产环境应换成更大的泄漏口令库。
const weakPasswords = new Set([
  'password', 'password1', 'password123', '12345678', '123456789', '1234567890',
  'qwertyui', 'qwerty123', 'abc12345', 'abcd1234', 'admin123', 'iloveyou',
  'a1234567', 'qq123456', 'aa123456', '1qaz2wsx', 'zxcvbnm1', 'passw0rd',
]);

// 密码策略：长度为主 + 字符集限定 + 拒绝明显弱口令。
export function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) return '密码不能为空';
  if (!PASSWORD_PATTERN.test(password)) return `密码只能包含${ALLOWED_HINT}（不支持空格和中文）`;
  if (password.length < config.passwordMinLength) return `密码至少 ${config.passwordMinLength} 位`;
  if (password.length > config.passwordMaxLength) return `密码最多 ${config.passwordMaxLength} 位`;
  if (/^\d+$/.test(password)) return '密码不能是纯数字';
  if (new Set(password).size === 1) return '密码不能是重复的同一字符';
  if (weakPasswords.has(password.toLowerCase())) return '密码过于常见，请换一个';
  return null;
}

export function validateUsername(username) {
  if (typeof username !== 'string') return '用户名不能为空';
  const value = username.trim();
  if (!USERNAME_PATTERN.test(value)) {
    return '用户名需 3~20 位，只能用字母、数字、下划线、点或短横线';
  }
  return null;
}
