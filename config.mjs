import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;

function int(name, fallback) {
  const value = Number.parseInt(env[name] ?? '', 10);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

export const config = {
  host: env.AUTH_DEMO_HOST || '127.0.0.1',
  port: int('AUTH_DEMO_PORT', 53001),
  databaseFile: env.AUTH_DEMO_DB || path.join(DIR, 'data', 'auth-demo.db'),
  publicDir: path.join(DIR, 'public'),

  // 密码：bcrypt 代价因子，12 在现代机器上约 200~300ms，兼顾安全与响应
  // 长度按字符计；bcrypt 的 72 字节限制已由 SHA-256 预哈希消除
  bcryptRounds: int('AUTH_DEMO_BCRYPT_ROUNDS', 12),
  passwordMinLength: int('AUTH_DEMO_PASSWORD_MIN', 8),
  passwordMaxLength: int('AUTH_DEMO_PASSWORD_MAX', 128),

  // 会话
  sessionCookie: 'sid',
  sessionTtlMs: int('AUTH_DEMO_SESSION_TTL_MIN', 60 * 24 * 7) * 60 * 1000,
  cookieSecure: env.AUTH_DEMO_COOKIE_SECURE === '1',
  csrfCookie: 'csrf',
  csrfHeader: 'x-csrf-token',

  // 防暴力破解：同一 IP 在窗口期内失败 N 次即锁定
  loginWindowMs: int('AUTH_DEMO_LOGIN_WINDOW_SEC', 15 * 60) * 1000,
  loginMaxFailures: int('AUTH_DEMO_LOGIN_MAX_FAILURES', 5),
  loginLockMs: int('AUTH_DEMO_LOGIN_LOCK_MIN', 15) * 60 * 1000,

  // 注册限流：同一 IP 在窗口期内最多注册 N 个账号
  registerWindowMs: int('AUTH_DEMO_REGISTER_WINDOW_MIN', 60) * 60 * 1000,
  registerMaxPerWindow: int('AUTH_DEMO_REGISTER_MAX', 10),

  // 请求体上限，防止大包攻击
  maxBodyBytes: int('AUTH_DEMO_MAX_BODY_BYTES', 8 * 1024),
};
