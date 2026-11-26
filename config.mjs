import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;

function int(name, fallback) {
  const value = Number.parseInt(env[name] ?? '', 10);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

function cidr(value) {
  const [addr, bitsText] = value.trim().split('/');
  const octets = addr.split('.').map(Number);
  if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const bits = Number.parseInt(bitsText ?? '32', 10);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  return { network: ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0, bits };
}

function parseProxies(raw) {
  return raw.split(',').map(cidr).filter(Boolean);
}

export const config = {
  host: env.AUTH_DEMO_HOST || '127.0.0.1',
  port: int('AUTH_DEMO_PORT', 53001),
  // CF-Connecting-IP is only honoured when the socket peer is one of these proxies.
  // Direct connections keep using their real socket address, so the header cannot be forged.
  trustedProxies: parseProxies(env.AUTH_DEMO_TRUSTED_PROXIES || ''),

  databaseFile: env.AUTH_DEMO_DB || path.join(DIR, 'data', 'auth-demo.db'),
  publicDir: path.join(DIR, 'public'),

  // Passwords: bcrypt cost 12 balances security and response time.
  // Length is measured in characters; SHA-256 prehashing avoids bcrypt's 72-byte limit.
  bcryptRounds: int('AUTH_DEMO_BCRYPT_ROUNDS', 12),
  passwordMinLength: int('AUTH_DEMO_PASSWORD_MIN', 8),
  passwordMaxLength: int('AUTH_DEMO_PASSWORD_MAX', 128),

  // Sessions
  sessionCookie: 'sid',
  sessionTtlMs: int('AUTH_DEMO_SESSION_TTL_MIN', 60 * 24 * 7) * 60 * 1000,
  cookieSecure: env.AUTH_DEMO_COOKIE_SECURE === '1',
  csrfCookie: 'csrf',
  csrfHeader: 'x-csrf-token',

  // Count failures per account and source IP pair; cap total attempts per IP separately.
  loginWindowMs: int('AUTH_DEMO_LOGIN_WINDOW_SEC', 15 * 60) * 1000,
  loginMaxFailures: int('AUTH_DEMO_LOGIN_MAX_FAILURES', 5),
  loginLockMs: int('AUTH_DEMO_LOGIN_LOCK_MIN', 5) * 60 * 1000,
  loginIpWindowMs: 60 * 1000,
  loginIpMax: 60,

  // Lock an account after this many failures from any source IP. Independent of the per-account-per-IP limit.
  loginAccountMaxFailures: int('AUTH_DEMO_LOGIN_ACCOUNT_MAX_FAILURES', 15),
  loginAccountLockMs: int('AUTH_DEMO_LOGIN_ACCOUNT_LOCK_MIN', 60) * 60 * 1000,

  // Limit the number of registrations per IP within the configured window.
  registerWindowMs: int('AUTH_DEMO_REGISTER_WINDOW_MIN', 60) * 60 * 1000,
  registerMaxPerWindow: int('AUTH_DEMO_REGISTER_MAX', 10),

  // Maximum request body size.
  maxBodyBytes: int('AUTH_DEMO_MAX_BODY_BYTES', 8 * 1024),
};
