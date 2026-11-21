import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from './config.mjs';
import { openDatabase } from './db.mjs';
import {
  hashPassword, verifyPassword, newSessionId, timingSafeEqual,
  validatePassword, validateUsername,
} from './security.mjs';

const db = await openDatabase(config.databaseFile);
const now = () => Date.now();

// 用户不存在时也跑一次同代价 bcrypt，避免通过响应时间枚举用户名。
// 用真实 hash 而不是伪造字符串，否则 compare 会快速失败，反而泄露时间差。
const dummyPasswordHash = await hashPassword(newSessionId());

/* ---------------- 通用响应 ---------------- */

function send(res, code, body, headers = {}) {
  const data = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(code, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': data.length,
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'same-origin',
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ...headers,
  });
  res.end(data);
}
const sendJson = (res, code, obj, headers) => send(res, code, JSON.stringify(obj), {
  'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers,
});

function fail(res, code, message) {
  sendJson(res, code, { ok: false, message });
}

/* ---------------- Cookie ---------------- */

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const name = part.slice(0, index).trim();
    if (!name) continue;
    let value;
    try {
      value = decodeURIComponent(part.slice(index + 1).trim());
    } catch {
      // 畸形百分号编码按无效 cookie 处理，不能让整条请求变成 500
      continue;
    }
    out[name] = value;
  }
  return out;
}

function cookie(name, value, { maxAge } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax'];
  if (config.cookieSecure) parts.push('Secure');
  if (maxAge !== undefined) parts.push(`Max-Age=${Math.floor(maxAge / 1000)}`);
  return parts.join('; ');
}

// CSRF 双提交：HttpOnly 的 sid 之外，另发一个可被脚本读取的 csrf cookie，
// 写操作必须带上同名 header。跨站请求无法读到 cookie，也就无法伪造 header。
function issueCsrfCookie(res, token = newSessionId()) {
  res.setHeader('set-cookie', `${config.csrfCookie}=${token}; Path=/; SameSite=Lax${config.cookieSecure ? '; Secure' : ''}`);
  return token;
}

/* ---------------- 限流 ---------------- */

function readAttempt(ip) {
  return db.prepare('SELECT failures, first_at, locked_until FROM login_attempts WHERE ip = ?').get(ip);
}

function checkLocked(ip) {
  const row = readAttempt(ip);
  if (row && row.locked_until > now()) return row.locked_until;
  return 0;
}

function recordFailure(ip) {
  const t = now();
  const row = readAttempt(ip);
  if (!row || t - row.first_at > config.loginWindowMs) {
    db.prepare(`INSERT INTO login_attempts (ip, failures, first_at, locked_until) VALUES (?, 1, ?, 0)
      ON CONFLICT(ip) DO UPDATE SET failures = 1, first_at = excluded.first_at, locked_until = 0`).run(ip, t);
    return 0;
  }
  const failures = row.failures + 1;
  const lockedUntil = failures >= config.loginMaxFailures ? t + config.loginLockMs : 0;
  db.prepare('UPDATE login_attempts SET failures = ?, locked_until = ? WHERE ip = ?').run(failures, lockedUntil, ip);
  return lockedUntil;
}

function clearFailures(ip) {
  db.prepare('DELETE FROM login_attempts WHERE ip = ?').run(ip);
}

// 注册限流：窗口期内成功注册数达到上限即拒绝；查询与计数分开，
// 避免校验失败的请求白白消耗额度。
function registerQuotaRemaining(ip) {
  const t = now();
  const row = db.prepare('SELECT count, first_at FROM register_attempts WHERE ip = ?').get(ip);
  if (!row || t - row.first_at > config.registerWindowMs) return 0;
  return row.count >= config.registerMaxPerWindow ? row.first_at + config.registerWindowMs - t : 0;
}

function consumeRegisterQuota(ip) {
  const t = now();
  const row = db.prepare('SELECT count, first_at FROM register_attempts WHERE ip = ?').get(ip);
  if (!row || t - row.first_at > config.registerWindowMs) {
    db.prepare(`INSERT INTO register_attempts (ip, count, first_at) VALUES (?, 1, ?)
      ON CONFLICT(ip) DO UPDATE SET count = 1, first_at = excluded.first_at`).run(ip, t);
    return;
  }
  db.prepare('UPDATE register_attempts SET count = count + 1 WHERE ip = ?').run(ip);
}

function clearRegisterQuota(ip) {
  db.prepare('DELETE FROM register_attempts WHERE ip = ?').run(ip);
}

/* ---------------- 会话 ---------------- */

function createSession(userId) {
  const sid = newSessionId();
  const t = now();
  db.prepare('INSERT INTO sessions (sid, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(sid, userId, t, t + config.sessionTtlMs);
  return sid;
}

function currentUser(req) {
  const sid = parseCookies(req.headers.cookie || '')[config.sessionCookie];
  if (!sid) return null;
  const row = db.prepare(`SELECT s.sid, s.expires_at, u.id, u.username, u.created_at
    FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.sid = ?`).get(sid);
  if (!row) return null;
  if (row.expires_at <= now()) {
    db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
    return null;
  }
  return row;
}

function checkCsrf(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const cookieToken = cookies[config.csrfCookie];
  const headerToken = req.headers[config.csrfHeader];
  return Boolean(cookieToken && headerToken && timingSafeEqual(cookieToken, headerToken));
}

/* ---------------- 请求体 ---------------- */

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };
    req.on('data', chunk => {
      if (settled) return;
      size += chunk.length;
      if (size > config.maxBodyBytes) {
        // 不立即 destroy socket，否则 413 响应还没发出去连接就断了。
        // 保留 data 监听继续丢弃后续数据，让 route 层把 413 写回客户端。
        settle(reject, Object.assign(new Error('请求体过大'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        settle(resolve, text ? JSON.parse(text) : {});
      } catch {
        settle(reject, Object.assign(new Error('请求体不是合法 JSON'), { status: 400 }));
      }
    });
    req.on('error', error => settle(reject, error));
  });
}

const clientIp = req => req.socket.remoteAddress || 'unknown';

/* ---------------- 静态文件 ---------------- */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
};

async function serveStatic(res, pathname) {
  const relative = normalizePublicPath(pathname);
  if (!relative) return false;
  const file = path.join(config.publicDir, relative);
  let data;
  try {
    data = await fs.readFile(file);
  } catch {
    return false;
  }
  send(res, 200, data.toString('utf8'), {
    'content-type': MIME[path.extname(file)] || 'application/octet-stream',
    'cache-control': 'no-cache',
  });
  return true;
}

function normalizePublicPath(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // 非法百分号编码（例如 /%E0%A4%A）按不存在的路径处理
    return null;
  }
  if (decoded.includes('\0')) return null;
  const relative = decoded === '/' ? 'login.html' : decoded.replace(/^\/+/, '');
  const resolved = path.resolve(config.publicDir, relative);
  return resolved.startsWith(config.publicDir + path.sep) ? resolved.slice(config.publicDir.length + 1) : null;
}

/* ---------------- 路由 ---------------- */

async function handleRegister(req, res) {
  if (!checkCsrf(req)) return fail(res, 403, 'CSRF 校验失败，请刷新页面重试');

  const ip = clientIp(req);
  const quotaRemaining = registerQuotaRemaining(ip);
  if (quotaRemaining) {
    res.setHeader('retry-after', Math.ceil(quotaRemaining / 1000));
    return sendJson(res, 429, {
      ok: false,
      message: `注册过于频繁，请 ${Math.ceil(quotaRemaining / 60000)} 分钟后再试`,
      retryAfter: Math.ceil(quotaRemaining / 1000),
    });
  }

  const { username, password } = await readJson(req);
  const nameError = validateUsername(username);
  if (nameError) return fail(res, 400, nameError);
  const passError = validatePassword(password);
  if (passError) return fail(res, 400, passError);

  const name = username.trim();
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(name)) return fail(res, 409, '用户名已被占用');

  const hash = await hashPassword(password);
  // 查重与 INSERT 之间有 await（bcrypt），并发同名注册可能同时通过上面的检查。
  // 用 ON CONFLICT 让唯一约束原子地决定胜负，避免第二个请求变成 500。
  const inserted = db.prepare(`INSERT INTO users (username, password_hash, created_at)
    VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING`).run(name, hash, now());
  if (!inserted.changes) return fail(res, 409, '用户名已被占用');
  consumeRegisterQuota(ip);
  return sendJson(res, 201, { ok: true, message: '注册成功，请登录' });
}

async function handleLogin(req, res) {
  if (!checkCsrf(req)) return fail(res, 403, 'CSRF 校验失败，请刷新页面重试');

  const ip = clientIp(req);
  const lockedUntil = checkLocked(ip);
  if (lockedUntil) {
    const retryAfter = Math.ceil((lockedUntil - now()) / 1000);
    res.setHeader('retry-after', retryAfter);
    return sendJson(res, 429, {
      ok: false,
      message: `尝试次数过多，请 ${Math.ceil(retryAfter / 60)} 分钟后再试`,
      retryAfter,
    });
  }

  const { username, password } = await readJson(req);
  const user = typeof username === 'string'
    ? db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get(username.trim())
    : null;

  // 用户不存在时也跑一次 bcrypt，避免通过响应时间枚举用户名
  const hash = user?.password_hash ?? dummyPasswordHash;
  const matched = await verifyPassword(String(password ?? ''), hash);

  if (!user || !matched) {
    const until = recordFailure(ip);
    if (until) {
      const retryAfter = Math.ceil((until - now()) / 1000);
      res.setHeader('retry-after', retryAfter);
      return sendJson(res, 429, {
        ok: false,
        message: `失败次数过多，已锁定 ${Math.ceil(retryAfter / 60)} 分钟`,
        retryAfter,
      });
    }
    return fail(res, 401, '用户名或密码错误');
  }

  clearFailures(ip);
  const sid = createSession(user.id);
  const csrf = issueCsrfCookie(res);
  res.setHeader('set-cookie', [
    cookie(config.sessionCookie, sid, { maxAge: config.sessionTtlMs }),
    `${config.csrfCookie}=${csrf}; Path=/; SameSite=Lax${config.cookieSecure ? '; Secure' : ''}`,
  ]);
  return sendJson(res, 200, { ok: true, user: { id: user.id, username: user.username } });
}

async function handleLogout(req, res) {
  if (!checkCsrf(req)) return fail(res, 403, 'CSRF 校验失败，请刷新页面重试');
  const sid = parseCookies(req.headers.cookie || '')[config.sessionCookie];
  if (sid) db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
  res.setHeader('set-cookie', [
    cookie(config.sessionCookie, '', { maxAge: 0 }),
    `${config.csrfCookie}=; Path=/; Max-Age=0${config.cookieSecure ? '; Secure' : ''}`,
  ]);
  return sendJson(res, 200, { ok: true });
}

async function handleMe(req, res) {
  const csrf = parseCookies(req.headers.cookie || '')[config.csrfCookie] || issueCsrfCookie(res);
  const lockedUntil = checkLocked(clientIp(req));
  const lockRemainingMs = lockedUntil ? Math.max(0, lockedUntil - now()) : 0;
  const user = currentUser(req);
  if (!user) {
    return sendJson(res, 200, { ok: true, user: null, csrfToken: csrf, lockRemainingMs });
  }
  return sendJson(res, 200, {
    ok: true,
    user: { id: user.id, username: user.username, createdAt: user.created_at },
    csrfToken: csrf,
    lockRemainingMs,
  });
}

async function handlePage(req, res, page) {
  const user = currentUser(req);
  const target = user ? 'home.html' : 'login.html';
  if (page !== target) {
    res.writeHead(302, { location: '/' + target });
    return res.end();
  }
  return serveStatic(res, '/' + page);
}

async function handleProfile(req, res) {
  const user = currentUser(req);
  if (!user) return fail(res, 401, '请先登录');
  return sendJson(res, 200, { ok: true, user: { id: user.id, username: user.username, createdAt: user.created_at } });
}

async function handleDebugReset(req, res) {
  // 仅测试用：清空限流记录，避免验证脚本互相污染
  if (process.env.AUTH_DEMO_TEST !== '1') return fail(res, 404, '接口不存在');
  clearFailures(clientIp(req));
  clearRegisterQuota(clientIp(req));
  return sendJson(res, 200, { ok: true });
}

const apiRoutes = {
  '/api/me': { GET: handleMe },
  '/api/profile': { GET: handleProfile },
  '/api/login': { POST: handleLogin },
  '/api/register': { POST: handleRegister },
  '/api/logout': { POST: handleLogout },
  '/api/debug/reset-attempts': { POST: handleDebugReset },
};

async function route(req, res) {
  const { pathname } = new URL(req.url, 'http://localhost');
  const method = req.method;

  if (pathname.startsWith('/api/')) {
    const handlers = apiRoutes[pathname];
    if (!handlers) return fail(res, 404, '接口不存在');
    const handler = handlers[method];
    if (!handler) {
      res.setHeader('allow', Object.keys(handlers).join(', '));
      return fail(res, 405, '方法不允许');
    }
    return handler(req, res);
  }

  if (method !== 'GET') {
    res.setHeader('allow', 'GET');
    return fail(res, 405, '方法不允许');
  }
  if (pathname === '/') return handlePage(req, res, currentUser(req) ? 'home.html' : 'login.html');
  if (pathname === '/login.html' || pathname === '/home.html') return handlePage(req, res, pathname.slice(1));
  if (await serveStatic(res, pathname)) return;
  return send(res, 404, 'Not Found');
}

const server = http.createServer((req, res) => {
  route(req, res).catch(error => {
    const status = error.status || 500;
    if (status === 500) console.error(error);
    if (!res.headersSent) {
      // 请求体超限时提前响应，连接不再复用，避免客户端继续发送
      if (status === 413) res.setHeader('connection', 'close');
      fail(res, status, status === 500 ? '服务器内部错误' : error.message);
    } else {
      res.end();
    }
  });
});

// 定期清理过期会话
const sweep = setInterval(() => {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now());
}, 60 * 60 * 1000);
sweep.unref();

server.listen(config.port, config.host, () => {
  console.log(`认证演示已启动 → http://${config.host}:${config.port}`);
  console.log(`数据库：${config.databaseFile}`);
});
