import { config } from './config.mjs';
import { openDatabase } from './db.mjs';
import { loginSignals, signalWindowMs } from './login-signals.mjs';
import {
  hashPassword, hashPasswordSync, verifyPassword, newSessionId, timingSafeEqual,
  validatePassword, validateUsername,
} from './security.mjs';
import { fail, sendError, sendJson } from './responses.mjs';

export function createSignetInstance({ dbPath, mode = 'multi' }) {
  if (typeof dbPath !== 'string' || !dbPath.trim()) throw new TypeError('dbPath must be a non-empty string.');
  if (mode !== 'multi' && mode !== 'single') throw new TypeError('mode must be multi or single.');
  const single = mode === 'single';
  const owner = 'site-owner';
  const db = openDatabase(dbPath);
  const now = () => Date.now();
  const setupRequired = () => !db.prepare('SELECT 1 FROM users LIMIT 1').get();
  try {
    writeTransaction(() => {
      const stored = db.prepare('SELECT mode FROM signet_mode WHERE id = 1').get();
      if (stored && stored.mode !== mode) throw new Error('Signet database mode does not match; use a separate database.');
      if (!stored) {
        if (single && !setupRequired()) throw new Error('Single mode requires a fresh Signet database.');
        db.prepare('INSERT INTO signet_mode (id, mode) VALUES (1, ?)').run(mode);
      }
    });
  } catch (error) {
    db.close();
    throw error;
  }
  // Match bcrypt cost for unknown usernames without asynchronous initialization.
  const fallbackPasswordHash = hashPasswordSync(newSessionId());
  let setupCode = single && setupRequired() ? newSessionId() : null;
  const setupExpiresAt = now() + 15 * 60 * 1000;
  if (setupCode) console.error(`Signet one-time setup code (valid for 15 minutes): ${setupCode}`);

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
        // Ignore malformed percent-encoded cookies rather than returning 500.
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

  // Double-submit CSRF: issue a script-readable CSRF cookie alongside the HttpOnly sid.
  // Writes require a matching header. Cross-site scripts cannot read the cookie.
  function issueCsrfCookie(res, token = newSessionId()) {
    res.setHeader('set-cookie', `${config.csrfCookie}=${token}; Path=/; SameSite=Lax${config.cookieSecure ? '; Secure' : ''}`);
    return token;
  }

  /* ---------------- Rate limits ---------------- */

  function writeTransaction(work) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function checkLocked(username, ip) {
    return db.prepare('SELECT locked_until FROM login_account_ip_attempts WHERE username = ? AND ip = ? AND locked_until > ?')
      .get(username, ip, now())?.locked_until ?? 0;
  }

  function recordFailure(username, ip) {
    const t = now();
    // Start at one after a window or lock expires. Concurrent failures do not extend a lock.
    const reset = 'locked_until > 0 OR first_at <= :cutoff';
    const failures = `CASE WHEN ${reset} THEN 1 ELSE failures + 1 END`;
    const row = db.prepare(`INSERT INTO login_account_ip_attempts (username, ip, failures, first_at, locked_until)
      VALUES (:username, :ip, 1, :t, CASE WHEN :max = 1 THEN :until ELSE 0 END)
      ON CONFLICT(username, ip) DO UPDATE SET
        failures = ${failures},
        first_at = CASE WHEN ${reset} THEN :t ELSE first_at END,
        locked_until = CASE WHEN (${failures}) >= :max THEN :until ELSE 0 END
      WHERE locked_until <= :t
      RETURNING locked_until`).get({
      username, ip, t, cutoff: t - config.loginWindowMs, max: config.loginMaxFailures,
      until: t + config.loginLockMs,
    });
    return row?.locked_until ?? checkLocked(username, ip);
  }

  function accountLockedUntil(username) {
    return db.prepare('SELECT locked_until FROM login_account_attempts WHERE username = ? AND locked_until > ?')
      .get(username, now())?.locked_until ?? 0;
  }

  function recordAccountFailure(username) {
    const t = now();
    // Count every failure for this username regardless of source IP. An expired lock restarts the count.
    const failures = 'CASE WHEN locked_until > 0 THEN 1 ELSE failures + 1 END';
    const row = db.prepare(`INSERT INTO login_account_attempts (username, failures, first_at, locked_until)
      VALUES (:username, 1, :t, CASE WHEN :max = 1 THEN :until ELSE 0 END)
      ON CONFLICT(username) DO UPDATE SET
        failures = ${failures},
        first_at = CASE WHEN locked_until > 0 THEN :t ELSE first_at END,
        locked_until = CASE WHEN (${failures}) >= :max THEN :until ELSE 0 END
      WHERE locked_until <= :t
      RETURNING locked_until`).get({
      username, t, max: config.loginAccountMaxFailures, until: t + config.loginAccountLockMs,
    });
    return row?.locked_until ?? accountLockedUntil(username);
  }

  function clearAccountFailures(username) {
    db.prepare('DELETE FROM login_account_attempts WHERE username = ?').run(username);
  }

  // Reserve a slot before bcrypt without holding a database lock during the check.
  // Expiry lets a crashed process relinquish its reservations.
  const loginReservationTtlMs = 15 * 60 * 1000;

  function reserveLoginSlot(username, ip) {
    return writeTransaction(() => {
      const t = now();
      const attempt = db.prepare(`SELECT failures, first_at, locked_until
        FROM login_account_ip_attempts WHERE username = ? AND ip = ?`).get(username, ip);
      if (attempt?.locked_until > t) return { until: attempt.locked_until };
      const failures = attempt && !attempt.locked_until && attempt.first_at > t - config.loginWindowMs
        ? attempt.failures : 0;
      const { count: pending } = db.prepare(`SELECT COUNT(*) AS count FROM login_account_ip_pending
        WHERE username = ? AND ip = ? AND expires_at > ?`).get(username, ip, t);
      if (failures + pending >= config.loginMaxFailures) return { until: t + 1000 };

      const id = newSessionId();
      db.prepare('INSERT INTO login_account_ip_pending (id, username, ip, expires_at) VALUES (?, ?, ?, ?)')
        .run(id, username, ip, t + loginReservationTtlMs);
      return { id };
    });
  }

  function releaseLoginSlot(id) {
    return db.prepare('DELETE FROM login_account_ip_pending WHERE id = ? RETURNING expires_at').get(id);
  }

  function finishLoginSlot(id, username, ip, matched) {
    return writeTransaction(() => {
      const reservation = releaseLoginSlot(id);
      if (!reservation || reservation.expires_at <= now()) return now() + 1000;
      if (!matched) return recordFailure(username, ip);

      const lockedUntil = checkLocked(username, ip);
      if (lockedUntil) return lockedUntil;
      db.prepare('DELETE FROM login_account_ip_attempts WHERE username = ? AND ip = ?').run(username, ip);
      return 0;
    });
  }

  function takeLoginIpSlot(ip) {
    const t = now();
    const allowed = db.prepare(`INSERT INTO login_ip_attempts (ip, count, expires_at)
      VALUES (:ip, 1, :expires)
      ON CONFLICT(ip) DO UPDATE SET
        count = CASE WHEN expires_at <= :t THEN 1 ELSE count + 1 END,
        expires_at = CASE WHEN expires_at <= :t THEN :expires ELSE expires_at END
      WHERE expires_at <= :t OR count < :max
      RETURNING count`).get({ ip, t, expires: t + config.loginIpWindowMs, max: config.loginIpMax });
    if (allowed) return 0;
    return db.prepare('SELECT expires_at FROM login_ip_attempts WHERE ip = ?').get(ip)?.expires_at ?? 0;
  }

  function loginRateLimited(res, until, scope) {
    const retryAfter = Math.max(1, Math.ceil((until - now()) / 1000));
    res.setHeader('retry-after', retryAfter);
    const subject = scope === 'account' ? 'Too many sign-in attempts for this account' : 'Too many sign-in requests from this network';
    return sendJson(res, 429, {
      ok: false, message: `${subject}. Try again in ${retryAfter}s.`, retryAfter, scope,
    });
  }

  // Limit successful registrations within the window.
  function registerQuotaRemaining(ip, t = now()) {
    const row = db.prepare('SELECT count, first_at FROM register_attempts WHERE ip = ?').get(ip);
    if (!row || t - row.first_at >= config.registerWindowMs) return 0;
    return row.count >= config.registerMaxPerWindow ? row.first_at + config.registerWindowMs - t : 0;
  }

  function registerRateLimited(res, remaining) {
    const retryAfter = Math.ceil(remaining / 1000);
    res.setHeader('retry-after', retryAfter);
    return sendJson(res, 429, {
      ok: false,
      message: `Too many registration requests. Try again in ${Math.ceil(remaining / 60000)}m.`,
      retryAfter,
    });
  }

  function consumeRegisterQuota(ip, t) {
    const row = db.prepare('SELECT count, first_at FROM register_attempts WHERE ip = ?').get(ip);
    if (!row || t - row.first_at >= config.registerWindowMs) {
      db.prepare(`INSERT INTO register_attempts (ip, count, first_at) VALUES (?, 1, ?)
        ON CONFLICT(ip) DO UPDATE SET count = 1, first_at = excluded.first_at`).run(ip, t);
      return;
    }
    db.prepare('UPDATE register_attempts SET count = count + 1 WHERE ip = ?').run(ip);
  }

  /* ---------------- Sessions ---------------- */

  function createSession(userId) {
    const sid = newSessionId();
    const t = now();
    db.prepare('INSERT INTO sessions (sid, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
      .run(sid, userId, t, t + config.sessionTtlMs);
    return sid;
  }

  function issueSessionCookies(res, sid) {
    res.setHeader('set-cookie', [
      cookie(config.sessionCookie, sid, { maxAge: config.sessionTtlMs }),
      `${config.csrfCookie}=${newSessionId()}; Path=/; SameSite=Lax${config.cookieSecure ? '; Secure' : ''}`,
    ]);
  }

  function currentSession(req) {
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

  function getUser(req) {
    const row = currentSession(req);
    return row ? { id: row.id, username: row.username, createdAt: row.created_at } : null;
  }

  function checkCsrf(req) {
    const cookies = parseCookies(req.headers.cookie || '');
    const cookieToken = cookies[config.csrfCookie];
    const headerToken = req.headers[config.csrfHeader];
    return Boolean(cookieToken && headerToken && timingSafeEqual(cookieToken, headerToken));
  }

  /* ---------------- Request bodies ---------------- */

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
          // Do not destroy the socket before sending the 413 response.
          // Keep draining the request while the router sends the response.
          settle(reject, Object.assign(new Error('Request body is too large.'), { status: 413 }));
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
          settle(reject, Object.assign(new Error('Request body must be valid JSON.'), { status: 400 }));
        }
      });
      req.on('error', error => settle(reject, error));
    });
  }

  // IPv6 clients are keyed by /64: rotating the low 64 bits must not grant a fresh quota.
  function normalizeIp(raw) {
    const addr = String(raw || '').trim();
    if (!addr) return 'unknown';
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(addr);
    if (mapped) return mapped[1];
    if (!addr.includes(':')) return addr;

    const clean = addr.split('%')[0];
    const gap = clean.indexOf('::');
    const head = gap === -1 ? clean : clean.slice(0, gap);
    const tail = gap === -1 ? '' : clean.slice(gap + 2);
    const groupsOf = (part, embed) => {
      const groups = part ? part.split(':').filter(Boolean) : [];
      const last = groups.at(-1);
      if (embed && last && last.includes('.')) {
        const [a, b, c, d] = last.split('.').map(Number);
        groups.splice(-1, 1, ((a << 8) | b).toString(16), ((c << 8) | d).toString(16));
      }
      return groups;
    };
    const headGroups = groupsOf(head, gap === -1);
    const tailGroups = groupsOf(tail, true);
    const zeros = Math.max(0, 8 - headGroups.length - tailGroups.length);
    const groups = [...headGroups, ...Array(zeros).fill('0'), ...tailGroups];
    return `${groups.slice(0, 4).join(':')}::/64`;
  }

  const ipToNumber = ip => {
    const octets = ip.split('.').map(Number);
    if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  };

  function isTrustedProxy(address) {
    const ip = address.startsWith('::ffff:') ? address.slice(7) : address;
    if (!ip || ip.includes(':')) return false;
    const value = ipToNumber(ip);
    if (value === null) return false;
    return config.trustedProxies.some(({ network, bits }) => bits === 0 || ((value ^ network) >>> (32 - bits)) === 0);
  }

  // Trust CF-Connecting-IP only when the peer is a configured proxy; otherwise use the socket address.
  const clientIp = req => {
    const peer = req.socket.remoteAddress || '';
    if (!isTrustedProxy(peer)) return normalizeIp(peer);
    const real = req.headers['cf-connecting-ip'];
    if (typeof real === 'string' && real.trim()) return normalizeIp(real);
    return normalizeIp(peer);
  };

  /* ---------------- Routes ---------------- */

  async function handleSetup(req, res) {
    if (!checkCsrf(req)) return fail(res, 403, 'CSRF check failed. Refresh the page and try again.');
    if (!setupRequired()) return fail(res, 409, 'Setup is already complete.');
    const ipUntil = takeLoginIpSlot(clientIp(req));
    if (ipUntil) return loginRateLimited(res, ipUntil, 'ip');
    const { code, password } = (await readJson(req)) ?? {};
    if (!setupCode || now() >= setupExpiresAt || typeof code !== 'string' || !timingSafeEqual(code, setupCode)) {
      return fail(res, 401, 'Invalid or expired setup code.');
    }
    const error = validatePassword(password);
    if (error) return fail(res, 400, error);

    const hash = await hashPassword(password);
    const result = writeTransaction(() => {
      if (!setupRequired()) return null;
      if (now() >= setupExpiresAt) return { expired: true };
      const { lastInsertRowid: id } = db.prepare('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)')
        .run(owner, hash, now());
      return { id, sid: createSession(id) };
    });
    if (!result) return fail(res, 409, 'Setup is already complete.');
    if (result.expired) return fail(res, 401, 'Invalid or expired setup code.');
    setupCode = null;
    issueSessionCookies(res, result.sid);
    return sendJson(res, 201, { ok: true, user: { id: result.id, username: owner } });
  }

  async function handlePasswordChange(req, res) {
    if (!checkCsrf(req)) return fail(res, 403, 'CSRF check failed. Refresh the page and try again.');
    const session = currentSession(req);
    if (!session) return fail(res, 401, 'Sign in first.');
    const ip = clientIp(req);
    const ipUntil = takeLoginIpSlot(ip);
    if (ipUntil) return loginRateLimited(res, ipUntil, 'ip');
    const { currentPassword, newPassword } = (await readJson(req)) ?? {};
    const error = validatePassword(newPassword);
    if (error) return fail(res, 400, error);
    const { password_hash: hash } = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(session.id);

    const reservation = reserveLoginSlot(owner, ip);
    if (reservation.until) return loginRateLimited(res, reservation.until, 'account');
    let matched, until;
    try {
      matched = typeof currentPassword === 'string' && await verifyPassword(currentPassword, hash);
      until = finishLoginSlot(reservation.id, owner, ip, matched);
    } catch (error) {
      releaseLoginSlot(reservation.id);
      throw error;
    }
    if (until) return loginRateLimited(res, until, 'account');
    if (!matched) return fail(res, 401, 'Incorrect current password.');

    const newHash = await hashPassword(newPassword);
    const sid = writeTransaction(() => {
      if (!currentSession(req)) return null;
      const { changes } = db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?')
        .run(newHash, session.id, hash);
      if (!changes) return null;
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(session.id);
      return createSession(session.id);
    });
    if (!sid) return fail(res, 401, 'Sign in again.');
    issueSessionCookies(res, sid);
    return sendJson(res, 200, { ok: true });
  }

  async function handleRegister(req, res) {
    if (single) return fail(res, 404, 'Registration is disabled.');
    if (!checkCsrf(req)) return fail(res, 403, 'CSRF check failed. Refresh the page and try again.');

    const ip = clientIp(req);
    const quotaRemaining = registerQuotaRemaining(ip);
    if (quotaRemaining) return registerRateLimited(res, quotaRemaining);

    const { username, password } = await readJson(req);
    const nameError = validateUsername(username);
    if (nameError) return fail(res, 400, nameError);
    const passError = validatePassword(password);
    if (passError) return fail(res, 400, passError);

    const name = username.trim();
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(name)) return fail(res, 409, 'That username is already taken.');

    const hash = await hashPassword(password);
    // The initial check can become stale while hashing. Commit the account and quota together.
    const { remaining, created } = writeTransaction(() => {
      const t = now();
      const remaining = registerQuotaRemaining(ip, t);
      if (remaining) return { remaining };
      const inserted = db.prepare(`INSERT INTO users (username, password_hash, created_at)
        VALUES (?, ?, ?) ON CONFLICT(username) DO NOTHING`).run(name, hash, t);
      if (inserted.changes) consumeRegisterQuota(ip, t);
      return { created: inserted.changes > 0 };
    });
    if (remaining) return registerRateLimited(res, remaining);
    if (!created) return fail(res, 409, 'That username is already taken.');
    return sendJson(res, 201, { ok: true, message: 'Account created. Sign in to continue.' });
  }

  function recordLoginEvent(occurredAt, account, ip, result) {
    const { lastInsertRowid } = db.prepare(`INSERT INTO login_events (occurred_at, username, ip, result)
      VALUES (?, ?, ?, ?)`).run(occurredAt, account, ip, result);
    if (!account || result === 'success') return;

    const attempts = db.prepare(`SELECT occurred_at, username FROM login_events
      WHERE ip = ? AND occurred_at BETWEEN ? AND ? AND username IS NOT NULL AND result <> 'success'
      ORDER BY occurred_at DESC, id DESC LIMIT 60`).all(ip, occurredAt - signalWindowMs, occurredAt);
    const signals = loginSignals(attempts, occurredAt);
    if (!signals.length) return;
    const insert = db.prepare('INSERT INTO login_risk_signals (login_event_id, signal) VALUES (?, ?)');
    for (const signal of signals) insert.run(lastInsertRowid, signal);
  }

  async function handleLogin(req, res) {
    // Use arrival time so bcrypt completion order does not determine request cadence.
    const occurredAt = now();
    if (!checkCsrf(req)) return fail(res, 403, 'CSRF check failed. Refresh the page and try again.');

    const { username, password } = (await readJson(req)) ?? {};
    const ip = clientIp(req);
    const account = single ? owner : validateUsername(username) ? null : username.trim();
    const recordFailureEvent = result => writeTransaction(() => recordLoginEvent(occurredAt, account, ip, result));
    const rateLimited = (until, scope) => {
      recordFailureEvent(scope === 'ip' ? 'ip_rate_limited' : 'account_rate_limited');
      return loginRateLimited(res, until, scope);
    };
    const invalidCredentials = () => {
      recordFailureEvent('invalid_credentials');
      return fail(res, 401, single ? 'Incorrect password.' : 'Incorrect username or password.');
    };

    const ipUntil = takeLoginIpSlot(ip);
    if (ipUntil) return rateLimited(ipUntil, 'ip');
    if (!account) return invalidCredentials();

    // In single mode, a source can only lock out its own address group.
    if (!single) {
      const accountUntil = accountLockedUntil(account);
      if (accountUntil) return rateLimited(accountUntil, 'account');
    }

    const reservation = reserveLoginSlot(account, ip);
    if (reservation.until) return rateLimited(reservation.until, 'account');

    let user, matched, until;
    try {
      user = db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get(account);
      // Use the same bcrypt cost and rate limit for unknown usernames.
      const hash = user?.password_hash ?? fallbackPasswordHash;
      const verified = await verifyPassword(single && typeof password !== 'string' ? '' : String(password ?? ''), hash);
      matched = Boolean(user && verified);
      until = finishLoginSlot(reservation.id, account, ip, matched);
    } catch (error) {
      releaseLoginSlot(reservation.id);
      throw error;
    }
    if (!single && !matched) {
      const lockUntil = recordAccountFailure(account);
      if (lockUntil) return rateLimited(lockUntil, 'account');
    }
    if (until) return rateLimited(until, 'account');
    if (!matched) return invalidCredentials();
    const sid = writeTransaction(() => {
      // A password change can commit while bcrypt is checking the old password.
      if (single && !db.prepare('SELECT 1 FROM users WHERE id = ? AND password_hash = ?').get(user.id, user.password_hash)) {
        return null;
      }
      const sid = createSession(user.id);
      recordLoginEvent(occurredAt, account, ip, 'success');
      if (!single) clearAccountFailures(account);
      return sid;
    });
    if (!sid) return invalidCredentials();
    issueSessionCookies(res, sid);
    return sendJson(res, 200, { ok: true, user: { id: user.id, username: user.username } });
  }

  async function handleLogout(req, res) {
    if (!checkCsrf(req)) return fail(res, 403, 'CSRF check failed. Refresh the page and try again.');
    const sid = parseCookies(req.headers.cookie || '')[config.sessionCookie];
    if (sid) db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
    res.setHeader('set-cookie', [
      cookie(config.sessionCookie, '', { maxAge: 0 }),
      `${config.csrfCookie}=; Path=/; Max-Age=0${config.cookieSecure ? '; Secure' : ''}`,
    ]);
    return sendJson(res, 200, { ok: true });
  }

  async function handleLogoutAll(req, res) {
    if (!checkCsrf(req)) return fail(res, 403, "CSRF check failed. Refresh the page and try again.");
    const user = getUser(req);
    if (!user) return fail(res, 401, "Sign in first.");
    const { changes } = writeTransaction(() => db.prepare("DELETE FROM sessions WHERE user_id = ?").run(user.id));
    res.setHeader("set-cookie", [
      cookie(config.sessionCookie, "", { maxAge: 0 }),
      `${config.csrfCookie}=; Path=/; Max-Age=0${config.cookieSecure ? "; Secure" : ""}`,
    ]);
    return sendJson(res, 200, { ok: true, revoked: changes });
  }

  async function handleMe(req, res) {
    const csrf = parseCookies(req.headers.cookie || '')[config.csrfCookie] || issueCsrfCookie(res);
    const user = getUser(req);
    return sendJson(res, 200, {
      ok: true,
      user,
      csrfToken: csrf,
      ...(single ? { setupRequired: setupRequired() } : {}),
    });
  }

  async function handleProfile(req, res) {
    const user = getUser(req);
    if (!user) return fail(res, 401, 'Sign in first.');
    return sendJson(res, 200, { ok: true, user });
  }

  const apiRoutes = {
    '/api/me': { GET: handleMe },
    '/api/profile': { GET: handleProfile },
    '/api/login': { POST: handleLogin },
    '/api/register': { POST: handleRegister },
    '/api/logout': { POST: handleLogout },
    '/api/logout-all': { POST: handleLogoutAll },
    ...(single ? {
      '/api/setup': { POST: handleSetup },
      '/api/password': { POST: handlePasswordChange },
    } : {}),
  };

  const sweepIntervalMs = 60 * 60 * 1000;
  let nextSweep = now() + sweepIntervalMs;

  function sweepExpired() {
    const t = now();
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(t);
    db.prepare('DELETE FROM login_ip_attempts WHERE expires_at <= ?').run(t);
    db.prepare('DELETE FROM login_account_ip_pending WHERE expires_at <= ?').run(t);
    db.prepare('DELETE FROM login_account_ip_attempts WHERE locked_until <= ? AND first_at <= ?')
      .run(t, t - config.loginWindowMs);
    nextSweep = t + sweepIntervalMs;
  }

  async function handle(req, res) {
    let pathname;
    try {
      ({ pathname } = new URL(req.url, 'http://localhost'));
    } catch {
      return false;
    }
    if (!Object.hasOwn(apiRoutes, pathname)) return false;
    const handlers = apiRoutes[pathname];
    if (!Object.hasOwn(handlers, req.method)) {
      res.setHeader('allow', Object.keys(handlers).join(', '));
      fail(res, 405, 'Method not allowed.');
      return true;
    }
    if (now() >= nextSweep) sweepExpired();
    try {
      await handlers[req.method](req, res);
    } catch (error) {
      if (error.status !== 400 && error.status !== 413) throw error;
      sendError(res, error);
    }
    return true;
  }

  return { handle, getUser, sweepExpired };
}
