// Security regression tests for previously fixed edge cases.
// Start the server with AUTH_DEMO_TEST=1 so these tests can reset rate limits.
const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const tag = Date.now().toString(36);
const pass = 'Secret1234';
const results = [];
const statuses = [];

const jar = {};
function absorb(res) {
  for (const line of res.headers.getSetCookie?.() ?? []) {
    const [pair] = line.split(';');
    const index = pair.indexOf('=');
    if (index < 0) continue;
    jar[pair.slice(0, index).trim()] = pair.slice(index + 1).trim();
  }
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) headers['content-type'] = 'application/json';
  const cookie = options.cookie ?? Object.entries(jar).map(([name, value]) => `${name}=${value}`).join('; ');
  if (cookie) headers.cookie = cookie;
  const res = await fetch(BASE + path, {
    method: options.method || 'GET',
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    redirect: 'manual',
  });
  statuses.push(res.status);
  absorb(res);
  return { status: res.status, text: await res.text() };
}

function record(name, ok, detail = '') {
  results.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  → ${detail}` : ''}`);
}

const reset = () => fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });

async function loginTiming(username) {
  const start = process.hrtime.bigint();
  const response = await request('/api/login', {
    method: 'POST',
    body: { username, password: 'WrongPass123' },
    headers: { 'x-csrf-token': jar.csrf || '' },
  });
  return { ms: Number(process.hrtime.bigint() - start) / 1e6, ...response };
}

const median = values => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};

async function main() {
  const mode = await reset();
  if (mode.status === 404) {
    console.error('Start the server with AUTH_DEMO_TEST=1 to reset rate limits.');
    process.exit(2);
  }
  if (mode.status !== 200) {
    console.error(`Rate-limit reset failed: HTTP ${mode.status}`);
    process.exit(2);
  }

  const me = await request('/api/me');
  if (me.status !== 200 || !jar.csrf) {
    console.error(`Could not get a CSRF token: HTTP ${me.status} ${me.text}`);
    process.exit(2);
  }

  const user = `sec_${tag}`;
  const registered = await request('/api/register', {
    method: 'POST',
    body: { username: user, password: pass },
    headers: { 'x-csrf-token': jar.csrf },
  });
  if (registered.status !== 201) {
    console.error(`Could not create the test account: HTTP ${registered.status} ${registered.text}`);
    process.exit(2);
  }

  // 1. Timing: unknown usernames should incur a comparable bcrypt cost.
  const existingTimes = [];
  const missingTimes = [];
  for (let i = 0; i < 3; i += 1) {
    existingTimes.push((await loginTiming(user)).ms);
    missingTimes.push((await loginTiming(`missing_${tag}_${i}`)).ms);
    await reset();
  }
  const existingMedian = median(existingTimes);
  const missingMedian = median(missingTimes);
  record(
    'Unknown usernames are not substantially faster to check',
    missingMedian >= Math.max(50, existingMedian * 0.5),
    `Existing: ${existingMedian.toFixed(0)}ms / missing: ${missingMedian.toFixed(0)}ms`,
  );

  // 2. Concurrent duplicate registrations: one success and the rest 409, not 500.
  await reset();
  const duplicateUser = `dup_${tag}`;
  const duplicateResponses = await Promise.all(Array.from({ length: 4 }, () => request('/api/register', {
    method: 'POST',
    body: { username: duplicateUser, password: pass },
    headers: { 'x-csrf-token': jar.csrf },
  })));
  const duplicateCodes = duplicateResponses.map(response => response.status).sort();
  record(
    'Only one concurrent registration succeeds; the rest return 409',
    duplicateCodes.filter(code => code === 201).length === 1 &&
      duplicateCodes.filter(code => code === 409).length === 3,
    duplicateCodes.join(','),
  );
  await reset();

  // 3. A malformed cookie must not cause a 500.
  const badCookie = await request('/api/me', { cookie: 'sid=%' });
  let badCookieUser;
  try {
    badCookieUser = JSON.parse(badCookie.text).user;
  } catch {
    badCookieUser = undefined;
  }
  record(
    'A malformed cookie is treated as signed out, not as a server error',
    badCookie.status === 200 && badCookieUser === null,
    `HTTP ${badCookie.status} ${badCookie.text.slice(0, 80)}`,
  );

  // 4. Treat malformed percent encoding as a missing static path.
  const badPath = await request('/%E0%A4%A');
  record('Malformed URL encoding returns 404, not 500', badPath.status === 404, `HTTP ${badPath.status}`);

  // 5. An oversized body should return 413 instead of resetting the connection.
  let oversized;
  try {
    oversized = await request('/api/register', {
      method: 'POST',
      body: { username: `big_${tag}`, password: 'x'.repeat(9000) },
      headers: { 'x-csrf-token': jar.csrf },
    });
    record('An oversized request returns 413 without resetting the connection', oversized.status === 413, `HTTP ${oversized.status} ${oversized.text.slice(0, 80)}`);
  } catch (error) {
    record('An oversized request returns 413 without resetting the connection', false, `Request failed: ${error.message}`);
  }

  // 6. An account lockout must not affect other accounts on the same IP.
  await reset();
  const login = (username, password) => request('/api/login', {
    method: 'POST', body: { username, password }, headers: { 'x-csrf-token': jar.csrf },
  });
  const failures = [];
  for (let i = 0; i < 5; i += 1) failures.push(await login(user, 'WrongPass123'));
  const lock = JSON.parse(failures.at(-1).text);
  record('The fifth failure locks the account for five minutes',
    failures.map(result => result.status).join(',') === '401,401,401,401,429' &&
      lock.scope === 'account' && lock.retryAfter >= 299 && lock.retryAfter <= 300,
    failures.at(-1).text);
  const lockedUser = await login(` ${user} `, pass);
  record('A locked account rejects the correct password', lockedUser.status === 429);
  const otherUser = await login(duplicateUser, pass);
  record('Another account on the same IP can still sign in', otherUser.status === 200, otherUser.text);
  await reset();

  // Count only successful registrations, even when requests overlap.
  const registrations = await Promise.all(Array.from({ length: 12 }, (_, i) => request('/api/register', {
    method: 'POST', body: { username: `quota_${tag}_${i}`, password: pass },
    headers: { 'x-csrf-token': jar.csrf },
  })));
  const registrationCodes = registrations.map(result => result.status);
  record('Concurrent registration stays within the default quota',
    registrationCodes.filter(code => code === 201).length === 10 &&
      registrationCodes.filter(code => code === 429).length === 2,
    registrationCodes.join(','));

  // A short retry means the request was refused before password verification.
  const parallelLogins = await Promise.all(Array.from({ length: 12 }, () => login(user, 'WrongPass123')));
  const loginCodes = parallelLogins.map(result => result.status);
  const retryTimes = parallelLogins.filter(result => result.status === 429)
    .map(result => JSON.parse(result.text).retryAfter);
  record('Concurrent sign-ins reserve slots before password verification',
    loginCodes.filter(code => code === 401).length === 4 && retryTimes.length === 8 &&
      retryTimes.includes(1) && retryTimes.some(seconds => seconds >= 299 && seconds <= 300),
    `${loginCodes.join(',')} / Retry: ${retryTimes.join(',')}`);
  await reset();

  // No request in this suite should return 500.
  record('No 500 responses during the regression run', !statuses.includes(500), statuses.join(','));

  const failed = results.filter(result => !result.ok);
  console.log(`\n${results.length} tests: ${results.length - failed.length} passed, ${failed.length} failed`);
  if (failed.length) {
    for (const item of failed) console.log(`- ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
  }
  process.exit(failed.length ? 1 : 0);
}

main().catch(error => {
  console.error('Could not run tests:', error);
  process.exit(2);
});
