// End-to-end browser verification for sign-up, sign-in, protected pages, sign-out, CSRF, and lockout.
import { chromium } from 'playwright';

const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const user = `demo_${Date.now().toString(36)}`;
const pass = 'Secret1234';
const results = [];
const check = (name, condition, detail = '') => {
  results.push({ name, ok: Boolean(condition), detail });
  console.log(`${condition ? 'PASS' : 'FAIL'}  ${name}${detail ? '  → ' + detail : ''}`);
};

// Use the installed Chrome instead of downloading a Playwright browser.
const browser = await chromium.launch({
  channel: process.env.BROWSER_CHANNEL || 'chrome',
});

// Reset rate limits so previous runs do not affect this run.
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
const context = await browser.newContext();
const page = await context.newPage();

// 1. Check page contents and the redirect chain when a signed-out user visits /.
const rootResponse = await page.goto(BASE + '/');
const rootUrl = page.url();
const rootBody = await page.content();
check(
  'Visiting / while signed out shows the sign-in page',
  rootResponse.request().redirectedFrom() !== null || rootBody.includes('id="login-form"'),
  `${rootUrl} / Redirect: ${rootResponse.request().redirectedFrom()?.url() ?? 'none'}`,
);

// 2. A signed-out visit to the profile redirects to sign-in.
await page.goto(BASE + '/home.html');
check('The profile is inaccessible while signed out', page.url().includes('/login.html'), page.url());

// 3. Reject weak passwords during registration.
await page.click('#tab-register');
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', '123');
await page.fill('#register-form [name=confirm]', '123');
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('at least'));
check('The server rejects a weak password', (await page.textContent('#register-message')).includes('at least'));

// 3b. The browser rejects mismatched passwords.
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass + 'x');
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('do not match'));
check('Password confirmation must match', true, await page.textContent('#register-message'));

// 4. Register with valid credentials.
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('Account created'));
check('Account created', true, await page.textContent('#register-message'));

// 5. Try signing in with the wrong password.
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
await page.fill('#login-form [name=username]', user);
await page.fill('#login-form [name=password]', 'WrongPass123');
await page.click('#login-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('message').textContent.includes('Incorrect username or password'));
check('The wrong password is rejected', true, await page.textContent('#message'));

// 6. A valid sign-in redirects to the profile.
await page.fill('#login-form [name=password]', pass);
await page.click('#login-form button[type=submit]');
await page.waitForURL('**/home.html');
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
check('Successful sign-in opens the profile', (await page.textContent('#username')) === user, await page.textContent('#username'));

// 7. Check cookie attributes.
const cookies = await context.cookies();
const sid = cookies.find(c => c.name === 'sid');
const csrf = cookies.find(c => c.name === 'csrf');
check('The session cookie is HttpOnly', sid?.httpOnly === true);
check('The session cookie uses SameSite=Lax', sid?.sameSite === 'Lax', sid?.sameSite);
check('The CSRF cookie is readable by scripts', csrf?.httpOnly === false);

// 8. A write with a session cookie but no CSRF header returns 403.
const noCsrf = await page.evaluate(async () => {
  const res = await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' });
  return res.status;
});
check('Writes without a CSRF header are rejected', noCsrf === 403, String(noCsrf));

// 9. Consecutive failures trigger the account lockout.
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
const attacker = await browser.newContext();
const attackerPage = await attacker.newPage();
await attackerPage.goto(BASE + '/login.html');
await attackerPage.evaluate(async user => {
  const token = document.cookie.split('; ').find(p => p.startsWith('csrf='))?.slice(5);
  window.__codes = [];
  for (let i = 0; i < 7; i += 1) {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-csrf-token': token },
      body: JSON.stringify({ username: user, password: 'wrong' + i }),
    });
    window.__codes.push(res.status);
  }
}, user);
const codes = await attackerPage.evaluate(() => window.__codes);
check('The fifth failure locks the account and returns 429', codes.at(-1) === 429 && codes[4] === 429, codes.join(','));

// 10. Even the correct password is rejected during lockout.
const lockedTry = await attackerPage.evaluate(async ([user, pass]) => {
  const token = document.cookie.split('; ').find(p => p.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: user, password: pass }),
  });
  return { status: res.status, body: await res.json() };
}, [user, pass]);
check('A locked account rejects the correct password', lockedTry.status === 429, JSON.stringify(lockedTry.body));

// 11. Sign out of the active session.
await page.bringToFront();
await page.click('#logout');
await page.waitForURL('**/login.html');
check('Sign-out returns to the sign-in page', page.url().includes('/login.html'));

// 12. The profile cannot be reached after sign-out.
await page.goto(BASE + '/home.html');
check('Protected pages are inaccessible after sign-out', page.url().includes('/login.html'), page.url());

// 13. Path traversal protection.
const traversal = await page.evaluate(async () => (await fetch('/..%2f..%2fpackage.json')).status);
check('Path traversal is blocked', traversal === 404, String(traversal));

// 14. Try registering a duplicate username.
await page.goto(BASE + '/login.html');
await page.click('#tab-register');
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('already taken'));
check('Duplicate usernames are rejected', true, await page.textContent('#register-message'));

// 15. Registration without a CSRF header returns 403.
const noCsrfRegister = await page.evaluate(async () => {
  const res = await fetch('/api/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'nocsrf' + Date.now().toString(36), password: 'Secret1234' }),
  });
  return res.status;
});
check('Registration requires a CSRF header', noCsrfRegister === 403, String(noCsrfRegister));

// 16. Unsupported methods return 405.
const wrongMethod = await page.evaluate(async () => (await fetch('/api/login')).status);
check('GET /api/login returns 405', wrongMethod === 405, String(wrongMethod));

// 17. Verify that a 72-byte prefix cannot authenticate as the full password.
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' }); // Clear the lockout from step 9.
const longUser = `long_${Date.now().toString(36)}`;
const longPass = `A1!${'x'.repeat(97)}`; // 100 characters, past bcrypt's 72-byte limit
const prefixPass = `A1!${'x'.repeat(69)}`; // Exactly 72 characters
const longCheck = await page.evaluate(async ([u, p, prefix]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const headers = { 'content-type': 'application/json', 'x-csrf-token': token };
  const reg = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: u, password: p }) });
  const short = await fetch('/api/login', { method: 'POST', headers, body: JSON.stringify({ username: u, password: prefix }) });
  const full = await fetch('/api/login', { method: 'POST', headers, body: JSON.stringify({ username: u, password: p }) });
  return { reg: reg.status, short: short.status, full: full.status };
}, [longUser, longPass, prefixPass]);
check('Long passwords are not truncated; a short prefix cannot sign in', longCheck.reg === 201 && longCheck.short === 401 && longCheck.full === 200,
  JSON.stringify(longCheck));

// 18. Reject non-ASCII usernames and passwords.
const rejected = await page.evaluate(async () => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const headers = { 'content-type': 'application/json', 'x-csrf-token': token };
  const badName = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: '\u3042\u3044\u3046', password: 'Secret1234' }) });
  const badPass = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: 'nonascii' + Date.now().toString(36), password: '\u3042\u3044\u3046\u3048\u304A\u304B\u304D\u304F' }) });
  return { name: badName.status, pass: badPass.status, nameBody: await badName.json(), passBody: await badPass.json() };
});
check('A non-ASCII username is rejected', rejected.name === 400, `${rejected.name} ${rejected.nameBody.message ?? ''}`);
check('A non-ASCII password is rejected', rejected.pass === 400, `${rejected.pass} ${rejected.passBody.message ?? ''}`);

await browser.close();

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length} tests: ${results.length - failed.length} passed, ${failed.length} failed`);
process.exit(failed.length ? 1 : 0);
