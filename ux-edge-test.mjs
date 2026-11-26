// Browser edge cases: input bounds, repeat submissions, Back navigation, and XSS.
import { chromium } from 'playwright';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));

const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const tag = Date.now().toString(36);
const results = [];
const record = (name, ok, detail = '') => {
  results.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  → ${detail}` : ''}`);
};
const reset = () => fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
const { DatabaseSync } = await import('node:sqlite');
const dbPath = process.env.AUTH_DEMO_DB || path.join(DIR, 'data', 'auth-demo.db');
const db = new DatabaseSync(dbPath);

// The short username generator has a small namespace and may collide across runs.
// Pick an unused name so the boundary tests are repeatable.
function freeName(length) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  for (;;) {
    const name = Array.from(crypto.randomBytes(length), byte => alphabet[byte % alphabet.length]).join('');
    if (!db.prepare('SELECT 1 FROM users WHERE username = ?').get(name)) return name;
  }
}

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome' });
const context = await browser.newContext({ viewport: { width: 900, height: 760 }, locale: 'en-US' });
const page = await context.newPage();

async function apiRegister(user, password) {
  return page.evaluate(async ([u, p]) => {
    const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
    const res = await fetch('/api/register', {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
      body: JSON.stringify({ username: u, password: p }),
    });
    return { status: res.status, body: await res.json() };
  }, [user, password]);
}
async function apiLogin(user, password) {
  return page.evaluate(async ([u, p]) => {
    const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
    const res = await fetch('/api/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
      body: JSON.stringify({ username: u, password: p }),
    });
    return { status: res.status, body: await res.json() };
  }, [user, password]);
}

await reset();
await page.goto(BASE + '/login.html');

// 1. Username bounds (use unique names to avoid collisions with previous runs).
const nameCases = [
  ['2 characters', 'ab', false],
  ['3 characters', freeName(3), true],
  ['32 characters', (`u${tag}x`.padEnd(32, 'y')).slice(0, 32), true],
  ['33 characters', 'a'.repeat(33), false],
  ['with spaces', 'a b c', false],
  ['with markup characters', 'ab<script>', false],
  ['with non-ASCII characters', '\u3042\u3044\u3046', false],
  ['with periods and hyphens', `a.b-c_${tag.slice(-3)}`, true],
  ['with an @ sign', 'ab@cd', false],
];
for (const [label, name, shouldPass] of nameCases) {
  const r = await apiRegister(name, 'Secret1234');
  const passed = r.status === 201;
  record(`Username ${label}`, passed === shouldPass, `HTTP ${r.status} ${r.body.message ?? ''}`);
}
// 2. Trim whitespace around usernames before storing them.
const r1 = await apiRegister(` trimedge${tag} `, 'Secret1234');
const loginTrim = await apiLogin(`trimedge${tag}`, 'Secret1234');
record('Leading and trailing whitespace is removed from usernames', r1.status === 201 && loginTrim.status === 200, `Register ${r1.status} / sign in ${loginTrim.status}`);

// 3. Password bounds.
const pwdCases = [
  ['exactly 8 characters', 'Zq7Lm2Pk', true],
  ['7 characters', 'Abc1234', false],
  ['with non-ASCII characters', '\u3042\u3044\u3046\u3048\u304A\u304B\u304D\u304F', false],
  ['with spaces', 'Abc 1234', false],
  ['with ASCII symbols', 'Zq7!m2@P', true],
  ['common weak password', 'password1', false],
  ['one repeated character', 'zzzzzzzz', false],
];
for (const [index, [label, pwd, shouldPass]] of pwdCases.entries()) {
  const r = await apiRegister(`pwcase${index}_${tag}`, pwd);
  record(`Password ${label}`, (r.status === 201) === shouldPass, `HTTP ${r.status} ${r.body.message ?? ''}`);
}
// Reject passwords containing spaces rather than trimming them.
await reset();
const spaceUser = `sp_${tag}`;
const spaceReg = await apiRegister(spaceUser, ' Abc1234 ');
record('Passwords containing spaces are rejected', spaceReg.status === 400, `HTTP ${spaceReg.status} ${spaceReg.body.message ?? ''}`);

// 4. Concurrent logins for one account can create separate sessions.
await reset();
const multiUser = `multi_${tag}`;
await apiRegister(multiUser, 'Secret1234');
const c1 = await browser.newContext();
const c2 = await browser.newContext();
for (const ctx of [c1, c2]) {
  const p = await ctx.newPage();
  await p.goto(BASE + '/login.html');
  await p.evaluate(async u => {
    const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
    await fetch('/api/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
      body: JSON.stringify({ username: u, password: 'Secret1234' }),
    });
  }, multiUser);
}
const sessionCount = db.prepare('SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = ?').get(multiUser).n;
record('The same account can sign in on two browsers at once', sessionCount === 2, `Sessions: ${sessionCount}`);
// Signing out of one session leaves the other active.
const p1 = c1.pages()[0];
await p1.evaluate(async () => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  await fetch('/api/logout', { method: 'POST', headers: { 'x-csrf-token': token } });
});
const p2 = c2.pages()[0];
const stillIn = await p2.evaluate(async () => (await (await fetch('/api/me')).json()).user?.username);
record('Signing out of one session does not affect the other', stillIn === multiUser, String(stillIn));
await c1.close();
await c2.close();

// 5. Repeated clicks on the sign-in button.
await reset();
await page.context().clearCookies();
const dblUser = `dbl_${tag}`;
await page.goto(BASE + '/login.html');
await page.waitForFunction(() => document.cookie.includes('csrf='), null, { timeout: 10000 });
await apiRegister(dblUser, 'Secret1234');
await page.fill('#login-form [name=username]', dblUser);
await page.fill('#login-form [name=password]', 'Secret1234');
const before = db.prepare('SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = ?').get(dblUser).n;
await page.evaluate(() => {
  const button = document.querySelector('#login-form button[type=submit]');
  button.click();
  button.click();
  button.click();
});
await page.waitForTimeout(1500);
const after = db.prepare('SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.username = ?').get(dblUser).n;
record('Repeated sign-in clicks create only one session', after - before === 1, `${after - before} new sessions`);

// 6. Browser Back after signing out.
await page.click('#logout');
await page.waitForURL('**/login.html');
await page.goBack();
await page.waitForTimeout(600);
const backUrl = page.url();
const backHasProfile = await page.locator('#username').count();
record('Back does not reveal profile details after sign-out', backUrl.includes('/login.html') || backHasProfile === 0, backUrl);

// 7. Direct access to a protected page while signed out.
const fresh = await browser.newContext();
const fp = await fresh.newPage();
await fp.goto(BASE + '/home.html');
record('Accessing home.html while signed out redirects', fp.url().includes('/login.html'), fp.url());
const apiStatus = await fp.evaluate(async () => (await fetch('/api/profile')).status);
record('/api/profile returns 401 while signed out', apiStatus === 401, String(apiStatus));
await fresh.close();

// 8. Paste into the password field with the real clipboard and Ctrl+V.
await page.goto(BASE + '/login.html');
await context.grantPermissions(['clipboard-read', 'clipboard-write']);
await page.fill('#login-form [name=username]', dblUser);
await page.evaluate(() => navigator.clipboard.writeText('Secret1234'));
await page.locator('#login-form [name=password]').focus();
await page.keyboard.press('Control+V');
await page.waitForTimeout(200);
const pasted = await page.inputValue('#login-form [name=password]');
record('The password field supports pasting', pasted === 'Secret1234', pasted ? `Pasted ${pasted.length} characters` : 'Paste failed');

// 9. Registration tab order.
await page.reload();
await page.click('#tab-register');
await page.focus('#register-form [name=username]');
await page.keyboard.press('Tab');
record('Tab moves from username to password on the registration form', await page.evaluate(() => document.activeElement?.name === 'password'));

// 10. Accessible validation messages.
const a11y = await page.evaluate(() => {
  const el = document.getElementById('message');
  return { role: el.getAttribute('role'), live: el.getAttribute('aria-live') };
});
record('The message area uses role=status for screen readers', a11y.role === 'status', JSON.stringify(a11y));
const labelLinked = await page.getByLabel('Password', { exact: true }).count();
record('The password field has an accessible label', labelLinked >= 1, `${labelLinked} matches`);

// 11. Password visibility and confirmation controls.
const toggleCount = await page.locator('.toggle').count();
record('UI', 'Both forms have a password visibility toggle', toggleCount === 2, `${toggleCount} toggles`);
const confirmCount = await page.locator('#register-form [name=confirm]').count();
record('UI', 'The registration form has a confirmation field', confirmCount === 1, `${confirmCount} fields`);

await browser.close();
db.close();

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length} tests: ${results.length - failed.length} passed, ${failed.length} failed`);
for (const item of failed) console.log(`- ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
// Return a nonzero exit code if any check fails.
process.exit(failed.length ? 1 : 0);
