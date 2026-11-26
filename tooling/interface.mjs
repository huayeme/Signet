import { baseUrl as BASE, databaseFile, resetRateLimits } from './environment.mjs';
// Browser checks for password rules, form interactions, and overall UX.
import { chromium } from 'playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(DIR, '../data/ux/interface');
const pass = 'Secret1234';
const tag = Date.now().toString(36);
const results = [];
const consoleIssues = [];
const badResponses = [];

await fs.mkdir(OUT, { recursive: true });
for (const file of await fs.readdir(OUT)) {
  if (file.endsWith('.png')) await fs.unlink(path.join(OUT, file));
}

function record(group, name, ok, detail = '') {
  results.push({ group, name, ok: Boolean(ok), detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  [${group}] ${name}${detail ? `  → ${detail}` : ''}`);
}

async function shot(page, name) {
  await page.waitForTimeout(150);
  await page.screenshot({ path: path.join(OUT, `${name}.png`) });
}


const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || undefined });
const context = await browser.newContext({ viewport: { width: 900, height: 820 }, deviceScaleFactor: 2, locale: 'en-US' });
const page = await context.newPage();

page.on('console', msg => { if (msg.type() === 'error') consoleIssues.push(msg.text()); });
page.on('pageerror', err => consoleIssues.push(`pageerror: ${err.message}`));
page.on('response', res => { if (res.status() >= 400) badResponses.push(`${res.status()} ${res.request().method()} ${new URL(res.url()).pathname}`); });

resetRateLimits();

/* ============ A. First visit and keyboard access ============ */
const first = await page.goto(BASE + '/');
await shot(page, '01-login-first-visit');
record('A First visit', 'The sign-in form is visible', await page.locator('#login-form').isVisible());
record('A First visit', 'The username field receives focus automatically', await page.evaluate(() => document.activeElement?.name === 'username'));
record('A First visit', 'No horizontal scrolling', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
record('A First visit', 'The favicon loads', await page.evaluate(async () => {
  const res = await fetch('/favicon.svg');
  return res.status === 200;
}));

const formSemantics = await page.evaluate(() => ({
  loginPass: document.querySelector('#login-form [name=password]').getAttribute('autocomplete'),
  regPass: document.querySelector('#register-form [name=password]').getAttribute('autocomplete'),
  loginType: document.querySelector('#login-form [name=password]').type,
}));

await page.focus('[name=username]');
await page.keyboard.press('Tab');
record('A First visit', 'Tab moves to the password field', await page.evaluate(() => document.activeElement?.name === 'password'));
record('A First visit', 'The empty password field hides the visibility button', await page.locator('#login-form .toggle').isHidden());
await page.locator('#login-password').fill(pass);
await page.keyboard.press('Tab');
record('A First visit', 'Tab moves to the password visibility button', await page.evaluate(() => document.activeElement?.classList.contains('toggle')));
await page.locator('#login-password').clear();

// Tabs: arrow-key navigation and deep links.
await page.click('#tab-login');
await page.keyboard.press('ArrowRight');
record('A Tabs', 'The arrow key selects registration', (await page.getAttribute('#tab-register', 'aria-selected')) === 'true');
record('A Tabs', 'Switching shows the registration form', await page.locator('#panel-register').isVisible());
await page.click('#tab-login');
record('A Tabs', 'Clicking the sign-in tab shows its panel', await page.locator('#panel-login').isVisible());

const deepPage = await context.newPage();
await deepPage.goto(BASE + '/login.html#register');
record('A Tabs', 'The #register deep link opens registration', await deepPage.locator('#panel-register').isVisible());
await deepPage.close();

/* ============ B. Native required-field validation ============ */
await page.click('#login-form button[type=submit]');
record('B Empty fields', 'Required fields prevent an empty submission', await page.evaluate(() =>
  document.querySelector('#login-form [name=username]').validity.valueMissing));
record('B Empty fields', 'No sign-in request is sent', (await page.textContent('#message')) === '');

/* ============ C. Password policy ============ */
await page.click('#tab-register');
const invalid = [
  ['7 characters', 'Abc1234', 'at least 8 characters'],
  ['Digits only', '12345678', 'only digits'],
  ['Repeated characters', 'aaaaaaaa', 'repeat a single character'],
  ['Common weak password', 'password1', 'too common'],
  ['Non-ASCII input', '\u3042\u3044\u3046\u3048\u304A\u304B\u304D\u304F', 'Use only ASCII'],
  ['Contains spaces', 'Abc 1234', 'Use only ASCII'],
];
for (const [index, [label, value, expect]] of invalid.entries()) {
  resetRateLimits();
  await page.fill('#register-form [name=username]', `weak${index}_${tag}`);
  await page.fill('#register-form [name=password]', value);
  await page.fill('#register-form [name=confirm]', value);
  await page.click('#register-form button[type=submit]');
  // Wait for either immediate client validation or the server response.
  await page.waitForFunction(() => {
    const text = document.getElementById('register-message').textContent;
    return text && !text.endsWith('…');
  }, null, { timeout: 15000 });
  const text = await page.textContent('#register-message');
  record('C Password', `Rejected: ${label}`, text.includes(expect), text);
  if (index === 1) await shot(page, '02-password-rejected');
}

// Usernames allow periods, underscores, and hyphens, but not non-ASCII characters or internal spaces.
await page.fill('#register-form [name=username]', '\u3042\u3044\u3046');
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
record('C Username', 'The browser rejects a non-ASCII username', (await page.textContent('#register-message')).includes('letters, numbers'),
  await page.textContent('#register-message'));

// A 100-character ASCII password is within the 128-character limit.
resetRateLimits();
const longUserOk = `longok_${tag}`;
await page.fill('#register-form [name=username]', longUserOk);
const longPwd = `A1!${'x'.repeat(97)}`;
await page.fill('#register-form [name=password]', longPwd);
await page.fill('#register-form [name=confirm]', longPwd);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => !document.getElementById('register-message').textContent.endsWith('…') && document.getElementById('register-message').textContent.length > 0, null, { timeout: 15000 });
record('C Password', 'Registration accepts a 100-character ASCII password', (await page.textContent('#register-message')).includes('Account created'), await page.textContent('#register-message'));

/* ============ D. Password visibility toggle ============ */
const loginToggle = page.locator('#login-form .toggle');
await page.fill('#login-form [name=password]', pass);
await loginToggle.click();
record('D Password visibility', 'Clicking reveals the password', await page.evaluate(() => document.querySelector('#login-form [name=password]').type === 'text'));
record('D Password visibility', 'The crossed eye replaces the open eye', await loginToggle.locator('.icon-eye-off').isVisible() && !(await loginToggle.locator('.icon-eye').isVisible()));
record('D Password visibility', 'aria-pressed=true', (await loginToggle.getAttribute('aria-pressed')) === 'true');
await shot(page, '03-password-visible');
await loginToggle.click();
record('D Password visibility', 'Clicking again masks the password', await page.evaluate(() => document.querySelector('#login-form [name=password]').type === 'password'));

/* ============ E. Password confirmation and strength ============ */
await page.click('#tab-register');
await page.fill('#register-form [name=username]', `conf_${tag}`);
await page.fill('#register-form [name=password]', 'Abc12345');
await page.fill('#register-form [name=confirm]', 'Abc12346');
await page.click('#register-form button[type=submit]');
record('E Confirmation', 'The browser rejects mismatched passwords', (await page.textContent('#register-message')).includes('do not match'), await page.textContent('#register-message'));
record('E Confirmation', 'Focus returns to the confirmation field', await page.evaluate(() => document.activeElement?.name === 'confirm'));

await page.fill('#register-form [name=password]', 'abc');
record('E Strength', 'Short passwords show how many more characters are needed', (await page.textContent('#strength')).includes('Add '));
await page.fill('#register-form [name=password]', 'kite2024a');
record('E Strength', 'Medium strength is rated Fair', (await page.getAttribute('#strength', 'data-level')) === 'medium',
  (await page.textContent('#strength')).trim());
await page.fill('#register-form [name=password]', 'Abcd1234!xyz');
record('E Strength', 'A 12-character mixed password is rated Strong', (await page.textContent('#strength')).includes('Strong'),
  await page.textContent('#strength'));
await shot(page, '04-strength-strong');
await page.fill('#register-form [name=password]', '12345678');
record('E Strength', 'Digits-only passwords show immediate feedback', (await page.textContent('#strength')).includes('only digits'));
await page.fill('#register-form [name=password]', '\u3042\u3044\u3046\u3048\u304A\u304B\u304D\u304F');
record('E Strength', 'Non-ASCII passwords show the ASCII requirement', (await page.textContent('#strength')).includes('ASCII'),
  (await page.textContent('#strength')).trim());

/* ============ F. Registration and sign-in flow ============ */
resetRateLimits();
const user = `ux_${tag}`;
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('Account created'));
await shot(page, '05-register-success');
record('F Registration', 'Registration fills in the sign-in username', (await page.inputValue('#login-form [name=username]')) === user);
record('F Registration', 'The sign-in panel confirms account creation', (await page.textContent('#message')).includes('Account created'),
  await page.textContent('#message'));
record('F Registration', 'The registration form is cleared', await page.evaluate(() => document.querySelector('#register-form [name=username]').value === ''));
record('F Registration', 'Focus moves to the sign-in password field', await page.evaluate(() => document.activeElement?.name === 'password'));
record('F Registration', 'Resetting the form hides the strength meter', await page.evaluate(() => document.getElementById('strength').hidden));

// Wrong password.
resetRateLimits();
await page.fill('#login-form [name=password]', 'WrongPass123');
await page.click('#login-form button[type=submit]');
await page.screenshot({ path: path.join(OUT, 'tmp-loading.png'), clip: { x: 250, y: 220, width: 420, height: 300 } });
await page.waitForFunction(() => !document.querySelector('#login-form button[type=submit]').disabled && /Incorrect username or password/.test(document.getElementById('message').textContent));
record('F Sign-in', 'A wrong password produces the generic error', (await page.textContent('#message')).includes('Incorrect username or password'));
await shot(page, '06-login-wrong-password');

// Submit with Enter.
await page.fill('#login-form [name=password]', pass);
await page.keyboard.press('Enter');
await page.waitForURL('**/home.html', { timeout: 15000 });
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('F Sign-in', 'Enter in the password field submits and redirects', page.url().includes('/home.html'), page.url());
await shot(page, '07-home-after-login');

/* ============ G. Session persistence ============ */
await page.reload();
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('G Session', 'The session survives reload', (await page.textContent('#username')) === user);
const state = await context.storageState();
const other = await browser.newContext({ storageState: state, viewport: { width: 900, height: 820 }, deviceScaleFactor: 2 });
const otherPage = await other.newPage();
await otherPage.goto(BASE + '/home.html');
await otherPage.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('G Session', 'A new tab shares the session', (await otherPage.textContent('#username')) === user);
await other.close();

/* ============ H. Form semantics ============ */
record('H Semantics', 'The sign-in field uses current-password', formSemantics.loginPass === 'current-password');
record('H Semantics', 'The registration field uses new-password', formSemantics.regPass === 'new-password');
record('H Semantics', 'The password field is masked by default', formSemantics.loginType === 'password');

/* ============ I. Sign-out ============ */
await page.click('#logout');
await page.waitForURL('**/login.html');
record('I Sign-out', 'Sign-out returns to the sign-in page', page.url().includes('/login.html'));
record('I Sign-out', 'The session cookie is cleared', !(await context.cookies()).some(c => c.name === 'sid' && c.value));

/* ============ J. Lockout countdown ============ */
resetRateLimits();
await page.fill('#login-form [name=username]', user);
for (let i = 0; i < 5; i += 1) {
  await page.fill('#login-form [name=password]', `Wrong${i}pass`);
  await page.click('#login-form button[type=submit]');
  await page.waitForFunction(() => {
    const text = document.getElementById('message').textContent;
    const button = document.querySelector('#login-form button[type=submit]');
    if (/Too many attempts for this account/.test(text)) return true; // The lockout countdown has started.
    return !button.disabled && text && !text.endsWith('…');
  }, null, { timeout: 15000 });
  if (/Too many attempts for this account/.test(await page.textContent('#message'))) break;
}
await page.waitForFunction(() => /Too many attempts for this account/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
const countdownText = await page.textContent('#message');
record('J Lockout', 'The fifth failure triggers a lockout', /Too many attempts for this account/.test(countdownText), countdownText);
record('J Lockout', 'The sign-in button is disabled', await page.evaluate(() => document.querySelector('#login-form button[type=submit]').disabled));
const btnText = (await page.textContent('#login-form button[type=submit]')).trim();
record('J Lockout', 'The button shows the remaining wait', /Wait \d+(:\d{2}|s)/.test(btnText), btnText);
const toSeconds = text => {
  const m = text.match(/(\d+):(\d{2})/);
  if (m) return Number(m[1]) * 60 + Number(m[2]);
  return Number(text.match(/(\d+)s/)?.[1] ?? 0);
};
const before = toSeconds(btnText);
await page.waitForTimeout(2100);
const afterText = (await page.textContent('#login-form button[type=submit]')).trim();
const after = toSeconds(afterText);
record('J Lockout', 'The countdown decreases', after < before, `${before} → ${after}`);
await shot(page, '08-locked-countdown');

// The lockout remains visible after reloading.
await page.reload();
await page.waitForFunction(() => /Too many attempts for this account/.test(document.getElementById('message').textContent), null, { timeout: 10000 });
record('J Lockout', "Reloading still shows this account's lockout", true, await page.textContent('#message'));
const loginButton = page.locator('#login-form button[type=submit]');
await page.fill('#login-form [name=username]', `other_${tag}`);
record('J Lockout', 'Switching accounts enables submission', await loginButton.isEnabled());
await page.fill('#login-form [name=username]', user);
record('J Lockout', 'Switching back restores the countdown', await loginButton.isDisabled());

// The API rejects the correct password while this account is locked.
const lockedApi = await page.evaluate(async ([username, password]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username, password }),
  });
  return { status: res.status, body: await res.json() };
}, [user, pass]);
record('J Lockout', 'The locked account rejects the correct password and returns retryAfter',
  lockedApi.status === 429 && lockedApi.body.scope === 'account' && lockedApi.body.retryAfter > 0,
  JSON.stringify(lockedApi.body));
resetRateLimits();
await page.evaluate(() => sessionStorage.removeItem('signet:login-lock'));

/* ============ K. Long passwords are not truncated ============ */
await page.reload();
await page.waitForTimeout(300);
const cnUser = `cnlong_${tag}`;
const cnLong = `A1!${'x'.repeat(97)}`; // 100 characters, past bcrypt's 72-byte limit
const cnPrefix = `A1!${'x'.repeat(69)}`; // Exactly 72 characters
const regLong = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/register', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return { status: res.status, body: await res.json() };
}, [cnUser, cnLong]);
record('K Long passwords', 'Registration accepts a 100-character ASCII password', regLong.status === 201, JSON.stringify(regLong.body));

const prefixTry = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return res.status;
}, [cnUser, cnPrefix]);
record('K Long passwords', 'The first 72 bytes cannot authenticate as the full password', prefixTry === 401, `HTTP ${prefixTry}`);
const fullTry = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return res.status;
}, [cnUser, cnLong]);
record('K Long passwords', 'The full password successfully signs in', fullTry === 200, `HTTP ${fullTry}`);
resetRateLimits();

/* ============ L. Session expiry ============ */
const { DatabaseSync } = await import('node:sqlite');
const dbPath = databaseFile;
const db = new DatabaseSync(dbPath);
db.prepare('UPDATE sessions SET expires_at = 1').run();
const meAfter = await page.evaluate(async () => (await (await fetch('/api/me', { credentials: 'same-origin' })).json()).user);
record('L Session', 'The server treats an expired session as signed out', meAfter === null, JSON.stringify(meAfter));
await page.goto(BASE + '/home.html');
record('L Session', 'The profile redirects after the session expires', page.url().includes('/login.html'), page.url());
db.close();

/* ============ M. Mobile and dark mode ============ */
const mobile = await browser.newContext({ viewport: { width: 375, height: 667 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true, locale: 'en-US' });
const mobilePage = await mobile.newPage();
await mobilePage.goto(BASE + '/login.html');
await shot(mobilePage, '09-mobile-login');
record('M Mobile', 'No horizontal scrolling at 375px', await mobilePage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
await mobilePage.locator('#login-password').fill(pass);
await mobilePage.locator('#login-form .toggle').tap();
record('M Mobile', 'Tapping on a touchscreen reveals the password', await mobilePage.evaluate(() => document.querySelector('#login-form [name=password]').type === 'text'));
await mobilePage.click('#tab-register');
await shot(mobilePage, '10-mobile-register');
await mobile.close();

const dark = await browser.newContext({ viewport: { width: 900, height: 820 }, deviceScaleFactor: 2, colorScheme: 'dark', locale: 'en-US' });
const darkPage = await dark.newPage();
await darkPage.goto(BASE + '/login.html');
await shot(darkPage, '11-dark-login');
record('M Dark mode', 'The background is dark in dark mode', await darkPage.evaluate(() => {
  const m = getComputedStyle(document.body).backgroundColor.match(/\d+/g).map(Number);
  return (m[0] + m[1] + m[2]) / 3 < 90;
}));
await dark.close();

/* ============ N. API semantics and rate limits ============ */
const wrongMethod = await page.evaluate(async () => (await fetch('/api/login')).status);
record('N API', 'GET /api/login returns 405', wrongMethod === 405, String(wrongMethod));

const noCsrf = await page.evaluate(async () => {
  const res = await fetch('/api/register', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: `nocsrf_${Date.now().toString(36)}`, password: 'Secret1234' }),
  });
  return res.status;
});
record('N API', 'Registration without CSRF is rejected', noCsrf === 403, String(noCsrf));

resetRateLimits();
const statuses = [];
for (let i = 0; i < 11; i += 1) {
  const status = await page.evaluate(async ([u, i]) => {
    const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
    const res = await fetch('/api/register', {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
      body: JSON.stringify({ username: u, password: 'Secret1234' }),
    });
    return res.status;
  }, [`rl${i}_${tag}`, i]);
  statuses.push(status);
}
record('N API', 'The 11th registration triggers a 429', statuses[10] === 429, statuses.join(','));
resetRateLimits();

const unexpected = consoleIssues.filter(line => !/status of (400|401|403|405|409|429)/.test(line));
record('N Stability', 'No unexpected console errors', unexpected.length === 0, unexpected.join(' | ').slice(0, 300));
const badStatic = badResponses.filter(line => !line.includes('/api/'));
record('N Stability', 'No missing static assets', badStatic.length === 0, badStatic.join(' | '));

await browser.close();
await fs.unlink(path.join(OUT, 'tmp-loading.png')).catch(() => {});

const failed = results.filter(r => !r.ok);
console.log(`\n${results.length} checks: ${results.length - failed.length} passed, ${failed.length} failed`);
if (failed.length) {
  console.log('\nFailures:');
  for (const item of failed) console.log(`- [${item.group}] ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
}
await fs.writeFile(path.join(OUT, 'report.json'), JSON.stringify({ at: new Date().toISOString(), results }, null, 2));
process.exit(failed.length ? 1 : 0);
