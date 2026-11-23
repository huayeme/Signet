// Capture the sign-in and profile pages for visual review.
import { chromium } from 'playwright';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.join(DIR, 'data');
const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const user = `shot_${Date.now().toString(36)}`;
const pass = 'Secret1234';

const browser = await chromium.launch({ channel: 'chrome' });

// Clear rate limits left by verification runs.
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });

const context = await browser.newContext({ viewport: { width: 900, height: 720 }, deviceScaleFactor: 2 });
const page = await context.newPage();

await page.goto(BASE + '/login.html');
await page.waitForTimeout(200);
await page.screenshot({ path: path.join(DATA, 'shot-login.png') });

await page.click('#tab-register');
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('Account created'));

await page.fill('#login-form [name=username]', user);
await page.fill('#login-form [name=password]', pass);
await page.click('#login-form button[type=submit]');
await page.waitForURL('**/home.html');
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
await page.waitForTimeout(200);
await page.screenshot({ path: path.join(DATA, 'shot-home.png') });

await browser.close();
console.log(`Screenshots saved for: ${user}`);
