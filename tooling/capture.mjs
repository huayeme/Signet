import { baseUrl as BASE, resetRateLimits } from './environment.mjs';
// Capture the sign-in and profile pages for visual review.
import { mkdir } from 'node:fs/promises';
import { chromium } from 'playwright';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.join(DIR, '../data/ux');
const user = `shot_${Date.now().toString(36)}`;
const pass = 'Secret1234';

await mkdir(DATA, { recursive: true });
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || undefined });

// Clear rate limits left by verification runs.
resetRateLimits();

const context = await browser.newContext({ viewport: { width: 900, height: 720 }, deviceScaleFactor: 2 });
const page = await context.newPage();

await page.goto(BASE + '/login.html');
await page.waitForTimeout(200);
await page.screenshot({ path: path.join(DATA, 'sign-in.png') });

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
await page.screenshot({ path: path.join(DATA, 'profile.png') });

await browser.close();
console.log(`Screenshots saved for: ${user}`);
