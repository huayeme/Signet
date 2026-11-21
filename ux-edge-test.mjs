// 补充实测：极端输入、重复提交、边界长度、返回键、XSS 等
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

// 3 位用户名只有 1296 种组合，持久化数据库里跑多次后容易撞名；
// 生成一个库里不存在的名字，保证边界用例可重复执行。
function freeName(length) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  for (;;) {
    const name = Array.from(crypto.randomBytes(length), byte => alphabet[byte % alphabet.length]).join('');
    if (!db.prepare('SELECT 1 FROM users WHERE username = ?').get(name)) return name;
  }
}

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome' });
const context = await browser.newContext({ viewport: { width: 900, height: 760 }, locale: 'zh-CN' });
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

// 1. 用户名边界（名字唯一，避免与历史数据冲突）
const nameCases = [
  ['2 位', 'ab', false],
  ['3 位', freeName(3), true],
  ['20 位', (`u${tag}x`.padEnd(20, 'y')).slice(0, 20), true],
  ['21 位', 'a'.repeat(21), false],
  ['含空格', 'a b c', false],
  ['含特殊字符', 'ab<script>', false],
  ['含中文', '郭小林', false],
  ['点与短横线', `a.b-c_${tag.slice(-3)}`, true],
  ['含 @ 符号', 'ab@cd', false],
];
for (const [label, name, shouldPass] of nameCases) {
  const r = await apiRegister(name, 'Secret1234');
  const passed = r.status === 201;
  record(`用户名 ${label}`, passed === shouldPass, `HTTP ${r.status} ${r.body.message ?? ''}`);
}
// 2. 用户名首尾空格：trim 后入库
const r1 = await apiRegister(` trimedge${tag} `, 'Secret1234');
const loginTrim = await apiLogin(`trimedge${tag}`, 'Secret1234');
record('用户名首尾空格被规范为去空格账号', r1.status === 201 && loginTrim.status === 200, `注册 ${r1.status} / 登录 ${loginTrim.status}`);

// 3. 密码边界
const pwdCases = [
  ['恰好 8 位', 'Zq7Lm2Pk', true],
  ['7 位', 'Abc1234', false],
  ['含中文', '中文密码测试中文', false],
  ['含空格', 'Abc 1234', false],
  ['含常用符号', 'Zq7!m2@P', true],
  ['常见弱口令', 'password1', false],
  ['全相同字符', 'zzzzzzzz', false],
];
for (const [index, [label, pwd, shouldPass]] of pwdCases.entries()) {
  const r = await apiRegister(`pwcase${index}_${tag}`, pwd);
  record(`密码 ${label}`, (r.status === 201) === shouldPass, `HTTP ${r.status} ${r.body.message ?? ''}`);
}
// 密码不允许空格：带空格直接拒绝，不存在“首尾空格被吃掉”的歧义
await reset();
const spaceUser = `sp_${tag}`;
const spaceReg = await apiRegister(spaceUser, ' Abc1234 ');
record('带空格的密码被拒绝', spaceReg.status === 400, `HTTP ${spaceReg.status} ${spaceReg.body.message ?? ''}`);

// 4. 单账号并发登录：多个会话并存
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
record('同一账号可在两个浏览器同时登录', sessionCount === 2, `会话数 ${sessionCount}`);
// 退出其中一个，另一个仍有效
const p1 = c1.pages()[0];
await p1.evaluate(async () => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  await fetch('/api/logout', { method: 'POST', headers: { 'x-csrf-token': token } });
});
const p2 = c2.pages()[0];
const stillIn = await p2.evaluate(async () => (await (await fetch('/api/me')).json()).user?.username);
record('退出一个会话不影响另一个', stillIn === multiUser, String(stillIn));
await c1.close();
await c2.close();

// 5. 重复点击登录按钮（暴力连点）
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
record('连点登录按钮只产生一个会话', after - before === 1, `新增 ${after - before} 个`);

// 6. 退出后按浏览器返回键
await page.click('#logout');
await page.waitForURL('**/login.html');
await page.goBack();
await page.waitForTimeout(600);
const backUrl = page.url();
const backHasProfile = await page.locator('#username').count();
record('退出后按返回键不会看到个人信息', backUrl.includes('/login.html') || backHasProfile === 0, backUrl);

// 7. 直接访问受保护页（未登录）
const fresh = await browser.newContext();
const fp = await fresh.newPage();
await fp.goto(BASE + '/home.html');
record('未登录直接访问 home.html 被重定向', fp.url().includes('/login.html'), fp.url());
const apiStatus = await fp.evaluate(async () => (await fetch('/api/profile')).status);
record('未登录调用 /api/profile 返回 401', apiStatus === 401, String(apiStatus));
await fresh.close();

// 8. 密码粘贴（用真实剪贴板 + Ctrl+V）
await page.goto(BASE + '/login.html');
await context.grantPermissions(['clipboard-read', 'clipboard-write']);
await page.fill('#login-form [name=username]', dblUser);
await page.evaluate(() => navigator.clipboard.writeText('Secret1234'));
await page.locator('#login-form [name=password]').focus();
await page.keyboard.press('Control+V');
await page.waitForTimeout(200);
const pasted = await page.inputValue('#login-form [name=password]');
record('密码框支持粘贴', pasted === 'Secret1234', pasted ? `已粘贴 ${pasted.length} 位` : '粘贴无效');

// 9. 注册表单 Tab 顺序
await page.reload();
await page.click('#tab-register');
await page.focus('#register-form [name=username]');
await page.keyboard.press('Tab');
record('注册表单 Tab 用户名→密码', await page.evaluate(() => document.activeElement?.name === 'password'));

// 10. 错误提示的可访问性
const a11y = await page.evaluate(() => {
  const el = document.getElementById('message');
  return { role: el.getAttribute('role'), live: el.getAttribute('aria-live') };
});
record('提示区带 role=status（读屏可感知）', a11y.role === 'status', JSON.stringify(a11y));
const labelLinked = await page.getByLabel('密码', { exact: true }).count();
record('密码框有可访问标签', labelLinked >= 1, `匹配 ${labelLinked} 个`);

// 11. 显示密码开关与确认密码
const toggleCount = await page.locator('.toggle').count();
record('界面', '登录与注册各有显示密码开关', toggleCount === 2, `${toggleCount} 个`);
const confirmCount = await page.locator('#register-form [name=confirm]').count();
record('界面', '注册表单有确认密码框', confirmCount === 1, `${confirmCount} 个`);

await browser.close();
db.close();

const failed = results.filter(r => !r.ok);
console.log(`\n合计 ${results.length} 项，通过 ${results.length - failed.length} 项，失败 ${failed.length} 项`);
for (const item of failed) console.log(`- ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
// 有失败必须让退出码非零，否则 CI 会把 FAIL 当成通过
process.exit(failed.length ? 1 : 0);
