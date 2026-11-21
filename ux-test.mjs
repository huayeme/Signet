// 浏览器实测：密码规则、新交互（显示密码/确认密码/强度/锁定倒计时）与整体体验。
// 运行前提：AUTH_DEMO_TEST=1 启动服务（脚本需要重置限流记录）。
import { chromium } from 'playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const OUT = path.join(DIR, 'data', 'ux');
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

const reset = () => fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome' });
const context = await browser.newContext({ viewport: { width: 900, height: 820 }, deviceScaleFactor: 2, locale: 'zh-CN' });
const page = await context.newPage();

page.on('console', msg => { if (msg.type() === 'error') consoleIssues.push(msg.text()); });
page.on('pageerror', err => consoleIssues.push(`pageerror: ${err.message}`));
page.on('response', res => { if (res.status() >= 400) badResponses.push(`${res.status()} ${res.request().method()} ${new URL(res.url()).pathname}`); });

await reset();

/* ============ A. 首访与键盘可达性 ============ */
const first = await page.goto(BASE + '/');
await shot(page, '01-login-first-visit');
record('A 首访', '进入登录页', await page.locator('#login-form').isVisible());
record('A 首访', '用户名框自动聚焦', await page.evaluate(() => document.activeElement?.name === 'username'));
record('A 首访', '无横向滚动条', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
record('A 首访', 'favicon 正常返回', await page.evaluate(async () => {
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
record('A 首访', 'Tab 到密码框', await page.evaluate(() => document.activeElement?.name === 'password'));
await page.keyboard.press('Tab');
record('A 首访', 'Tab 到显示密码按钮', await page.evaluate(() => document.activeElement?.classList.contains('toggle')));

// 页签：方向键切换、地址栏可深链
await page.click('#tab-login');
await page.keyboard.press('ArrowRight');
record('A 页签', '方向键切到注册页签', (await page.getAttribute('#tab-register', 'aria-selected')) === 'true');
record('A 页签', '切换后显示注册表单', await page.locator('#panel-register').isVisible());
await page.click('#tab-login');
record('A 页签', '点回登录页签', await page.locator('#panel-login').isVisible());

const deepPage = await context.newPage();
await deepPage.goto(BASE + '/login.html#register');
record('A 页签', '深链 #register 直达注册', await deepPage.locator('#panel-register').isVisible());
await deepPage.close();

/* ============ B. 原生必填校验 ============ */
await page.click('#login-form button[type=submit]');
record('B 空值', '空表单被 required 拦截', await page.evaluate(() =>
  document.querySelector('#login-form [name=username]').validity.valueMissing));
record('B 空值', '未发出登录请求', (await page.textContent('#message')) === '');

/* ============ C. 密码策略 ============ */
await page.click('#tab-register');
const invalid = [
  ['7 位', 'Abc1234', '至少 8 位'],
  ['纯数字', '12345678', '不能是纯数字'],
  ['全相同字符', 'aaaaaaaa', '同一字符'],
  ['常见弱口令', 'password1', '过于常见'],
  ['含中文', '中文密码测试中文', '只能包含'],
  ['含空格', 'Abc 1234', '只能包含'],
];
for (const [index, [label, value, expect]] of invalid.entries()) {
  await reset();
  await page.fill('#register-form [name=username]', `weak${index}_${tag}`);
  await page.fill('#register-form [name=password]', value);
  await page.fill('#register-form [name=confirm]', value);
  await page.click('#register-form button[type=submit]');
  // 本地拦截会立即出结果，服务端返回前会有“注册中…”；统一等到“非进行中”的文案
  await page.waitForFunction(() => {
    const text = document.getElementById('register-message').textContent;
    return text && !text.endsWith('中…');
  }, null, { timeout: 15000 });
  const text = await page.textContent('#register-message');
  record('C 密码', `${label} → 被拒绝`, text.includes(expect), text);
  if (index === 1) await shot(page, '02-password-rejected');
}

// 用户名：中文与空格都不允许，点/下划线/短横线可以
await page.fill('#register-form [name=username]', '郭小林');
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
record('C 用户名', '中文用户名被前端拦下', (await page.textContent('#register-message')).includes('只能用字母、数字'),
  await page.textContent('#register-message'));

// 100 位 ASCII 密码：允许（上限 128），且说明长度不是靠截断实现
await reset();
const longUserOk = `longok_${tag}`;
await page.fill('#register-form [name=username]', longUserOk);
const longPwd = `A1!${'x'.repeat(97)}`;
await page.fill('#register-form [name=password]', longPwd);
await page.fill('#register-form [name=confirm]', longPwd);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => !document.getElementById('register-message').textContent.endsWith('中…') && document.getElementById('register-message').textContent.length > 0, null, { timeout: 15000 });
record('C 密码', '100 位 ASCII 密码可注册', (await page.textContent('#register-message')).includes('注册成功'), await page.textContent('#register-message'));

/* ============ D. 显示密码开关 ============ */
const loginToggle = page.locator('#login-form .toggle');
await page.fill('#login-form [name=password]', pass);
await loginToggle.click();
record('D 显示密码', '点击后变为明文', await page.evaluate(() => document.querySelector('#login-form [name=password]').type === 'text'));
record('D 显示密码', '按钮文字变为“隐藏”', (await loginToggle.textContent()).trim() === '隐藏');
record('D 显示密码', 'aria-pressed=true', (await loginToggle.getAttribute('aria-pressed')) === 'true');
await shot(page, '03-password-visible');
await loginToggle.click();
record('D 显示密码', '再点恢复掩码', await page.evaluate(() => document.querySelector('#login-form [name=password]').type === 'password'));

/* ============ E. 确认密码与强度提示 ============ */
await page.click('#tab-register');
await page.fill('#register-form [name=username]', `conf_${tag}`);
await page.fill('#register-form [name=password]', 'Abc12345');
await page.fill('#register-form [name=confirm]', 'Abc12346');
await page.click('#register-form button[type=submit]');
record('E 确认密码', '两次不一致时被前端拦下', (await page.textContent('#register-message')).includes('不一致'), await page.textContent('#register-message'));
record('E 确认密码', '焦点回到确认框', await page.evaluate(() => document.activeElement?.name === 'confirm'));

await page.fill('#register-form [name=password]', 'abc');
record('E 强度', '过短显示“还差 N 位”', (await page.textContent('#strength')).includes('还差'));
await page.fill('#register-form [name=password]', 'kite2024a');
record('E 强度', '中等强度显示“可用”', (await page.getAttribute('#strength', 'data-level')) === 'medium',
  (await page.textContent('#strength')).trim());
await page.fill('#register-form [name=password]', 'Abcd1234!xyz');
record('E 强度', '12 位多类字符显示“够强”', (await page.textContent('#strength')).includes('够强'),
  await page.textContent('#strength'));
await shot(page, '04-strength-strong');
await page.fill('#register-form [name=password]', '12345678');
record('E 强度', '纯数字实时提示', (await page.textContent('#strength')).includes('纯数字'));
await page.fill('#register-form [name=password]', '中文密码测试中文');
record('E 强度', '含中文时实时提示只能用英文和符号', (await page.textContent('#strength')).includes('英文'),
  (await page.textContent('#strength')).trim());

/* ============ F. 正常注册与登录流程 ============ */
await reset();
const user = `ux_${tag}`;
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('注册成功'));
await shot(page, '05-register-success');
record('F 注册', '注册成功后用户名带入登录框', (await page.inputValue('#login-form [name=username]')) === user);
record('F 注册', '登录面板显示注册成功提示', (await page.textContent('#message')).includes('注册成功'),
  await page.textContent('#message'));
record('F 注册', '注册表单已清空', await page.evaluate(() => document.querySelector('#register-form [name=username]').value === ''));
record('F 注册', '焦点落到登录密码框', await page.evaluate(() => document.activeElement?.name === 'password'));
record('F 注册', '强度条随表单重置隐藏', await page.evaluate(() => document.getElementById('strength').hidden));

// 错误密码
await reset();
await page.fill('#login-form [name=password]', 'WrongPass123');
await page.click('#login-form button[type=submit]');
await page.screenshot({ path: path.join(OUT, 'tmp-loading.png'), clip: { x: 250, y: 220, width: 420, height: 300 } });
await page.waitForFunction(() => !document.querySelector('#login-form button[type=submit]').disabled && /错误/.test(document.getElementById('message').textContent));
record('F 登录', '错误密码提示统一文案', (await page.textContent('#message')).includes('用户名或密码错误'));
await shot(page, '06-login-wrong-password');

// 回车提交
await page.fill('#login-form [name=password]', pass);
await page.keyboard.press('Enter');
await page.waitForURL('**/home.html', { timeout: 15000 });
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('F 登录', '密码框回车可提交并跳转', page.url().includes('/home.html'), page.url());
await shot(page, '07-home-after-login');

/* ============ G. 会话保持 ============ */
await page.reload();
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('G 会话', '刷新后保持登录', (await page.textContent('#username')) === user);
const state = await context.storageState();
const other = await browser.newContext({ storageState: state, viewport: { width: 900, height: 820 }, deviceScaleFactor: 2 });
const otherPage = await other.newPage();
await otherPage.goto(BASE + '/home.html');
await otherPage.waitForFunction(() => document.getElementById('username').textContent !== '…');
record('G 会话', '新标签页共享会话', (await otherPage.textContent('#username')) === user);
await other.close();

/* ============ H. 表单语义 ============ */
record('H 语义', '登录密码框 current-password', formSemantics.loginPass === 'current-password');
record('H 语义', '注册密码框 new-password', formSemantics.regPass === 'new-password');
record('H 语义', '密码框默认掩码', formSemantics.loginType === 'password');

/* ============ I. 退出 ============ */
await page.click('#logout');
await page.waitForURL('**/login.html');
record('I 退出', '退出后回登录页', page.url().includes('/login.html'));
record('I 退出', 'sid cookie 已清除', !(await context.cookies()).some(c => c.name === 'sid' && c.value));

/* ============ J. 锁定倒计时 ============ */
await reset();
await page.fill('#login-form [name=username]', user);
for (let i = 0; i < 5; i += 1) {
  await page.fill('#login-form [name=password]', `Wrong${i}pass`);
  await page.click('#login-form button[type=submit]');
  await page.waitForFunction(() => {
    const text = document.getElementById('message').textContent;
    const button = document.querySelector('#login-form button[type=submit]');
    if (/尝试次数过多/.test(text)) return true; // 已进入锁定倒计时
    return !button.disabled && text && !text.endsWith('中…');
  }, null, { timeout: 15000 });
  if (/尝试次数过多/.test(await page.textContent('#message'))) break;
}
await page.waitForFunction(() => /尝试次数过多/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
const countdownText = await page.textContent('#message');
record('J 锁定', '第 5 次失败进入锁定', /尝试次数过多/.test(countdownText), countdownText);
record('J 锁定', '登录按钮被禁用', await page.evaluate(() => document.querySelector('#login-form button[type=submit]').disabled));
const btnText = (await page.textContent('#login-form button[type=submit]')).trim();
record('J 锁定', '按钮显示剩余等待时间', /请等待 \d+(:\d{2}| 秒)/.test(btnText), btnText);
const toSeconds = text => {
  const m = text.match(/(\d+):(\d{2})/);
  if (m) return Number(m[1]) * 60 + Number(m[2]);
  return Number(text.match(/(\d+) 秒/)?.[1] ?? 0);
};
const before = toSeconds(btnText);
await page.waitForTimeout(2100);
const afterText = (await page.textContent('#login-form button[type=submit]')).trim();
const after = toSeconds(afterText);
record('J 锁定', '倒计时持续递减', after < before, `${before} → ${after}`);
await shot(page, '08-locked-countdown');

// 刷新后仍显示锁定
await page.reload();
await page.waitForFunction(() => /尝试次数过多/.test(document.getElementById('message').textContent), null, { timeout: 10000 });
record('J 锁定', '刷新后仍提示锁定（/api/me 同步）', true, await page.textContent('#message'));

// 锁定期间直接调接口也被拒
const lockedApi = await page.evaluate(async () => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: 'anyone', password: 'Secret1234' }),
  });
  return { status: res.status, body: await res.json() };
});
record('J 锁定', '锁定期间正确密码也被拒且带 retryAfter',
  lockedApi.status === 429 && lockedApi.body.retryAfter > 0, JSON.stringify(lockedApi.body));
await reset();

/* ============ K. 长密码不再被截断 ============ */
await page.reload();
await page.waitForTimeout(300);
const cnUser = `cnlong_${tag}`;
const cnLong = `A1!${'x'.repeat(97)}`; // 100 字符，超过 bcrypt 的 72 字节
const cnPrefix = `A1!${'x'.repeat(69)}`; // 恰好 72 字符
const regLong = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/register', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return { status: res.status, body: await res.json() };
}, [cnUser, cnLong]);
record('K 长密码', '100 位 ASCII 密码可注册', regLong.status === 201, JSON.stringify(regLong.body));

const prefixTry = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return res.status;
}, [cnUser, cnPrefix]);
record('K 长密码', '前 72 字节的短密码无法登录', prefixTry === 401, `HTTP ${prefixTry}`);
const fullTry = await page.evaluate(async ([u, p]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: u, password: p }),
  });
  return res.status;
}, [cnUser, cnLong]);
record('K 长密码', '完整长密码可以登录', fullTry === 200, `HTTP ${fullTry}`);
await reset();

/* ============ L. 会话过期 ============ */
const { DatabaseSync } = await import('node:sqlite');
const dbPath = process.env.AUTH_DEMO_DB || path.join(DIR, 'data', 'auth-demo.db');
const db = new DatabaseSync(dbPath);
db.prepare('UPDATE sessions SET expires_at = 1').run();
const meAfter = await page.evaluate(async () => (await (await fetch('/api/me', { credentials: 'same-origin' })).json()).user);
record('L 会话', '过期会话被服务端判定未登录', meAfter === null, JSON.stringify(meAfter));
await page.goto(BASE + '/home.html');
record('L 会话', '过期后访问个人中心被重定向', page.url().includes('/login.html'), page.url());
db.close();

/* ============ M. 移动端与深色模式 ============ */
const mobile = await browser.newContext({ viewport: { width: 375, height: 667 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true, locale: 'zh-CN' });
const mobilePage = await mobile.newPage();
await mobilePage.goto(BASE + '/login.html');
await shot(mobilePage, '09-mobile-login');
record('M 移动端', '375px 无横向滚动', await mobilePage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
await mobilePage.click('#login-form .toggle');
record('M 移动端', '触屏点按可显示密码', await mobilePage.evaluate(() => document.querySelector('#login-form [name=password]').type === 'text'));
await mobilePage.click('#tab-register');
await shot(mobilePage, '10-mobile-register');
await mobile.close();

const dark = await browser.newContext({ viewport: { width: 900, height: 820 }, deviceScaleFactor: 2, colorScheme: 'dark', locale: 'zh-CN' });
const darkPage = await dark.newPage();
await darkPage.goto(BASE + '/login.html');
await shot(darkPage, '11-dark-login');
record('M 深色模式', '深色下背景为深色', await darkPage.evaluate(() => {
  const m = getComputedStyle(document.body).backgroundColor.match(/\d+/g).map(Number);
  return (m[0] + m[1] + m[2]) / 3 < 90;
}));
await dark.close();

/* ============ N. 接口语义与限流 ============ */
const wrongMethod = await page.evaluate(async () => (await fetch('/api/login')).status);
record('N 接口', 'GET /api/login 返回 405', wrongMethod === 405, String(wrongMethod));

const noCsrf = await page.evaluate(async () => {
  const res = await fetch('/api/register', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: `nocsrf_${Date.now().toString(36)}`, password: 'Secret1234' }),
  });
  return res.status;
});
record('N 接口', '无 CSRF 的注册被拒绝', noCsrf === 403, String(noCsrf));

await reset();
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
record('N 接口', '注册第 11 次触发限流 429', statuses[10] === 429, statuses.join(','));
await reset();

const unexpected = consoleIssues.filter(line => !/status of (400|401|403|405|409|429)/.test(line));
record('N 稳定性', '控制台无非预期报错', unexpected.length === 0, unexpected.join(' | ').slice(0, 300));
const badStatic = badResponses.filter(line => !line.includes('/api/'));
record('N 稳定性', '无静态资源 404', badStatic.length === 0, badStatic.join(' | '));

await browser.close();
await fs.unlink(path.join(OUT, 'tmp-loading.png')).catch(() => {});

const failed = results.filter(r => !r.ok);
console.log(`\n合计 ${results.length} 项，通过 ${results.length - failed.length} 项，失败 ${failed.length} 项`);
if (failed.length) {
  console.log('\n失败明细：');
  for (const item of failed) console.log(`- [${item.group}] ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
}
await fs.writeFile(path.join(OUT, 'report.json'), JSON.stringify({ at: new Date().toISOString(), results }, null, 2));
process.exit(failed.length ? 1 : 0);
