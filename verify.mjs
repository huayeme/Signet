// 端到端验证：用真实浏览器走一遍注册 → 登录 → 访问受保护页 → 退出 → CSRF 拒绝 → 暴力破解锁定
import { chromium } from 'playwright';

const BASE = process.env.BASE || 'http://127.0.0.1:53001';
const user = `demo_${Date.now().toString(36)}`;
const pass = 'Secret1234';
const results = [];
const check = (name, condition, detail = '') => {
  results.push({ name, ok: Boolean(condition), detail });
  console.log(`${condition ? 'PASS' : 'FAIL'}  ${name}${detail ? '  → ' + detail : ''}`);
};

// 用本机已安装的 Chrome，避免额外下载 Playwright 浏览器
const browser = await chromium.launch({
  channel: process.env.BROWSER_CHANNEL || 'chrome',
});

// 清空历史限流记录，避免重复运行被上一次锁定
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
const context = await browser.newContext();
const page = await context.newPage();

// 1. 未登录访问首页 → 登录页（服务端 302，浏览器地址会停在 /，需看页面内容与跳转链）
const rootResponse = await page.goto(BASE + '/');
const rootUrl = page.url();
const rootBody = await page.content();
check(
  '未登录访问 / 展示登录页',
  rootResponse.request().redirectedFrom() !== null || rootBody.includes('id="login-form"'),
  `${rootUrl} / 跳转:${rootResponse.request().redirectedFrom()?.url() ?? '无'}`,
);

// 2. 未登录访问个人中心 → 重定向登录
await page.goto(BASE + '/home.html');
check('未登录不能进入个人中心', page.url().includes('/login.html'), page.url());

// 3. 注册（弱密码应被拒）
await page.click('#tab-register');
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', '123');
await page.fill('#register-form [name=confirm]', '123');
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('至少'));
check('弱密码被服务端拒绝', (await page.textContent('#register-message')).includes('至少'));

// 3b. 两次密码不一致应被前端拦下
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass + 'x');
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('不一致'));
check('确认密码不一致被拦下', true, await page.textContent('#register-message'));

// 4. 合法注册
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('注册成功'));
check('注册成功', true, await page.textContent('#register-message'));

// 5. 错误密码登录
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' });
await page.fill('#login-form [name=username]', user);
await page.fill('#login-form [name=password]', 'WrongPass123');
await page.click('#login-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('message').textContent.includes('错误'));
check('错误密码被拒绝', true, await page.textContent('#message'));

// 6. 正确密码登录 → 跳转个人中心
await page.fill('#login-form [name=password]', pass);
await page.click('#login-form button[type=submit]');
await page.waitForURL('**/home.html');
await page.waitForFunction(() => document.getElementById('username').textContent !== '…');
check('登录成功并进入个人中心', (await page.textContent('#username')) === user, await page.textContent('#username'));

// 7. 检查 cookie 属性
const cookies = await context.cookies();
const sid = cookies.find(c => c.name === 'sid');
const csrf = cookies.find(c => c.name === 'csrf');
check('会话 cookie 为 HttpOnly', sid?.httpOnly === true);
check('会话 cookie SameSite=Lax', sid?.sameSite === 'Lax', sid?.sameSite);
check('CSRF cookie 非 HttpOnly（供脚本读取）', csrf?.httpOnly === false);

// 8. 直接带 sid 但无 CSRF header 调写接口 → 403
const noCsrf = await page.evaluate(async () => {
  const res = await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' });
  return res.status;
});
check('缺少 CSRF header 的写请求被拒绝', noCsrf === 403, String(noCsrf));

// 9. 暴力破解：连续失败达到阈值即锁定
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
check('第 5 次失败即锁定（返回 429）', codes.at(-1) === 429 && codes[4] === 429, codes.join(','));

// 10. 锁定期间正确密码也被拒
const lockedTry = await attackerPage.evaluate(async ([user, pass]) => {
  const token = document.cookie.split('; ').find(p => p.startsWith('csrf='))?.slice(5);
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': token },
    body: JSON.stringify({ username: user, password: pass }),
  });
  return { status: res.status, body: await res.json() };
}, [user, pass]);
check('锁定期间正确密码同样被拒', lockedTry.status === 429, JSON.stringify(lockedTry.body));

// 11. 已登录会话再退出
await page.bringToFront();
await page.click('#logout');
await page.waitForURL('**/login.html');
check('退出登录后回到登录页', page.url().includes('/login.html'));

// 12. 退出后无法再访问个人中心
await page.goto(BASE + '/home.html');
check('退出后受保护页不可访问', page.url().includes('/login.html'), page.url());

// 13. 路径穿越防护
const traversal = await page.evaluate(async () => (await fetch('/..%2f..%2fpackage.json')).status);
check('路径穿越被拦截', traversal === 404, String(traversal));

// 14. 重复注册同名用户
await page.goto(BASE + '/login.html');
await page.click('#tab-register');
await page.fill('#register-form [name=username]', user);
await page.fill('#register-form [name=password]', pass);
await page.fill('#register-form [name=confirm]', pass);
await page.click('#register-form button[type=submit]');
await page.waitForFunction(() => document.getElementById('register-message').textContent.includes('占用'));
check('重复用户名被拒绝', true, await page.textContent('#register-message'));

// 15. 注册接口缺 CSRF header → 403
const noCsrfRegister = await page.evaluate(async () => {
  const res = await fetch('/api/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'nocsrf' + Date.now().toString(36), password: 'Secret1234' }),
  });
  return res.status;
});
check('注册接口要求 CSRF header', noCsrfRegister === 403, String(noCsrfRegister));

// 16. 方法不允许 → 405
const wrongMethod = await page.evaluate(async () => (await fetch('/api/login')).status);
check('GET /api/login 返回 405', wrongMethod === 405, String(wrongMethod));

// 17. bcrypt 72 字节截断已修复：短前缀不能登录长密码账号
await fetch(BASE + '/api/debug/reset-attempts', { method: 'POST' }); // 清掉第 9 步留下的锁定
const longUser = `long_${Date.now().toString(36)}`;
const longPass = `A1!${'x'.repeat(97)}`; // 100 字符，超过 bcrypt 的 72 字节
const prefixPass = `A1!${'x'.repeat(69)}`; // 恰好 72 字符
const longCheck = await page.evaluate(async ([u, p, prefix]) => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const headers = { 'content-type': 'application/json', 'x-csrf-token': token };
  const reg = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: u, password: p }) });
  const short = await fetch('/api/login', { method: 'POST', headers, body: JSON.stringify({ username: u, password: prefix }) });
  const full = await fetch('/api/login', { method: 'POST', headers, body: JSON.stringify({ username: u, password: p }) });
  return { reg: reg.status, short: short.status, full: full.status };
}, [longUser, longPass, prefixPass]);
check('长密码不再被截断（短前缀登录失败）', longCheck.reg === 201 && longCheck.short === 401 && longCheck.full === 200,
  JSON.stringify(longCheck));

// 18. 中文用户名与密码一律拒绝
const rejected = await page.evaluate(async () => {
  const token = document.cookie.split('; ').find(x => x.startsWith('csrf='))?.slice(5);
  const headers = { 'content-type': 'application/json', 'x-csrf-token': token };
  const badName = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: '郭小林', password: 'Secret1234' }) });
  const badPass = await fetch('/api/register', { method: 'POST', headers, body: JSON.stringify({ username: 'cnpass' + Date.now().toString(36), password: '中文密码测试中文' }) });
  return { name: badName.status, pass: badPass.status, nameBody: await badName.json(), passBody: await badPass.json() };
});
check('中文用户名被拒绝', rejected.name === 400, `${rejected.name} ${rejected.nameBody.message ?? ''}`);
check('中文密码被拒绝', rejected.pass === 400, `${rejected.pass} ${rejected.passBody.message ?? ''}`);

await browser.close();

const failed = results.filter(r => !r.ok);
console.log(`\n合计 ${results.length} 项，通过 ${results.length - failed.length} 项，失败 ${failed.length} 项`);
process.exit(failed.length ? 1 : 0);
