// 安全回归：针对已修复的边界缺陷做可重复验证。
// 运行前提：AUTH_DEMO_TEST=1 启动服务（并发注册与计时测试需要重置限流记录）。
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
    console.error('需要以 AUTH_DEMO_TEST=1 启动服务，否则无法重置限流记录。');
    process.exit(2);
  }
  if (mode.status !== 200) {
    console.error(`重置限流接口异常：HTTP ${mode.status}`);
    process.exit(2);
  }

  const me = await request('/api/me');
  if (me.status !== 200 || !jar.csrf) {
    console.error(`无法获取 CSRF token：HTTP ${me.status} ${me.text}`);
    process.exit(2);
  }

  const user = `sec_${tag}`;
  const registered = await request('/api/register', {
    method: 'POST',
    body: { username: user, password: pass },
    headers: { 'x-csrf-token': jar.csrf },
  });
  if (registered.status !== 201) {
    console.error(`准备测试账号失败：HTTP ${registered.status} ${registered.text}`);
    process.exit(2);
  }

  // 1. 登录耗时：不存在的用户也应付出与真实校验同量级的 bcrypt 代价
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
    '不存在用户的登录耗时不明显短于真实用户',
    missingMedian >= Math.max(50, existingMedian * 0.5),
    `已有用户 ${existingMedian.toFixed(0)}ms / 不存在 ${missingMedian.toFixed(0)}ms`,
  );

  // 2. 并发同名注册：只能成功一次，其余必须 409 而不是 500
  await reset();
  const duplicateUser = `dup_${tag}`;
  const duplicateResponses = await Promise.all(Array.from({ length: 4 }, () => request('/api/register', {
    method: 'POST',
    body: { username: duplicateUser, password: pass },
    headers: { 'x-csrf-token': jar.csrf },
  })));
  const duplicateCodes = duplicateResponses.map(response => response.status).sort();
  record(
    '并发同名注册只成功一次，其余返回 409',
    duplicateCodes.filter(code => code === 201).length === 1 &&
      duplicateCodes.filter(code => code === 409).length === 3,
    duplicateCodes.join(','),
  );
  await reset();

  // 3. 畸形 Cookie 不能把整条请求打成 500
  const badCookie = await request('/api/me', { cookie: 'sid=%' });
  let badCookieUser;
  try {
    badCookieUser = JSON.parse(badCookie.text).user;
  } catch {
    badCookieUser = undefined;
  }
  record(
    '畸形 Cookie 按未登录处理而不是 500',
    badCookie.status === 200 && badCookieUser === null,
    `HTTP ${badCookie.status} ${badCookie.text.slice(0, 80)}`,
  );

  // 4. 非法百分号编码按不存在的静态路径处理
  const badPath = await request('/%E0%A4%A');
  record('畸形 URL 编码返回 404 而不是 500', badPath.status === 404, `HTTP ${badPath.status}`);

  // 5. 请求体超限应拿到明确的 413，而不是连接被重置
  let oversized;
  try {
    oversized = await request('/api/register', {
      method: 'POST',
      body: { username: `big_${tag}`, password: 'x'.repeat(9000) },
      headers: { 'x-csrf-token': jar.csrf },
    });
    record('超限请求返回 413 而不是连接重置', oversized.status === 413, `HTTP ${oversized.status} ${oversized.text.slice(0, 80)}`);
  } catch (error) {
    record('超限请求返回 413 而不是连接重置', false, `请求失败：${error.message}`);
  }

  // 整个回归过程中不应出现任何 500
  record('回归过程中没有 500 响应', !statuses.includes(500), statuses.join(','));

  const failed = results.filter(result => !result.ok);
  console.log(`\n合计 ${results.length} 项，通过 ${results.length - failed.length} 项，失败 ${failed.length} 项`);
  if (failed.length) {
    for (const item of failed) console.log(`- ${item.name}${item.detail ? ` → ${item.detail}` : ''}`);
  }
  process.exit(failed.length ? 1 : 0);
}

main().catch(error => {
  console.error('测试无法运行：', error);
  process.exit(2);
});
