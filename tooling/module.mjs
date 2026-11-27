import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import test from 'node:test';
import { createSignet } from 'node-signet';
import { config } from '../src/config.mjs';

test('mounts Signet alongside host routes in the same HTTP server', async t => {
  const signet = createSignet({ dbPath: ':memory:' });
  const otherSignet = createSignet({ dbPath: ':memory:' });
  const server = http.createServer(async (req, res) => {
    try {
      if (await signet.handle(req, res)) return;
      if (req.url === '/api/echo') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        return res.end(Buffer.concat(chunks));
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ user: signet.getUser(req), otherUser: otherSignet.getUser(req) }));
    } catch (error) {
      res.writeHead(500);
      res.end(String(error));
    }
  });
  server.listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
  }));
  await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}`;
  const cookies = new Map();
  let csrf;
  async function request(path, { method = 'GET', body } = {}) {
    const headers = { cookie: [...cookies.values()].join('; ') };
    if (csrf) headers['x-csrf-token'] = csrf;
    if (body !== undefined) headers['content-type'] = 'application/json';
    const response = await fetch(url + path, { method, headers, body });
    for (const header of response.headers.getSetCookie()) {
      const [pair] = header.split(';');
      const name = pair.slice(0, pair.indexOf('='));
      cookies.set(name, pair);
    }
    return response;
  }

  const echo = await request('/api/echo', { method: 'POST', body: 'host body' });
  assert.equal(await echo.text(), 'host body');
  const reset = await request('/api/debug/reset-attempts', { method: 'POST' });
  assert.deepEqual(await reset.json(), { user: null, otherUser: null });
  const wrongMethod = await request('/api/login');
  assert.equal(wrongMethod.status, 405);
  assert.equal(wrongMethod.headers.get('allow'), 'POST');
  const me = await (await request('/api/me?source=host')).json();
  assert.equal(me.user, null);
  csrf = me.csrfToken;
  assert.ok(csrf);

  const body = JSON.stringify({ username: 'module_user', password: 'SafeModule123!' });
  assert.equal((await request('/api/register', { method: 'POST', body })).status, 201);
  const login = await request('/api/login', { method: 'POST', body });
  assert.equal(login.status, 200);
  const { user: { id, username } } = await login.json();
  assert.equal(username, 'module_user');

  const host = await (await request('/api/orders')).json();
  assert.deepEqual(Object.keys(host.user).sort(), ['createdAt', 'id', 'username']);
  assert.equal(host.user.id, id);
  assert.equal(host.user.username, username);
  assert.ok(Number.isInteger(host.user.createdAt));
  assert.equal(host.otherUser, null);
  csrf = (await (await request('/api/me')).json()).csrfToken;
  const logout = await request('/api/logout-all', { method: 'POST' });
  assert.equal(logout.status, 200);
  assert.deepEqual(await logout.json(), { ok: true, revoked: 1 });
  assert.deepEqual(await (await request('/api/orders')).json(), { user: null, otherUser: null });
});

test('single-site setup, password-only login, and session rotation', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'signet-single-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const dbPath = join(directory, 'auth.db');
  const logger = t.mock.method(console, 'error', () => {});
  const start = () => createSignet({ dbPath, mode: 'single' });
  let signet = start();
  const code = logger.mock.calls[0].arguments[0].split(' ').at(-1);
  assert.match(code, /^[\w-]{43}$/);
  assert.throws(() => createSignet({ dbPath }), /database mode does not match/);

  const server = http.createServer(async (req, res) => {
    try {
      if (await signet.handle(req, res)) return;
      res.writeHead(signet.getUser(req) ? 204 : 401).end();
    } catch (error) {
      res.writeHead(500).end(String(error));
    }
  });
  server.listen(0, '127.0.0.1');
  t.after(() => new Promise(resolve => server.close(resolve)));
  await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}`;
  function client(ip) {
    const cookies = new Map();
    return async (path, data, { csrf = true } = {}) => {
      const headers = { cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join('; ') };
      if (ip) headers['cf-connecting-ip'] = ip;
      if (data !== undefined) headers['content-type'] = 'application/json';
      if (csrf && cookies.has('csrf')) headers['x-csrf-token'] = cookies.get('csrf');
      const response = await fetch(url + path, {
        method: data === undefined ? 'GET' : 'POST', headers, body: JSON.stringify(data),
      });
      for (const header of response.headers.getSetCookie()) {
        const pair = header.split(';')[0];
        const separator = pair.indexOf('=');
        cookies.set(pair.slice(0, separator), pair.slice(separator + 1));
      }
      return response;
    };
  }
  const first = client();
  const second = client();
  const password = 'ModulePassword!1';
  const newPassword = 'ModulePassword!2';
  assert.equal((await first('/protected')).status, 401);
  const me = await (await first('/api/me')).json();
  assert.equal(me.setupRequired, true);
  assert.equal(me.user, null);
  assert.equal((await first('/api/register', { username: 'someone', password })).status, 404);
  assert.equal((await first('/api/setup', { code, password }, { csrf: false })).status, 403);
  assert.equal((await first('/api/setup', { code: 'bad', password })).status, 401);
  const realNow = Date.now.bind(Date);
  const clock = t.mock.method(Date, 'now', () => realNow() + 16 * 60_000);
  assert.equal((await first('/api/setup', { code, password })).status, 401);
  clock.mock.restore();
  signet = start();
  const freshCode = logger.mock.calls[1].arguments[0].split(' ').at(-1);
  assert.notEqual(freshCode, code);
  assert.equal((await first('/api/setup', { code, password })).status, 401);
  await second('/api/me');
  const [installed, rejected] = await Promise.all([
    first('/api/setup', { code: freshCode, password }),
    second('/api/setup', { code: freshCode, password }),
  ]);
  assert.deepEqual([installed.status, rejected.status].sort(), [201, 409]);
  const [owner, peer] = installed.status === 201 ? [first, second] : [second, first];
  assert.equal((await owner('/protected')).status, 204);
  assert.equal((await (await owner('/api/me')).json()).setupRequired, false);
  signet = start();
  assert.equal(logger.mock.callCount(), 2);
  assert.equal((await owner('/protected')).status, 204);
  assert.equal((await peer('/api/password', { currentPassword: password, newPassword })).status, 401);
  assert.equal((await peer('/api/login', { password })).status, 200);
  assert.equal((await owner('/api/password', { currentPassword: 'wrong', newPassword })).status, 401);
  assert.equal((await owner('/api/password', { currentPassword: password, newPassword })).status, 200);
  assert.equal((await owner('/protected')).status, 204);
  assert.equal((await peer('/protected')).status, 401);
  assert.equal((await peer('/api/login', { password })).status, 401);
  assert.equal((await peer('/api/login', { password: newPassword })).status, 200);

  // Simulate distinct client addresses forwarded by a trusted local proxy.
  const originalProxies = config.trustedProxies;
  config.trustedProxies = [{ network: 0x7f000001, bits: 32 }];
  t.after(() => { config.trustedProxies = originalProxies; });
  const blocked = client('192.0.2.1');
  await blocked('/api/me');
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await blocked('/api/login', { password: 'wrong' });
    assert.equal(response.status, attempt === 4 ? 429 : 401);
  }
  for (let index = 2; index <= 12; index++) {
    const other = client(`192.0.2.${index}`);
    await other('/api/me');
    assert.equal((await other('/api/login', { password: 'wrong' })).status, 401);
  }
  assert.equal((await blocked('/api/login', { password: newPassword })).status, 429);
  const unaffected = client('192.0.2.13');
  await unaffected('/api/me');
  assert.equal((await unaffected('/api/login', { password: newPassword })).status, 200);
});
