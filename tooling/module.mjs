import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import test from 'node:test';
import { createSignet } from 'node-signet';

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
