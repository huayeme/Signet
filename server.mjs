import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from './config.mjs';
import { createAuthInstance } from './auth.mjs';
import { fail, send, sendError } from './responses.mjs';

const { getUser, handle, sweepExpired } = createAuthInstance({
  dbPath: config.databaseFile,
  testMode: process.env.AUTH_DEMO_TEST === '1',
});

/* ---------------- Static files ---------------- */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
};

async function serveStatic(res, pathname) {
  const relative = normalizePublicPath(pathname);
  if (!relative) return false;
  const file = path.join(config.publicDir, relative);
  let data;
  try {
    data = await fs.readFile(file);
  } catch {
    return false;
  }
  send(res, 200, data.toString('utf8'), {
    'content-type': MIME[path.extname(file)] || 'application/octet-stream',
    'cache-control': 'no-cache',
  });
  return true;
}

function normalizePublicPath(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // Treat malformed percent encoding (such as /%E0%A4%A) as a missing path.
    return null;
  }
  if (decoded.includes('\0')) return null;
  const relative = decoded === '/' ? 'login.html' : decoded.replace(/^\/+/, '');
  const resolved = path.resolve(config.publicDir, relative);
  return resolved.startsWith(config.publicDir + path.sep) ? resolved.slice(config.publicDir.length + 1) : null;
}

async function handlePage(req, res, page) {
  const user = getUser(req);
  const target = user ? 'home.html' : 'login.html';
  if (page !== target) {
    res.writeHead(302, { location: '/' + target });
    return res.end();
  }
  return serveStatic(res, '/' + page);
}

async function route(req, res) {
  if (await handle(req, res)) return;
  const { pathname } = new URL(req.url, 'http://localhost');
  if (pathname.startsWith('/api/')) return fail(res, 404, 'Endpoint not found.');

  if (req.method !== 'GET') {
    res.setHeader('allow', 'GET');
    return fail(res, 405, 'Method not allowed.');
  }
  if (pathname === '/') return handlePage(req, res, getUser(req) ? 'home.html' : 'login.html');
  if (pathname === '/login.html' || pathname === '/home.html') return handlePage(req, res, pathname.slice(1));
  if (await serveStatic(res, pathname)) return;
  return send(res, 404, 'Not Found');
}

const server = http.createServer((req, res) => {
  route(req, res).catch(error => sendError(res, error));
});

const sweep = setInterval(sweepExpired, 60 * 60 * 1000);
sweep.unref();

server.listen(config.port, config.host, () => {
  console.log(`Auth Demo listening at http://${config.host}:${config.port}`);
  console.log(`Database: ${config.databaseFile}`);
});
