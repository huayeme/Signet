/* ---------------- Responses ---------------- */

export function send(res, code, body, headers = {}) {
  const data = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(code, {
    'content-type': 'text/plain; charset=utf-8',
    'content-length': data.length,
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'same-origin',
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ...headers,
  });
  res.end(data);
}
export const sendJson = (res, code, obj, headers) => send(res, code, JSON.stringify(obj), {
  'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers,
});

export function fail(res, code, message) {
  sendJson(res, code, { ok: false, message });
}

export function sendError(res, error) {
  const status = error.status || 500;
  if (status === 500) console.error(error);
  if (res.headersSent) return res.end();
  // Do not reuse the connection after rejecting an oversized request.
  if (status === 413) res.setHeader('connection', 'close');
  return fail(res, status, status === 500 ? 'Internal server error.' : error.message);
}
