# Signet 模块接入与 HTTP API

## 接入 Node.js HTTP 服务

模块通过 ESM 导入，并附带 TypeScript 类型声明。在本仓库执行 `npm pack`，然后在应用目录安装生成的包：

```bash
npm install /path/to/node-session-authentication-1.0.0.tgz
```

应用启动时创建认证实例，将每个请求先交给认证模块，再分发给应用路由。需要 Node.js 22.5+（22.5–22.12 需加 `--experimental-sqlite`）。

```ts
import type { IncomingMessage, ServerResponse } from 'node:http';

export interface User {
  id: number;
  username: string;
  createdAt: number; // Unix timestamp in milliseconds
}

export function createAuth(options: { dbPath: string }): {
  handle(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  getUser(req: IncomingMessage): User | null;
};
```

- `dbPath`：SQLite 数据库路径。每个应用进程启动时创建一次认证实例。HTTPS 部署在启动前设置 `AUTH_COOKIE_SECURE=1`，其他选项见 [配置](../README.md#配置)。
- `handle`：处理并响应认证路由后返回 `true`。返回 `false` 时，由应用继续处理，请求体和响应均保持原状。
- `getUser`：验证请求里的会话 Cookie，返回用户；无有效会话时返回 `null`。应用可据此为受保护的接口返回 `401`。

在应用路由前挂载认证：

```js
import { createAuth } from 'node-session-authentication';

const auth = createAuth({ dbPath: '/var/lib/application/auth.db' });

async function dispatch(req, res) {
  if (await auth.handle(req, res)) return;
  if (req.url === '/api/orders' && !auth.getUser(req)) {
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: false, message: 'Sign in first.' }));
    return;
  }
  return applicationRouter(req, res);
}
```

`applicationRouter` 是应用的路由入口。将 `dispatch` 的异常交给 HTTP 服务的统一错误处理器。

## HTTP API

通过同源请求调用。登录后的会话由 `HttpOnly` 的 `sid` Cookie 携带，前端不需要读取或保存它。HTTPS 部署开启 `AUTH_COOKIE_SECURE=1`。

| 方法与路径 | 请求体 | 成功响应 | 业务错误 |
| --- | --- | --- | --- |
| `GET /api/me` | 无 | `200 { ok, user, csrfToken }`；未登录时 `user: null` | — |
| `POST /api/register` | `{ username, password }` | `201 { ok, message }`；不自动登录 | `400` 参数非法、`409` 用户名已占用、`429` 注册限流 |
| `POST /api/login` | `{ username, password }` | `200 { ok, user }`，设置会话 Cookie；此处 `user` 只有 `id` 和 `username` | `401` 凭据无效、`429` 登录限流 |
| `GET /api/profile` | 无 | `200 { ok, user }` | `401` 未登录 |
| `POST /api/logout` | 无 | `200 { ok }`，清除当前会话和认证 Cookie | — |
| `POST /api/logout-all` | 无 | `200 { ok, revoked }`，注销当前用户的所有会话；`revoked` 为删除的会话数 | `401` 未登录 |

- 请求体用 JSON。`/api/me` 与 `/api/profile` 的非空 `user` 包含 `id`、`username`、`createdAt`。
- 成功时 `ok: true`；错误响应包含 `{ ok: false, message }`。认证路由不支持的方法返回 `405` 并附带 `Allow`。模块将其他路径交给应用处理；独立服务对未知的 `/api/` 路径返回 `404`。
- 所有公开 `POST` 都需要 `X-CSRF-Token` 请求头，值取自 `GET /api/me` 返回的 `csrfToken`；校验失败返回 `403`。登录会换发 CSRF Cookie，退出会清除它，之后再做 `POST` 要重新取令牌。
- `429` 附带 `Retry-After` 响应头与 JSON 字段 `retryAfter`，单位均为秒；登录限流还返回 `scope`（`account` 或 `ip`）。

在浏览器中登录：

```js
async function signIn(username, password) {
  const session = await fetch('/api/me');
  if (!session.ok) throw new Error('Unable to fetch session status.');
  const { csrfToken } = await session.json();
  const response = await fetch('/api/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ username, password }),
  });
  return { status: response.status, data: await response.json() };
}
```

实现来源：[模块入口](../index.mjs)、[认证路由](../auth.mjs)、[Cookie 和 CSRF 配置](../config.mjs)。
