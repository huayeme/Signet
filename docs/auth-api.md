# 主站认证接口

## npm 模块接口

模块支持 ESM，内含 TypeScript 类型声明，尚未发布到 npm。先在本仓库执行 `npm pack`，再在主站安装生成的包：

```bash
npm install /path/to/auth-demo-1.0.0.tgz
```

主站启动时同步创建认证实例，先将请求交给认证模块，再交给自己的路由。不需要单独启动认证服务。需要 Node.js 22.5+（22.5–22.12 需加 `--experimental-sqlite`）。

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

- `dbPath`：认证用 SQLite 文件路径；每个主站进程启动时创建一次实例。HTTPS 部署应在启动前设置 `AUTH_DEMO_COOKIE_SECURE=1`，其他设置见 [README](../README.md#配置环境变量)。
- `handle`：表中认证路由已响应时返回 `true`，主站不要再写响应；其他路由返回 `false`，不读取请求体、不写响应。模块不接管页面、静态资源或测试接口。
- `getUser`：验证请求里的会话 Cookie，返回用户；无有效会话时返回 `null`。主站受保护的接口应自行据此返回 `401`。

接入示例：

```js
import { createAuth } from 'auth-demo';

const auth = createAuth({ dbPath: '/var/lib/main-site/auth.db' });

async function dispatch(req, res) {
  if (await auth.handle(req, res)) return;
  if (req.url === '/api/orders' && !auth.getUser(req)) {
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: false, message: 'Sign in first.' }));
    return;
  }
  return mainSiteRouter(req, res);
}
```

`mainSiteRouter` 是主站现有路由；由 HTTP 服务的统一错误处理器接管 `dispatch` 抛出的错误。

## HTTP 接口（仓库当前实现）

通过同源请求调用。登录后的会话由 `HttpOnly` 的 `sid` Cookie 携带，前端不需要读取或保存它。HTTPS 部署开启 `AUTH_DEMO_COOKIE_SECURE=1`。

| 方法与路径 | 请求体 | 成功响应 | 业务错误 |
| --- | --- | --- | --- |
| `GET /api/me` | 无 | `200 { ok, user, csrfToken }`；未登录时 `user: null` | — |
| `POST /api/register` | `{ username, password }` | `201 { ok, message }`；不自动登录 | `400` 参数非法、`409` 用户名已占用、`429` 注册限流 |
| `POST /api/login` | `{ username, password }` | `200 { ok, user }`，设置会话 Cookie；此处 `user` 只有 `id` 和 `username` | `401` 凭据无效、`429` 登录限流 |
| `GET /api/profile` | 无 | `200 { ok, user }` | `401` 未登录 |
| `POST /api/logout` | 无 | `200 { ok }`，清除当前会话和认证 Cookie | — |
| `POST /api/logout-all` | 无 | `200 { ok, revoked }`，注销当前用户的所有会话；`revoked` 为删除的会话数 | `401` 未登录 |

- 请求体用 JSON。`/api/me` 与 `/api/profile` 的非空 `user` 包含 `id`、`username`、`createdAt`。
- 成功时 `ok: true`；错误响应为 `{ ok: false, message }`。认证路由不支持的方法返回 `405` 并附带 `Allow`；未知 API 由主站处理（独立演示返回 `404`）。
- 所有公开 `POST` 都需要 `X-CSRF-Token` 请求头，值取自 `GET /api/me` 返回的 `csrfToken`；校验失败返回 `403`。登录会换发 CSRF Cookie，退出会清除它，之后再做 `POST` 要重新取令牌。
- `429` 附带 `Retry-After` 响应头与 JSON 字段 `retryAfter`，单位均为秒；登录限流还返回 `scope`（`account` 或 `ip`）。
- 测试重置接口不属于主站接入契约。

浏览器登录示例：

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
