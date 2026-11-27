# Signet 接入与部署指南

Signet 为 Node.js HTTP 应用提供密码登录和服务端会话管理。默认支持多账号注册；嵌入时也可选择不开放注册的单人模式。账号与会话保存在 SQLite 中，浏览器通过 Cookie 保持登录。

- **已有主站？** 将 Signet 嵌入主站进程，继续使用主站的页面、域名和 HTTPS。无需另起认证服务。
- **想直接使用注册和登录页面？** 独立运行 Signet，使用自带的注册、登录与个人资料页面。

两种方式都需要 Node.js 22.5 或更新版本；使用 22.5–22.12 时，在启动进程前设置 `NODE_OPTIONS=--experimental-sqlite`。

## 嵌入现有主站

1. 在 Signet 仓库运行 `npm pack` 生成安装包。在主站目录安装这份文件：

   ```sh
   npm install /path/to/node-signet-1.0.0.tgz
   ```

2. 主站启动时创建一个 Signet 实例，数据库路径应指向可写的持久目录。先让 Signet 处理认证请求，再把其余请求交给主站路由。应在主站解析请求体之前交给 Signet，以便它读取登录和注册请求的 JSON。
3. 主站提供登录和注册页面，使用下方的 [HTTP API](#http-api)。主站的受保护路由可用 `getUser()` 判断当前请求是否已登录；无有效会话返回 `null`，有会话返回 `{ id, username, createdAt }`。`createdAt` 为 Unix 毫秒时间戳。

下面是完整的 Node.js HTTP 接入示例。在已有服务中，把同样的分发逻辑放进主站的请求处理器即可，不需要重新监听端口。

```js
import { createServer } from 'node:http';
import { createSignet } from 'node-signet';

const signet = createSignet({ dbPath: './data/signet.db' });

const server = createServer(async (req, res) => {
  try {
    if (await signet.handle(req, res)) return;

    const { pathname } = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && pathname === '/account') {
      const user = signet.getUser(req);
      res.writeHead(user ? 200 : 401, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      });
      res.end(JSON.stringify(user ? { user } : { message: 'Sign in first.' }));
      return;
    }

    res.writeHead(404).end('Not found');
  } catch (error) {
    console.error(error);
    if (res.headersSent) res.destroy();
    else res.writeHead(500).end('Internal server error');
  }
});

server.listen(3000, '127.0.0.1');
```

`handle()` 返回 `true` 表示 Signet 已发送响应；返回 `false` 时，请继续执行主站路由。模块支持 ESM，并附带 TypeScript 类型声明。

### 单人站点

使用独立、持久的数据库路径；同一个数据库不能切换模式。单人部署只运行一个 Signet 实例。

```js
const signet = createSignet({ dbPath: './data/site-auth.db', mode: 'single' });
```

1. 页面先调用 `GET /api/me`，读取 `setupRequired` 和 `csrfToken`。未设置密码时显示初始化向导。Signet 启动时把一次性安装码打印到服务端终端（标准错误），15 分钟内有效；超时且尚未完成时，重启服务可重新生成。不要公开该日志，服务端也不要通过接口返回安装码。
2. 用户手动输入安装码、设置站点密码，提交 `POST /api/setup`。成功后安装码失效，当前浏览器自动登录。用户不需要填写用户名，返回的 `username` 是内部名称 `site-owner`。
3. 设置完成后，只凭站点密码登录；在设置里提交当前密码和新密码即可改密。改密会撤销全部旧会话，并给当前浏览器换发会话。初始化、登录和改密成功后，下一次写入前重新读取 `/api/me` 获取换发的 CSRF 令牌。

Signet 只负责鉴权；主站自行提供向导页面、模型 API 配置，并用 `getUser()` 保护聊天、工作区等 HTTP 接口及 WebSocket 升级请求。`setupRequired: false` 只代表站点密码已设置，不代表主站向导已完成。

## 独立运行

在 Signet 仓库目录运行：

```sh
npm ci --omit=dev
npm start
```

打开 <http://127.0.0.1:53001>。首次启动时自动创建 `data/signet.db`；该路径可通过 `SIGNET_DB` 调整。

## HTTPS 部署

| 接入方式 | HTTPS 怎么开启 |
| --- | --- |
| 嵌入主站 | 继续使用主站的 HTTPS：可以由主站持有 TLS 证书，也可以由主站前的反向代理处理 TLS。认证接口与页面使用同一域名和端口。 |
| 独立运行 | Signet 监听本机 HTTP。在反向代理上配置 HTTPS 证书，把外部 HTTPS 请求转发到 `http://127.0.0.1:53001`；将公开的 HTTP 地址重定向到 HTTPS。 |

两种方式都应在进程启动前设置 `SIGNET_COOKIE_SECURE=1`，使浏览器只经 HTTPS 发送认证 Cookie。本地以 HTTP 调试时保留默认值 `0`。

默认按连接对端地址限流。若反向代理会覆盖客户端传入的 `CF-Connecting-IP`，并写入真实来源地址，可用 `SIGNET_TRUSTED_PROXIES` 只信任该代理的 IPv4 地址或网段。未配置时，同一代理后的用户可能共用来源地址额度。

上线后从浏览器打开 HTTPS 地址，完成注册或单人初始化，刷新后确认仍保持登录；退出后确认受保护的页面或接口恢复到未登录状态。升级时继续使用原数据库路径，以保留账号与会话。

## HTTP API

浏览器使用同源请求。处理表单时，先调用 `GET /api/me` 获取 `csrfToken`；每个 `POST` 都通过 `X-CSRF-Token` 请求头传入该值。带请求体时使用 `Content-Type: application/json`。登录后浏览器会自动保存并发送 `HttpOnly` 会话 Cookie `sid`；登录会换发 CSRF 令牌，退出会清除令牌，因此下次提交前应重新调用 `GET /api/me`。

| 方法与路径 | 请求体 | 成功响应 | 业务错误 |
| --- | --- | --- | --- |
| `GET /api/me` | 无 | `200 { ok, user, csrfToken }`；未登录时 `user: null` | — |
| `POST /api/register` | `{ username, password }` | `201 { ok, message }`；不自动登录 | `400` 参数非法、`409` 用户名已占用、`429` 注册限流 |
| `POST /api/login` | `{ username, password }` | `200 { ok, user }`，设置会话 Cookie；此处 `user` 只有 `id` 和 `username` | `401` 凭据无效、`429` 登录限流 |
| `GET /api/profile` | 无 | `200 { ok, user }` | `401` 未登录 |
| `POST /api/logout` | 无 | `200 { ok }`，清除当前会话和认证 Cookie | — |
| `POST /api/logout-all` | 无 | `200 { ok, revoked }`，注销当前用户的所有会话；`revoked` 为删除的会话数 | `401` 未登录 |

- 成功响应包含 `ok: true`；错误响应包含 `ok: false` 和 `message`。`/api/me` 和 `/api/profile` 返回的非空 `user` 包含 `id`、`username`、`createdAt`。
- CSRF 校验失败返回 `403`，无效 JSON 返回 `400`，请求体超限返回 `413`。认证路径使用不支持的方法时返回 `405`，并在 `Allow` 中列出支持的方法。
- 限流响应 `429` 同时返回 `Retry-After` 响应头和 JSON 字段 `retryAfter`，单位为秒。登录限流另含 `scope`：`account` 表示账号或账号与来源地址组合，`ip` 表示来源地址。

### 单人模式差异

| 方法与路径 | 请求体 | 成功响应 | 业务错误 |
| --- | --- | --- | --- |
| `GET /api/me` | 无 | 额外返回布尔值 `setupRequired` | — |
| `POST /api/setup` | `{ code, password }` | `201 { ok, user }`，设置会话 Cookie | `400` 密码不合规、`401` 安装码无效或过期、`409` 已初始化、`429` 限流 |
| `POST /api/login` | `{ password }` | 同上方多账号登录响应 | `401` 密码错误、`429` 限流 |
| `POST /api/password` | `{ currentPassword, newPassword }` | `200 { ok }`，换发会话 Cookie | `400` 新密码不合规、`401` 未登录或当前密码错误、`429` 限流 |
| `POST /api/register` | — | 不开放 | `404` |

## 账号与会话

- 用户名为 3–32 个 ASCII 字母、数字、下划线、句点或连字符；密码默认允许 8–128 个可见 ASCII 字符（不含空格），并拒绝常见弱口令、纯数字和单一字符重复。
- 密码使用 SHA-256 预哈希和 bcrypt 存储。服务端支持撤销当前会话或账号的全部会话，并校验写入请求的 CSRF 令牌。
- 登录失败按账号与来源地址组合计数；仅多账号模式额外按账号跨来源累计锁定。每个来源每分钟最多提交 60 次登录请求。注册按来源地址限制频率，IPv6 来源按 `/64` 归组。

## 配置

在启动进程前设置所需环境变量：

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `SIGNET_HOST` | `127.0.0.1` | 独立服务监听地址 |
| `SIGNET_PORT` | `53001` | 独立服务监听端口 |
| `SIGNET_DB` | `data/signet.db` | 独立服务的 SQLite 数据库路径；模块接入使用 `dbPath` |
| `SIGNET_COOKIE_SECURE` | `0` | 设为 `1` 时为认证 Cookie 添加 `Secure` |
| `SIGNET_TRUSTED_PROXIES` | 空 | 允许提供 `CF-Connecting-IP` 的可信 IPv4 地址或 CIDR，以逗号分隔 |
| `SIGNET_BCRYPT_ROUNDS` | `12` | bcrypt 代价因子 |
| `SIGNET_PASSWORD_MIN` | `8` | 服务端密码最小长度 |
| `SIGNET_PASSWORD_MAX` | `128` | 服务端密码最大长度 |
| `SIGNET_SESSION_TTL_MIN` | `10080` | 会话有效期（分钟） |
| `SIGNET_LOGIN_WINDOW_SEC` | `900` | 账号与来源地址组合的失败计数窗口（秒） |
| `SIGNET_LOGIN_MAX_FAILURES` | `5` | 每个组合在计数窗口内的失败上限 |
| `SIGNET_LOGIN_LOCK_MIN` | `5` | 每个组合的限流时长（分钟） |
| `SIGNET_LOGIN_ACCOUNT_MAX_FAILURES` | `15` | 仅多账号模式：同一账号跨来源累计失败上限 |
| `SIGNET_LOGIN_ACCOUNT_LOCK_MIN` | `60` | 仅多账号模式：账号跨来源锁定时长（分钟） |
| `SIGNET_REGISTER_MAX` | `10` | 每个来源在窗口内可创建的账号数 |
| `SIGNET_REGISTER_WINDOW_MIN` | `60` | 注册计数窗口（分钟） |
| `SIGNET_MAX_BODY_BYTES` | `8192` | 请求体大小上限（字节） |
