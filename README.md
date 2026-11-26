# Signet

Signet 为 Node.js HTTP 应用提供账号注册、密码登录和服务端会话管理。认证数据保存在 SQLite 中；浏览器通过 `HttpOnly` Cookie 携带会话标识。可通过 `createSignet()` 接入现有服务，也可独立运行，使用自带的注册、登录和个人资料页面。

## 运行服务

需要 Node.js 22.5 或更高版本。Node.js 22.5–22.12 需设置 `NODE_OPTIONS=--experimental-sqlite`。

```sh
npm ci --omit=dev
npm start
```

访问 <http://127.0.0.1:53001>。默认数据库为项目目录下的 `data/signet.db`，首次启动时自动创建。

## 接入应用

在本仓库执行 `npm pack`，在应用中安装生成的 `.tgz`。应用启动时创建认证实例，将请求交给 `handle()` 分发，并通过 `getUser()` 获取当前登录用户。参阅 [模块接入与 HTTP API](docs/http-api.md)。

## 账号与会话

- 用户名为 3–32 个 ASCII 字母、数字、下划线、句点或连字符；密码默认允许 8–128 个可见 ASCII 字符（不含空格），并拒绝常见弱口令、纯数字和单一字符重复。
- 密码使用 SHA-256 预哈希和 bcrypt 存储。服务端支持撤销当前会话或账号的全部会话，并校验写入请求的 CSRF 令牌。
- 登录失败分别按账号与来源地址组合、账号跨来源累计计数；每个来源每分钟最多提交 60 次登录请求。注册按来源地址限制频率，IPv6 来源按 `/64` 归组。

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
| `SIGNET_LOGIN_ACCOUNT_MAX_FAILURES` | `15` | 同一账号跨来源累计失败上限 |
| `SIGNET_LOGIN_ACCOUNT_LOCK_MIN` | `60` | 账号跨来源限流时长（分钟） |
| `SIGNET_REGISTER_MAX` | `10` | 每个来源在窗口内可创建的账号数 |
| `SIGNET_REGISTER_WINDOW_MIN` | `60` | 注册计数窗口（分钟） |
| `SIGNET_MAX_BODY_BYTES` | `8192` | 请求体大小上限（字节） |

## 部署

- 在反向代理上终止 TLS，并设置 `SIGNET_COOKIE_SECURE=1`。保持页面与认证 API 同源。
- 默认使用连接对端作为来源地址。若代理会覆盖 `CF-Connecting-IP`，可用 `SIGNET_TRUSTED_PROXIES` 指定该代理的地址范围，使限流按实际客户端计数。
- 将数据库放在有持久存储的可写目录。部署升级时，通过 `SIGNET_DB` 或 `dbPath` 继续指向已有数据库，以保留账号和会话。
