# 认证演示：密码 + Session Cookie

一个独立于 pi-web 的可运行示例，演示“密码认证 + 外围安全实践”的经典组合。项目自带 `package.json`，不依赖 pi-web 的目录结构或 `node_modules`。

## 账号体系约定

- **用户名**：3~32 位，仅 `A-Z a-z 0-9 _ . -`
- **密码**：8~128 位，仅 ASCII 可见字符（字母、数字、常用符号），不含空格与中文
- 明确拒绝中文的收益：避免多字节字符被 bcrypt 按字节截断，也避免全角/半角同形字造成的仿冒账号

## 界面

- 登录与注册是同一张卡片内的**两个页签**，不再上下堆叠；`#register` 可深链直达注册页签
- 页签遵循 WAI-ARIA tabs 模式：方向键切换、`aria-selected`、各自独立的面板与提示区
- 视觉对齐 Apple：系统字体、系统蓝、iOS 分段控件、毛玻璃卡片与发丝分隔线，浅色为暖白、深色落到纯黑；支持 375px 窄屏与 `prefers-reduced-motion`
- 注册成功会自动切回登录页签，并在登录面板再次给出成功提示

## 包含的安全实践

| 实践 | 实现位置 |
| --- | --- |
| SHA-256 预哈希 + bcrypt（代价因子 12），消除 72 字节截断 | `security.mjs` |
| 密码策略：长度、字符集、非纯数字、非重复字符、弱口令表 | `security.mjs` |
| 密码策略在服务端强制执行，前端只做即时提示 | `security.mjs` / `public/login.js` |
| 会话存服务端，Cookie 只存随机 sid | `auth.mjs` `createSession` |
| Cookie 安全属性：HttpOnly / SameSite=Lax | `auth.mjs` `cookie()` |
| CSRF 双提交令牌（登录、注册、退出当前会话或全部会话均需校验） | `auth.mjs` `checkCsrf()` |
| 登录限流：同一用户名＋来源 IP 在 15 分钟内失败 5 次，限制该组合 5 分钟；同一用户名跨来源累计失败 15 次，限制该用户名 60 分钟；每个来源 IP 每 60 秒最多 60 次登录提交 | `auth.mjs` `recordFailure()` / `recordAccountFailure()` / `takeLoginIpSlot()` |
| 注册限流：同一 IP 每小时最多 10 个账号 | `auth.mjs` `registerQuotaRemaining()` |
| 防用户名枚举（用户不存在也跑一次 bcrypt） | `auth.mjs` `handleLogin` |
| 未支持的方法返回 405 并带 Allow | `auth.mjs` `handle()` / `server.mjs` `route()` |
| 请求体上限、静态文件路径穿越防护、CSP 等安全响应头 | `auth.mjs` / `server.mjs` / `responses.mjs` |

## 作为模块接入

在本仓库执行 `npm pack`，将生成的 `.tgz` 安装到主站。模块导出 `createAuth({ dbPath })`，主站可用返回的 `handle` 处理认证路由，用 `getUser` 读取当前用户，无需另启认证服务。详见 [模块接口与接入示例](docs/auth-api.md#npm-模块接口)。

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/me` | 当前用户、CSRF token |
| GET | `/api/profile` | 当前用户资料，未登录 401 |
| POST | `/api/register` | 注册，需 CSRF |
| POST | `/api/login` | 登录，需 CSRF；429 返回 `retryAfter` 秒数和 `scope`（`account` 表示用户名或用户名＋来源 IP 限流，`ip` 表示来源 IP 总限流） |
| POST | `/api/logout` | 退出当前会话，需 CSRF |
| POST | `/api/logout-all` | 注销当前用户的所有会话，需登录和 CSRF；返回注销数量 `revoked` |
| POST | `/api/debug/reset-attempts` | 仅 `AUTH_DEMO_TEST=1` 时可用，测试用 |

请求和响应示例见 [HTTP 接口文档](docs/auth-api.md#http-接口仓库当前实现)。

## 运行

需要 Node.js 22.5+（22.5–22.12 需设置 `NODE_OPTIONS=--experimental-sqlite`）。

```bash
npm install
npm start
# Open http://127.0.0.1:53001
```

数据存 `data/auth-demo.db`（已 gitignore），删掉即可重置。

## 验证

`npm run test:module` 无需启动独立服务，用于验证模块接入和会话流程。

测试脚本要求服务以测试模式启动（`/api/debug/reset-attempts` 只在 `AUTH_DEMO_TEST=1` 时开放）：

```bash
# Windows PowerShell
$env:AUTH_DEMO_TEST='1'; npm start

# macOS / Linux
AUTH_DEMO_TEST=1 npm start
```

另开一个终端：

```bash
npm run verify      # Basic end-to-end checks (22)
npm run test:ux     # Browser UX checks (66)
npm run test:edge   # Edge cases and errors (30)
npm run test:security  # Security regression checks (11)
npm run shot        # Optional: capture login and profile screenshots
```

脚本使用本机已安装的 Chrome（Playwright `channel: 'chrome'`），截图与结果写入 `data/ux/`（已 gitignore，不入库）。服务不在默认端口时用 `BASE` 指定，例如 `$env:BASE='http://127.0.0.1:53003'`；若服务使用了自定义 `AUTH_DEMO_DB`，测试终端也要设置同一个值。

测试会在数据库里创建若干 `demo_*` / `ux_*` 临时账号，介意的话删掉 `data/auth-demo.db` 再跑即可。

覆盖的关键点：未登录拦截、弱密码与非法字符拒绝、确认密码不一致、显示/隐藏密码、强度提示、
页签切换与深链、账号＋来源 IP 限流倒计时（同一标签页刷新后保留，换账号可继续登录）、长密码不被截断、会话过期、多设备并存、
连点只建一个会话、移动端与深色模式、CSRF、注册限流、405 语义、路径穿越；
安全回归另外覆盖登录耗时侧信道、并发同名注册、畸形 Cookie/URL 编码和请求体超限 413。

## 配置（环境变量）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUTH_DEMO_PORT` | 53001 | 端口 |
| `AUTH_DEMO_HOST` | 127.0.0.1 | 监听地址 |
| `AUTH_DEMO_TRUSTED_PROXIES` | 空 | 逗号分隔的可信 IPv4 地址或 CIDR；只接受这些代理传入的 `CF-Connecting-IP` |
| `AUTH_DEMO_DB` | 数据目录下 db | 数据库路径 |
| `AUTH_DEMO_BCRYPT_ROUNDS` | 12 | bcrypt 代价因子 |
| `AUTH_DEMO_PASSWORD_MIN` / `_MAX` | 8 / 128 | 密码长度范围 |
| `AUTH_DEMO_SESSION_TTL_MIN` | 10080 | 会话有效期（分钟） |
| `AUTH_DEMO_LOGIN_WINDOW_SEC` | 900 | 用户名＋来源 IP 的失败计数窗口（秒） |
| `AUTH_DEMO_LOGIN_MAX_FAILURES` | 5 | 用户名＋来源 IP 在窗口期内的失败次数上限 |
| `AUTH_DEMO_LOGIN_LOCK_MIN` | 5 | 用户名＋来源 IP 限流时长（分钟） |
| `AUTH_DEMO_LOGIN_ACCOUNT_MAX_FAILURES` | 15 | 同一用户名跨来源累计失败次数上限，登录成功后清零 |
| `AUTH_DEMO_LOGIN_ACCOUNT_LOCK_MIN` | 60 | 用户名跨来源限流时长（分钟） |
| `AUTH_DEMO_REGISTER_MAX` | 10 | 每窗口期最多注册账号数 |
| `AUTH_DEMO_REGISTER_WINDOW_MIN` | 60 | 注册限流窗口（分钟） |
| `AUTH_DEMO_MAX_BODY_BYTES` | 8192 | 请求体大小上限（字节） |
| `AUTH_DEMO_COOKIE_SECURE` | 0 | 设为 `1` 时 Cookie 加 `Secure`（HTTPS 部署必须开启） |
| `AUTH_DEMO_TEST` | 0 | 设为 `1` 才开放测试用限流重置接口 |

## 上生产必须改的地方

1. **HTTPS**：本示例监听 HTTP；线上必须套 TLS，并设 `AUTH_DEMO_COOKIE_SECURE=1`。
2. **数据库**：演示用 `node:sqlite`，生产换 MySQL/PostgreSQL；`sessions.sid`、`users.username` 已是主键/唯一键，但要补 `sessions(expires_at)` 索引（过期清理会全表扫描）。
3. **多实例**：会话与限流状态都在数据库，可直接水平扩展，不需要 sticky session。
4. **口令库**：内置弱口令表只有十几条，生产应接入完整的泄漏口令库。
5. **反向代理**：默认按连接对端地址识别来源；不配置可信代理时，代理后的用户可能共享按 IP 计的额度。若代理会覆盖 `CF-Connecting-IP`，用 `AUTH_DEMO_TRUSTED_PROXIES` 仅信任该代理的地址或网段。IPv6 来源按 `/64` 计，跨来源的用户名锁定不受此配置影响。
6. **CSRF**：现在是未绑定会话的双提交令牌，建议改成与 sid 绑定的 token，并给 Cookie 加 `__Host-` 前缀。
7. **额外防护**：登录验证码、异常登录通知、敏感操作二次验证、WAF。
