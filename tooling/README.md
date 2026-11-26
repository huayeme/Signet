# Signet 维护与验证

在仓库根目录安装依赖，并安装浏览器：

```sh
npm ci
npx playwright install chromium
```

执行全部验证：

```sh
node tooling/check.mjs
```

可单独运行 `module`（模块集成）、`security`（认证安全）、`account-flow`（账号流程）、`interface`（界面行为）、`boundaries`（边界条件）。例如：

```sh
node tooling/check.mjs module security
node tooling/check.mjs capture
```

需要 HTTP 服务的检查使用随机回环端口与独立的 SQLite 数据库，运行后自动清理。浏览器默认使用 Playwright Chromium，也可设置 `BROWSER_CHANNEL=chrome` 使用已安装的 Chrome。截图和界面报告输出到 `data/ux/`。
