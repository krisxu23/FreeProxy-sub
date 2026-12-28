# FreeProxy-sub Web Console

Cloudflare Pages + Functions 统一控制台，聚合 `output/`（测活节点、家宽、机场专线、地区分类）与 `output/airport-pool/`（机场域名池、14 天冷却表、健康订阅脱敏列表）。

## Cloudflare Pages 部署参数

| 配置项 | 值 |
| :--- | :--- |
| **Root directory** | `web` |
| **Build command** | `npm run build` |
| **Build output directory** | `dist` |

## 可选环境变量（Cloudflare Pages → Settings → Environment variables）

| 变量名 | 说明 |
| :--- | :--- |
| `GH_OWNER` | Functions 运行时变量，默认 `krisxu23`；决定 API 从哪个 GitHub 仓库读取数据 |
| `VITE_GH_OWNER` | 前端构建期变量，默认 `krisxu23`；决定页面里的 GitHub / jsDelivr / Raw 链接指向的 owner，fork 或改名部署时需与 `GH_OWNER` 保持一致 |
| `SUB_KEY` | 设置后，`/sub/*` 订阅短链及 `/api/pool?tab=subscribes` 完整链接需携带 `X-Sub-Key: <SUB_KEY>` 请求头（推荐，避免口令进入 URL 日志/Referer），兼容 `?key=<SUB_KEY>` 查询参数；`/sub/raw/aggregator` **始终强制校验** `SUB_KEY` |
| `GITHUB_TOKEN` | 以后仓库转为 Private 时填入（仅读权限），前端永远拿不到 Token |

## 本地开发预览

```bash
cd web
npm install
npm run dev
```

本地预览默认监听 `http://127.0.0.1:4173`，`/api/*` 与 `/sub/*` 由 Vite 中间件复用 `functions/_shared.js` 的共享逻辑，行为与生产 Functions 保持一致。
