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
| `GH_OWNER` | 默认 `krisxu23` |
| `SUB_KEY` | 设置后，`/sub/*` 订阅短链及 `/api/pool?tab=subscribes` 完整链接需携带 `?key=<SUB_KEY>`；`/sub/raw/aggregator` **始终强制校验** `SUB_KEY` |
| `GITHUB_TOKEN` | 以后仓库转为 Private 时填入（仅读权限），前端永远拿不到 Token |

## 本地开发预览

```bash
cd web
npm install
npm run dev
```
