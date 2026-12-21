<div align="center">

<a href="https://freeproxy-sub.bursaonline.eu.org/">
  <img src="./assets/banner.svg" alt="FreeProxy-sub — 一体化免费代理与机场订阅控制台" width="100%" />
</a>

<br />

[![Live Console](https://img.shields.io/badge/LIVE%20CONSOLE-SubHub-06b6d4?style=for-the-badge&logo=cloudflarepages&logoColor=white)](https://freeproxy-sub.bursaonline.eu.org/)
[![Update Subscriptions](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/update.yml?branch=main&label=UPDATE%20PIPELINE&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/update.yml)
[![Airport Pool](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/airport.yml?branch=main&label=AIRPORT%20POOL&style=for-the-badge&logo=telegram&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/airport.yml)
[![Mihomo](https://img.shields.io/badge/KERNEL-MIHOMO%20v1.19.34-3b82f6?style=for-the-badge)](https://github.com/MetaCubeX/mihomo)

**每小时真隧道测活 · 每日 4 分片自动注册机场 · 六重信号严筛家宽 · 零服务器全自动运行**

[🌐 在线控制台](https://freeproxy-sub.bursaonline.eu.org/) &nbsp;·&nbsp; [📌 总订阅链接](#-全部节点总订阅链接) &nbsp;·&nbsp; [🏠 家宽专区](#-按照家宽分类节点订阅-住宅-ip-专区) &nbsp;·&nbsp; [🛫 机场专线](#-按照机场分类节点订阅-独立提取专区) &nbsp;·&nbsp; [🗺️ 地区订阅](#-按照国家分类节点订阅-非家宽数据中心节点) &nbsp;·&nbsp; [☁️ 一键部署](#-cloudflare-pages-统一控制台部署-web)

</div>

---

## ⚡ 实时数据快照

| 🌐 真隧道存活节点 | 🏠 精选家宽节点 | 🛫 机场专线节点 | 📡 健康机场订阅 | 🗺️ 覆盖地区 | 🕒 最近生成 |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **`4161`** | **`21`** | **`24`** | **`145`** | **`71`** | `2026-12-21 04:42 UTC` |

> [!TIP]
> 推荐使用全新深空极光控制台 **[SubHub](https://freeproxy-sub.bursaonline.eu.org/)** —— 支持 **`Ctrl+K` 全局搜索订阅**、**一键切换 CF 短链 / jsDelivr / Raw**、**二维码扫码导入**、**实时节点预览** 与 **上游源延迟体检**。

---

## 🏗️ 全链路自动化架构

```mermaid
flowchart LR
    A["ProxyNodeHub<br/>公开聚合源"] --> D["scripts/main_v2.py<br/>Mihomo v1.19.34 真测"]
    B["TG 频道 / 博客海选<br/>freemason6 · wxdy666"] --> C["airport/ 4 分片并发<br/>多邮箱注册 + 直发校验"]
    C -->|"health &amp; 14d TTL"| P["output/airport-pool/<br/>145 健康订阅"]
    P --> D
    D -->|"HTTPS · 2.5MB 测速 · 防 MITM · UDP/DNS"| E["六重信号家宽判定<br/>ip-api · ASN · rDNS · 风控"]
    E --> F["output/ 多格式产物<br/>Clash YAML · Base64 TXT"]
    F --> G["jsDelivr CDN / Raw"]
    F --> H["SubHub 控制台<br/>Cloudflare Pages"]
```

<table>
  <tr>
    <td width="50%"><b>🔐 安全与测活标准</b><br />由 <code>Mihomo v1.19.34</code> 建立真实代理隧道，完成 HTTPS 双向握手、出口 IP 识别、2.5MB 限速下载断流检测（≥ 70KB/s）、TLS 防 MITM 校验与 UDP/DNS 探测。</td>
    <td width="50%"><b>🧩 全协议客户端兼容</b><br /><code>VLESS (Reality/Vision)</code> · <code>VMESS</code> · <code>Trojan</code> · <code>Shadowsocks</code> · <code>Hysteria2</code> · <code>TUIC</code> · <code>AnyTLS</code>（已默认停用 VPN Gate OpenVPN，开箱即用）。</td>
  </tr>
</table>

---

## 📌 全部节点总订阅链接

| 客户端 / 格式类型 | 节点总数 | 免翻 CDN 订阅直链 (国内直连) | 官方原生 Raw 直链 (开启代理) |
| :--- | :---: | :--- | :--- |
| 🚀 **Mihomo / Clash (YAML 格式)** | `4161` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml) |
| ⚡ **Base64 通用格式 (V2RayN / 小火箭)** | `4161` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/v2ray.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/v2ray.txt) |
| 🏠 **家宽专线 · Mihomo / Clash (独立提取)** | `21` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) |
| 🏠 **家宽专线 · Base64 通用 (独立提取)** | `21` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) |
| 🛫 **机场订阅专线 · Mihomo / Clash (独立提取)** | `24` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) |
| 🛫 **机场订阅专线 · Base64 通用 (独立提取)** | `24` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) |

---

## 🏠 按照家宽分类节点订阅 (住宅 IP 专区)

> [!IMPORTANT]
> **六重家宽防伪信号（宁缺毋滥）**：① `ip-api.com` `hosting/proxy/mobile` 标志 ② Cloudflare / 主流 CDN Anycast 网段比对 ③ MaxMind GeoLite2 ASN 黑白名单 ④ ISP / rDNS 特征复核（防止法定名称误杀） ⑤ `ipapi.is` 独立交叉核验 ⑥ Scamalytics 风控评分（fraud ≥ 75 降级，≥ 90 剔除）。

| 家宽地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🌍 **全部家宽合计** | **21** | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-SG.yaml) |
| 🇺🇸 美国 (United States) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-GB.yaml) |
| 🇻🇳 越南 (Vietnam) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/VN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/VN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-VN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-VN.yaml) |
| 🇹🇷 土耳其 (Turkey) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/TR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/TR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-TR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-TR.yaml) |

---

## 🛫 按照机场分类节点订阅 (独立提取专区)

> 机场池实时漏斗：活跃待检 **`371`** → 有效域名 **`10`** · 健康订阅 **`145`** · 14 天冷却 **`604`**（来源 `output/airport-pool/subscribes.txt`，所有机场节点仍同时包含在上方总订阅中）。

| 机场地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🌍 **全部机场合计** | **24** | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) |
| 🇯🇵 日本 (Japan) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-SG.yaml) |
| 🇺🇸 美国 (United States) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/DE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/DE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-DE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-DE.yaml) |
| 🇳🇱 荷兰 (Netherlands) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NL.yaml) |
| 🇫🇷 法国 (France) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/FR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/FR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-FR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-FR.yaml) |
| 🇬🇷 希腊 (Greece) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/GR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/GR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-GR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-GR.yaml) |
| 🇮🇹 意大利 (Italy) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/IT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/IT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-IT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-IT.yaml) |
| 🌐 其他地区 (Other) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/OTHER.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/OTHER.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-OTHER.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-OTHER.yaml) |

---

## 🗺️ 按照国家分类节点订阅 (非家宽/数据中心节点)

### ⭐ 常用热门地区

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇭🇰 中国香港 (Hong Kong) | 24 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | 274 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 113 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | 19 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | 1645 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | 171 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | 531 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DE.yaml) |

<details>
<summary><b>🌏 亚洲与大洋洲 (Asia-Pacific · 19 地区)</b></summary>

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇯🇵 日本 (Japan) | 274 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 113 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SG.yaml) |
| 🇱🇰 斯里兰卡 (Sri Lanka) | 41 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LK.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | 24 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HK.yaml) |
| 🇰🇷 韩国 (South Korea) | 19 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KR.yaml) |
| 🇦🇺 澳大利亚 (Australia) | 13 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AU.yaml) |
| 🇮🇳 印度 (India) | 13 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IN.yaml) |
| 🇳🇿 新西兰 (New Zealand) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NZ.yaml) |
| 🇹🇭 泰国 (Thailand) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TH.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TW.yaml) |
| 🇧🇩 孟加拉 (Bangladesh) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BD.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BD.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BD.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BD.yaml) |
| 🇮🇩 印尼 (Indonesia) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ID.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ID.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ID.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ID.yaml) |
| 🇰🇿 哈萨克斯坦 (Kazakhstan) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KZ.yaml) |
| 🇳🇵 尼泊尔 (Nepal) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NP.yaml) |
| 🇨🇳 中国大陆 (China) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CN.yaml) |
| 🇵🇭 菲律宾 (Philippines) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PH.yaml) |
| 🇻🇳 越南 (Vietnam) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/VN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/VN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-VN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-VN.yaml) |
| 🇰🇭 柬埔寨 (Cambodia) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KH.yaml) |
| 🇲🇾 马来西亚 (Malaysia) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MY.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MY.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MY.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MY.yaml) |

</details>

<details>
<summary><b>🇪🇺 欧洲地区 (Europe · 33 地区)</b></summary>

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇩🇪 德国 (Germany) | 531 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DE.yaml) |
| 🇳🇱 荷兰 (Netherlands) | 273 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NL.yaml) |
| 🇬🇧 英国 (United Kingdom) | 171 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GB.yaml) |
| 🇫🇷 法国 (France) | 153 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FR.yaml) |
| 🇨🇭 瑞士 (Switzerland) | 95 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CH.yaml) |
| 🇧🇪 比利时 (Belgium) | 84 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BE.yaml) |
| 🇮🇹 意大利 (Italy) | 73 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IT.yaml) |
| 🇸🇪 瑞典 (Sweden) | 56 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SE.yaml) |
| 🇪🇸 西班牙 (Spain) | 55 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ES.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ES.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ES.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ES.yaml) |
| 🇦🇹 奥地利 (Austria) | 29 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AT.yaml) |
| 🇵🇱 波兰 (Poland) | 22 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PL.yaml) |
| 🇫🇮 芬兰 (Finland) | 18 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FI.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FI.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FI.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FI.yaml) |
| 🇱🇹 立陶宛 (Lithuania) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LT.yaml) |
| 🇳🇴 挪威 (Norway) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NO.yaml) |
| 🇷🇴 罗马尼亚 (Romania) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RO.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | 9 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LV.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LV.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LV.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LV.yaml) |
| 🇸🇰 斯洛伐克 (Slovakia) | 9 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SK.yaml) |
| 🇪🇪 爱沙尼亚 (Estonia) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/EE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/EE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-EE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-EE.yaml) |
| 🇮🇸 冰岛 (Iceland) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IS.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IS.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IS.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IS.yaml) |
| 🇱🇺 卢森堡 (Luxembourg) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LU.yaml) |
| 🇷🇺 俄罗斯 (Russia) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RU.yaml) |
| 🇺🇦 乌克兰 (Ukraine) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/UA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/UA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-UA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-UA.yaml) |
| 🇧🇬 保加利亚 (Bulgaria) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BG.yaml) |
| 🇮🇪 爱尔兰 (Ireland) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IE.yaml) |
| 🇲🇩 摩尔多瓦 (Moldova) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MD.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MD.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MD.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MD.yaml) |
| 🇵🇹 葡萄牙 (Portugal) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PT.yaml) |
| 🇭🇷 克罗地亚 (Croatia) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HR.yaml) |
| 🇨🇿 捷克 (Czech) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CZ.yaml) |
| 🇭🇺 匈牙利 (Hungary) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HU.yaml) |
| 🇷🇸 塞尔维亚 (Serbia) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RS.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RS.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RS.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RS.yaml) |
| 🇩🇰 丹麦 (Denmark) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DK.yaml) |
| 🇬🇷 希腊 (Greece) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GR.yaml) |
| 🇦🇿 阿塞拜疆 (Azerbaijan) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AZ.yaml) |

</details>

<details>
<summary><b>🌎 美洲地区 (Americas · 8 地区)</b></summary>

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇺🇸 美国 (United States) | 1645 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-US.yaml) |
| 🇨🇦 加拿大 (Canada) | 112 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CA.yaml) |
| 🇧🇷 巴西 (Brazil) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BR.yaml) |
| 🇲🇽 墨西哥 (Mexico) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MX.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MX.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MX.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MX.yaml) |
| 🇦🇷 阿根廷 (Argentina) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AR.yaml) |
| 🇨🇱 智利 (Chile) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CL.yaml) |
| 🇨🇴 哥伦比亚 (Colombia) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CO.yaml) |
| 🇵🇪 秘鲁 (Peru) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PE.yaml) |

</details>

<details>
<summary><b>🌍 中东与非洲 (Middle East & Africa · 8 地区)</b></summary>

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇹🇷 土耳其 (Turkey) | 14 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TR.yaml) |
| 🇿🇦 南非 (South Africa) | 10 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ZA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ZA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ZA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ZA.yaml) |
| 🇸🇨 塞舌尔 (Seychelles) | 9 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SC.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SC.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SC.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SC.yaml) |
| 🇦🇪 阿联酋 (UAE) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AE.yaml) |
| 🇮🇱 以色列 (Israel) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IL.yaml) |
| 🇪🇬 埃及 (Egypt) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/EG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/EG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-EG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-EG.yaml) |
| 🇳🇬 尼日利亚 (Nigeria) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NG.yaml) |
| 🇸🇦 沙特 (Saudi Arabia) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SA.yaml) |

</details>

<details>
<summary><b>🌐 其他地区 (Other · 3 地区)</b></summary>

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇹🇲 土库曼斯坦 (Turkmenistan) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TM.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TM.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TM.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TM.yaml) |
| 🇹🇯 塔吉克斯坦 (Tajikistan) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TJ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TJ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TJ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TJ.yaml) |
| 🌐 其他地区 (Other) | 31 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/OTHER.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/OTHER.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-OTHER.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-OTHER.yaml) |

</details>

---

## 🗂️ 仓库结构与调度策略

```text
FreeProxy-sub/
├── assets/                   # 自托管 README 深空极光 SVG Banner & Footer
├── airport/                  # 机场海选、多邮箱自动注册、TG 直发校验与 14 天冷却池
├── scripts/                  # Mihomo 真隧道测活、6 重家宽判定与多格式导出
├── web/                      # SubHub 控制台 + Cloudflare Pages Functions（短链/脱敏/⌘K）
├── output/
│   ├── airport-pool/         # subscribes.txt / domains.txt / valid-domains.txt / blocked-domains.txt
│   ├── residential*          # 家宽总包与按国家订阅
│   ├── airport*              # 机场专线总包与按国家订阅
│   ├── by-country/           # 普通节点按国家订阅
│   └── sources_health.json   # 上游订阅源健康统计（机场源已自动脱敏）
└── .github/workflows/
    ├── airport.yml           # 每日 03:15 (北京时间) 4 分片注册；每周一 00:00 刷新海选 + TG 直发校验
    ├── update.yml            # 每小时 :10 (UTC) 读取本地 airport-pool + ProxyNodeHub 测活导出
    └── cleanup-runs.yml      # 按工作流各保留最新 3 条已完成运行记录
```

---

## ☁️ Cloudflare Pages 统一控制台部署 (`web/`)

仓库已内置 React + Vite + Tailwind CSS v4 + Pages Functions 统一控制台，连接 GitHub 后仅监听 `web/*` 改动自动构建（不会因每小时 `output/` 提交浪费构建额度）：

| 配置项 | 值 |
| :--- | :--- |
| **Root directory** | `web` |
| **Build command** | `npm run build` |
| **Build output directory** | `dist` |
| **可选环境变量 `SUB_KEY`** | 为 `/sub/*` 订阅短链及机场列表接口启用口令保护（`/sub/raw/aggregator` 始终强制校验） |
| **可选环境变量 `GITHUB_TOKEN`** | 未来若将仓库设为 **Private**，填入只读 PAT 即可零改码启用 |

> [!NOTE]
> **公开仓库边界说明**：本仓库为公开仓库时，`output/airport-pool/subscribes.txt` 中的原始订阅直链在 `raw.githubusercontent.com` 上本身公开可访问；`SUB_KEY` 仅保护 Cloudflare Pages Functions 网关接口。外部原料来源：[krisxu23/ProxyNodeHub](https://github.com/krisxu23/ProxyNodeHub) 及公开 Telegram 频道（可通过 `TG_DISCOVER_CHANNELS` 自定义）。详细说明见 [web/README.md](web/README.md)。

<div align="center">
  <img src="./assets/footer.svg" alt="FreeProxy-sub Footer" width="100%" />
</div>
