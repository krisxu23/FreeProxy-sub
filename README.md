<div align="center">

<a href="https://freeproxy-sub.bursaonline.eu.org/">
  <img src="./assets/banner.svg" alt="FreeProxy-sub — 一体化免费代理与机场订阅控制台" width="100%" />
</a>

<br />

[![SubHub 控制台](https://img.shields.io/badge/CONSOLE-SubHub-0ea5e9?style=flat-square&logo=cloudflarepages&logoColor=white)](https://freeproxy-sub.bursaonline.eu.org/)
[![节点总数](https://img.shields.io/badge/NODES-1423-22c55e?style=flat-square&logo=githubactions&logoColor=white)](#-全部节点总订阅)
[![更新流水线](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/update.yml?branch=main&label=UPDATE&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/update.yml)
[![机场订阅池](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/airport.yml?branch=main&label=AIRPORT%20POOL&style=flat-square&logo=telegram&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/airport.yml)
[![Concord](https://img.shields.io/badge/KERNEL-Concord%20v0.1.1%2B3-3b82f6?style=flat-square)](https://github.com/concord-net/concord)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red?style=flat-square)](./LICENSE)

**连续双探针真测活 · ≥ 20 Mbps 全量实测速 · IPPure 原生家宽主审 · 机场订阅自动发现**

[在线控制台](https://freeproxy-sub.bursaonline.eu.org/) · [全部订阅](#-全部节点总订阅) · [住宅 IP](#-住宅-ip-家宽订阅) · [HTTPS / SOCKS5](#-https--socks5-代理订阅) · [机场专线](#-机场独立线路订阅) · [地区节点](#-国家与地区订阅)

</div>

---

## 📌 全部节点总订阅

<!-- summary-compat: Mihomo / Clash (YAML 格式)** | `1423` -->

**怎么选**：日常优先使用全量总池；明确需要住宅 IP 时使用家宽专区；偏好机场线路时使用机场专线。Mihomo / Clash 系客户端选择 YAML，支持 Base64 订阅的客户端选择 TXT。所有导出节点已按真实吞吐降序、中位延迟升序排列。

<div align="center">
  <img src="./assets/subscribe.svg" alt="FreeProxy-sub 全量总池、家宽专区、HTTPS/SOCKS5 与机场专线节点数" width="100%" />
</div>

| 订阅池 | 适用场景 | Mihomo YAML (`url-test`) | Concord / FlClash YAML (`smart` 零告警) | Base64 TXT |
| :--- | :--- | :---: | :---: | :---: |
| **全量总池** | 汇总全部真测存活节点，默认推荐 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/v2ray.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/v2ray.txt) |
| **家宽专区** | 纯粹家宽住宅 IP 节点（不含链式前置，可在代理软件内自行配置链式代理） | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) |
| **HTTPS / SOCKS5** | 独立提取经严筛的 HTTPS（`tls: true`）与 SOCKS5 代理 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt) |
| **机场专线** | 使用机场来源的独立提取结果 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) |
| **大陆复测 (CN)** | 经中国大陆连通性端点二段延迟复测优选（按 `cn_ms` 升序） | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/cn-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/cn-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/cn-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/cn-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/cn-v2ray.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/cn-v2ray.txt) |

> **机读索引**：订阅元数据、协议分布与各文件节点数提供 [manifest.json · CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/manifest.json) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/manifest.json)。

> **家宽使用提醒**：本专区仅输出纯粹家宽落地节点（不含 `dialer-proxy` / 前置节点），如需链式代理请在代理软件中自行绑定前置节点。

> **上游配置同步**：DNS / `hosts` / `tun` / `ntp` / `rule-providers` / `rules` 及直连变体、测速参数已改为读取仓库内 `config/myclash/*Lite.yaml` 快照，由 `.github/workflows/sync-myclash.yml` 每日自动检查 `AIsouler/MyClash` 更新，通过单测与规则目标校验后自动刷新。

<details>
<summary><b>复制订阅地址</b></summary>

**全量总池**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/concord.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/concord.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/v2ray.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/v2ray.txt
```

**家宽专区（纯粹家宽节点，不含链式前置）**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-concord.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-concord.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt
```

**HTTPS / SOCKS5 代理**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-concord.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-concord.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt
```

**机场专线**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-concord.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-concord.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt
```

</details>


---

## 🏠 住宅 IP 家宽订阅

住宅节点会交叉核验 IP 类型、网络归属、ASN、rDNS 与风控信号，只保留通过复核的结果。筛选较严格，因此数量通常少于全量总池。

**判定基准（IPPure 唯一主力）**：以 `my.ippure.com/v1/info`（最多 3 次自动重试）的 `countryCode`（出口国家）、`isResidential`（是否家宽）、`isBroadcast`（原生/广播）与 `fraudScore`（风险分）为唯一在线权威；离线预标与兜底结合本地 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset`（连续 3 次失败时叠加 `Scamalytics` 风险分）。确认家宽宽松保留 `fraud < 90`，独立门槛 ≥ 0.5 Mbps、中位延迟 ≤ 2000ms。

| 家宽地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🌍 **全部家宽合计** | **`85`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | **9** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/HK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/HK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-HK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/TW.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/TW.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-TW.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | **9** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/SG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/SG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-SG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/KR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/KR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-KR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | **36** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/US.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/US.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-US.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/DE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/DE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-DE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-DE.yaml) |
| 🇪🇸 西班牙 (Spain) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/ES.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/ES.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-ES.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-ES.yaml) |
| 🇰🇿 哈萨克斯坦 (Kazakhstan) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/KZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/KZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-KZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-KZ.yaml) |
| 🇮🇩 印尼 (Indonesia) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/ID.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/ID.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-ID.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-ID.yaml) |
| 🇫🇷 法国 (France) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/FR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/FR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-FR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-FR.yaml) |
| 🇬🇷 希腊 (Greece) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/GR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/GR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-GR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-GR.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/LV.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/LV.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-LV.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-LV.yaml) |
| 🇧🇷 巴西 (Brazil) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/BR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/BR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-BR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-BR.yaml) |
| 🇺🇾 UY | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/UY.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/UY.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-UY.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-UY.yaml) |
| 🇳🇱 荷兰 (Netherlands) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/NL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/NL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-NL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-NL.yaml) |
| 🇵🇱 波兰 (Poland) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/PL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/PL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-PL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-PL.yaml) |
| 🇧🇬 保加利亚 (Bulgaria) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/BG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/BG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-BG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-BG.yaml) |
| 🇻🇳 越南 (Vietnam) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/VN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/VN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-VN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-VN.yaml) |

---

## 🔌 HTTPS / SOCKS5 代理订阅

单独汇总通过双 HTTPS 防 MITM 校验、公网 IP 与 `"null"` 假凭据拦截的 **HTTPS**（仅接收 `tls: true` 结构化节点与逐行/带凭据无路径 URI，不抓取自由文本普通网页链接）与 **SOCKS5** 代理，方便独立复制使用。主池节点遵循 ≥ 20 Mbps 严格标准；本专区额外保留已过端到端防 MITM 校验的自签代理（独立门槛 ≥ 5 Mbps、≤ 800ms、`fraud < 70`，标 `⚠TLS` 排在可信 TLS 之后，不进入全量主池）。当前存活导出 **`17`** 个。

| 订阅类型 | 节点数 | Mihomo YAML | Concord YAML | Base64 (TXT) |
| :--- | :---: | :---: | :---: | :---: |
| **HTTPS / SOCKS5 合计** | **`17`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt) |

<details>
<summary><b>复制 HTTPS / SOCKS5 订阅地址</b></summary>

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-concord.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-concord.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt
```

</details>

---

## 🛫 机场独立线路订阅

机场订阅由自动发现、直发校验与 14 天冷却池维护。当前池状态：活跃待检 **`732`** → 有效域名 **`17`** · 健康订阅 **`41`** · 14 天冷却 **`667`**。机场节点同时包含在全量总池中。

| 机场地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🌍 **全部机场合计** | **`27`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) |
| 🇯🇵 日本 (Japan) | **2** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-JP.yaml) |
| 🇺🇸 美国 (United States) | **5** `▰▰▰▰▰▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/US.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/US.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-US.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | **2** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/DE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/DE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-DE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-DE.yaml) |
| 🇧🇷 巴西 (Brazil) | **8** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/BR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/BR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-BR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-BR.yaml) |
| 🇨🇦 加拿大 (Canada) | **3** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/CA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/CA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-CA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-CA.yaml) |
| 🇳🇱 荷兰 (Netherlands) | **2** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NL.yaml) |
| 🇧🇪 比利时 (Belgium) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/BE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/BE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-BE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-BE.yaml) |
| 🇪🇸 西班牙 (Spain) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/ES.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/ES.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-ES.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-ES.yaml) |
| 🇬🇷 希腊 (Greece) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/GR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/GR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-GR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-GR.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/LV.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/LV.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-LV.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-LV.yaml) |

---

## 🗺️ 国家与地区订阅

热门地区直接展示，其余地区按区域折叠。每个地区只出现一次，避免重复查找。

### ⭐ 常用热门地区

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇭🇰 中国香港 (Hong Kong) | **8** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HK.yaml) |
| 🇯🇵 日本 (Japan) | **44** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | **29** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | **4** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | **639** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/US.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/US.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-US.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | **20** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | **164** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DE.yaml) |

<details>
<summary><b>🌏 亚洲与大洋洲 · 其余 4 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇮🇩 印尼 (Indonesia) | **3** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ID.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ID.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ID.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ID.yaml) |
| 🇳🇿 新西兰 (New Zealand) | **3** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NZ.yaml) |
| 🇦🇺 澳大利亚 (Australia) | **2** `▰▰▰▰▰▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AU.yaml) |
| 🇨🇳 中国大陆 (China) | **1** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CN.yaml) |

</details>

<details>
<summary><b>🇪🇺 欧洲地区 · 其余 24 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇧🇪 比利时 (Belgium) | **81** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BE.yaml) |
| 🇫🇷 法国 (France) | **57** `▰▰▰▰▰▰▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FR.yaml) |
| 🇳🇱 荷兰 (Netherlands) | **29** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NL.yaml) |
| 🇸🇪 瑞典 (Sweden) | **17** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SE.yaml) |
| 🇦🇹 奥地利 (Austria) | **14** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AT.yaml) |
| 🇮🇹 意大利 (Italy) | **11** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IT.yaml) |
| 🇫🇮 芬兰 (Finland) | **8** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FI.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FI.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FI.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FI.yaml) |
| 🇷🇺 俄罗斯 (Russia) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RU.yaml) |
| 🇮🇪 爱尔兰 (Ireland) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IE.yaml) |
| 🇺🇦 乌克兰 (Ukraine) | **6** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/UA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/UA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-UA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-UA.yaml) |
| 🇵🇱 波兰 (Poland) | **5** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PL.yaml) |
| 🇨🇭 瑞士 (Switzerland) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CH.yaml) |
| 🇪🇪 爱沙尼亚 (Estonia) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/EE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/EE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-EE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-EE.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LV.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LV.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LV.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LV.yaml) |
| 🇱🇺 卢森堡 (Luxembourg) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LU.yaml) |
| 🇧🇬 保加利亚 (Bulgaria) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BG.yaml) |
| 🇩🇰 丹麦 (Denmark) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DK.yaml) |
| 🇷🇴 罗马尼亚 (Romania) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RO.yaml) |
| 🇵🇹 葡萄牙 (Portugal) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PT.yaml) |
| 🇮🇸 冰岛 (Iceland) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IS.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IS.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IS.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IS.yaml) |
| 🇪🇸 西班牙 (Spain) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ES.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ES.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ES.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ES.yaml) |
| 🇦🇱 阿尔巴尼亚 (Albania) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AL.yaml) |
| 🇳🇴 挪威 (Norway) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NO.yaml) |
| 🇨🇿 捷克 (Czech) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CZ.yaml) |

</details>

<details>
<summary><b>🌎 美洲地区 · 其余 6 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇨🇦 加拿大 (Canada) | **14** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CA.yaml) |
| 🇧🇷 巴西 (Brazil) | **12** `▰▰▰▰▰▰▰▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BR.yaml) |
| 🇨🇴 哥伦比亚 (Colombia) | **6** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CO.yaml) |
| 🇲🇽 墨西哥 (Mexico) | **4** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MX.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MX.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MX.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MX.yaml) |
| 🇦🇷 阿根廷 (Argentina) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AR.yaml) |
| 🇵🇪 秘鲁 (Peru) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PE.yaml) |

</details>

<details>
<summary><b>🌍 中东与非洲 · 其余 4 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇮🇱 以色列 (Israel) | **4** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IL.yaml) |
| 🇸🇨 塞舌尔 (Seychelles) | **1** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SC.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SC.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SC.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SC.yaml) |
| 🇹🇷 土耳其 (Turkey) | **1** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TR.yaml) |
| 🇸🇦 沙特 (Saudi Arabia) | **1** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SA.yaml) |

</details>

<details>
<summary><b>🌐 其他地区 · 其余 2 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇲🇰 MK | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MK.yaml) |
| 🌐 其他地区 (Other) | **23** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/OTHER.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/OTHER.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-OTHER.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-OTHER.yaml) |

</details>

---

## 📊 节点分布看板

<div align="center">
  <img src="./assets/stats.svg" alt="FreeProxy-sub 实时节点分布与机场池状态" width="100%" />
</div>

---

## 🏗️ 自动化链路

| 模块 | 实现 |
| :--- | :--- |
| **真隧道测活** | GitHub Actions **14 分片并发 `matrix`**（`prepare → probe-shard[0..13] → merge-export`），由 **Concord v0.1.1+3 (Rust)** 按 **256 节点/批** 在分片内**并行完成**预标测活、**全量无盲区 `IPPure` 复核**与独占网卡 30 MB / 3.5s（家宽 6.0s 多源重试）实测速（无 Top N 截断，16 并发 / 默认不限时跑完为止），导出配置仍 100% 兼容 Mihomo/Clash。 |
| **严筛与排序** | 普通/机场要求真实吞吐 ≥ 20 Mbps、中位延迟 ≤ 800ms、`fraud < 70` 且信任 TLS；稀缺家宽独立门槛 ≥ 0.5 Mbps、≤ 2000ms、`fraud < 90`（已过端到端防 MITM 校验的自签证书节点保留并标 `⚠TLS` 排在可信 TLS 之后；同出口 IP 多入口测速后择优去重）；最终按可信 TLS、低风控、真实吞吐降序、中位延迟升序排列。 |
| **住宅 IP 识别** | 以两段式 `my.ippure.com/v1/info` 经代理复核为唯一在线权威（按唯一出口 IP 去重，最多 3 次重试：`countryCode`/`isResidential`/`fraudScore`/`isBroadcast` 一步到位）；离线预标与兜底结合 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset`（仅对连续 3 次失败的极少数节点回退并叠加 `Scamalytics`：普通/机场剔除 `fraud ≥ 70`，家宽仅剔除 `fraud ≥ 90`）。 |
| **机场订阅池** | 从公开渠道发现机场（默认抓取 `6` 页 TG 频道），支持多邮箱自动注册、301 跳转跟随、HTML 验证码清洗提取与每域名最多 8 条订阅限流（过滤仅公告空壳站）；不健康结果进入 14 天冷却。 |
| **多格式输出** | 同时生成 Clash YAML 与 Base64 TXT，分别发布到 jsDelivr CDN 与 GitHub Raw。 |
| **统一控制台** | SubHub 运行在 Cloudflare Pages，提供搜索、节点预览、二维码导入与受控订阅网关。 |

```mermaid
flowchart LR
    C["collector (.NET 10) 多源聚合"] -->|"Artifact 直传 .gz"| D["Concord 14分片真隧道测活"]
    A["公开聚合源"] --> D
    B["机场发现与自动注册"] --> P["健康订阅池"]
    P --> D
    D --> E["IPPure 原生家宽主审"]
    D --> F["YAML + Base64 输出"]
    E --> F
    F --> G["CDN / Raw"]
    F --> H["SubHub 控制台"]
```

**支持协议**：`VLESS (Reality / Vision)`、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`、`AnyTLS`、`HTTPS`、`SOCKS5`。

---

## 🗂️ 仓库结构与调度

| 路径 | 作用 |
| :--- | :--- |
| `collector/` | 内置 `.NET 10` 无头节点采集引擎（64 关键词、工具仓过滤、Meta BFS、`ETag/304` + v2 字典缓存、TG 增量游标、32 分片 16B `NodeKey` 去重与 RFC 结构体检） |
| `assets/` | README 使用的 Banner、统计卡片与分布图 |
| `scripts/` | Concord 真隧道测活、OpenASN/residential-asn-dataset 预标、IPPure 住宅识别、分类导出与 README 生成 |
| `airport/` | 机场发现、多邮箱注册、直发校验与冷却池维护 |
| `web/` | SubHub 控制台与 Cloudflare Pages Functions |
| `output/` | 订阅产物、地区分类、机场池与源健康统计 |
| `.github/workflows/` | 统一主线（采集→测活→发布）、机场池与运行记录清理 |

| Workflow | 时间 | 工作内容 |
| :--- | :--- | :--- |
| `update.yml` | 每 2 小时第 10 分钟（UTC，由 `gh-cron-hub` 触发） | `collector` 增量聚合（Artifact 直传）→ 14 分片 Concord 测活/IPPure/实测速 → 严筛导出并更新 README |
| `airport.yml` | 每日 19:15 UTC（北京次日 03:15，由 `gh-cron-hub` 触发） | 每日 4 分片注册机场、刷新海选（`pages=6`）并复核直发与健康度 |
| `cleanup-runs.yml` | 每日 02:30、14:30 UTC | 每个工作流保留最新 3 条已完成运行记录 |

### 🔑 必配 GitHub Actions Secret（`PROXYNODEHUB_PAT`）

内置 `collector` 引擎需要 GitHub Search API 配额才能完成全量扩源发现（未配置时会降级读取 Release `collector-state` 缓存，不影响发布但无法持续扩源）：

1. 打开 GitHub → **Settings → Developer settings → Personal access tokens → Tokens (classic)**（或 Fine-grained token）。
2. 生成一个无需写权限的只读 Token（classic 选 **`public_repo`** 或不勾选任何写权限即可，仅用于提高搜索 API 限流配额）。
3. 打开本仓库 **`Settings → Secrets and variables → Actions → New repository secret`**：
   - **Name**：`PROXYNODEHUB_PAT`
   - **Secret**：粘贴刚才生成的 Token，点击 **Add secret**。
4. 该 Token 仅在 `discover` 步骤注入给采集进程，**不用于 git 推送，也不会打印到任何日志**。

---

## ☁️ Cloudflare Pages 控制台部署

部署对象为仓库内的 `web/` 目录。

| 配置项 | 值 |
| :--- | :--- |
| **Root directory** | `web` |
| **Build command** | `npm run build` |
| **Build output directory** | `dist` |

| 环境变量 | 作用 |
| :--- | :--- |
| `GH_OWNER` | GitHub 用户名，默认 `krisxu23` |
| `SUB_KEY` | 为 `/sub/*` 与机场订阅列表启用口令保护；`/sub/raw/aggregator` 始终强制校验 |
| `GITHUB_TOKEN` | 仓库转为私有后填入只读 Token，由 Functions 在服务端访问上游 |

**本地预览**

```bash
cd web
npm install
npm run dev
```

**公开仓库边界**：`output/airport-pool/subscribes.txt` 中的原始链接在 GitHub Raw 上本身公开可访问；`SUB_KEY` 仅保护 Cloudflare Pages Functions 网关接口。内置 `collector` 抓取 GitHub 公开聚合仓与 Telegram 频道，全部缓存仅存于本仓 Release `collector-state`（不入 `.git`）。

---

## 📄 许可协议（MITNC-1.1）

本项目原创部分采用 **[MIT + No Capture License (`MITNC-1.1`)](./LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`，Copyright (c) 2026 Krisxu）：

- 对普通个人、公司、研究及商业使用与二开均完全免费（`NC` 指 **No Capture**，非 CC 非商用）。
- 对利用公开数据训练通用 AI 模型且同时限制公开研究或以 VIP 机制封锁前沿模型的受控集团及其代理/爬虫保留全部权利（含 EU 2019/790 Art. 4(3) TDM 保留）。
- **第三方组件说明**：仓库内集成或引用的上游开源代码与配置模板（如 `airport/`、`collector/`、`config/myclash/`）保留其各自原有许可协议与版权归属，不受本许可变更影响。
