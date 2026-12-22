<div align="center">

<a href="https://freeproxy-sub.bursaonline.eu.org/">
  <img src="./assets/banner.svg" alt="FreeProxy-sub — 一体化免费代理与机场订阅控制台" width="100%" />
</a>

<br />

[![SubHub 控制台](https://img.shields.io/badge/CONSOLE-SubHub-0ea5e9?style=flat-square&logo=cloudflarepages&logoColor=white)](https://freeproxy-sub.bursaonline.eu.org/)
[![节点总数](https://img.shields.io/badge/NODES-3851-22c55e?style=flat-square&logo=githubactions&logoColor=white)](#-全部节点总订阅)
[![更新流水线](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/update.yml?branch=main&label=UPDATE&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/update.yml)
[![机场订阅池](https://img.shields.io/github/actions/workflow/status/krisxu23/FreeProxy-sub/airport.yml?branch=main&label=AIRPORT%20POOL&style=flat-square&logo=telegram&logoColor=white)](https://github.com/krisxu23/FreeProxy-sub/actions/workflows/airport.yml)
[![Mihomo](https://img.shields.io/badge/KERNEL-Mihomo%20v1.19.34-3b82f6?style=flat-square)](https://github.com/MetaCubeX/mihomo)

**连续双探针真测活 · ≥ 20 Mbps 全量实测速 · 住宅 IP 六维严筛 · 机场订阅自动发现**

[在线控制台](https://freeproxy-sub.bursaonline.eu.org/) · [全部订阅](#-全部节点总订阅) · [住宅 IP](#-住宅-ip-家宽订阅) · [机场专线](#-机场独立线路订阅) · [地区节点](#-国家与地区订阅)

</div>

---

## 📌 全部节点总订阅

<!-- summary-compat: Mihomo / Clash (YAML 格式)** | `3851` -->

**怎么选**：日常优先使用全量总池；明确需要住宅 IP 时使用家宽专区；偏好机场线路时使用机场专线。Mihomo / Clash 系客户端选择 YAML，支持 Base64 订阅的客户端选择 TXT。所有导出节点已按真实吞吐降序、中位延迟升序排列。

<div align="center">
  <img src="./assets/subscribe.svg" alt="FreeProxy-sub 全量总池、家宽专区与机场专线节点数" width="100%" />
</div>

| 订阅池 | 适用场景 | Clash YAML | Base64 TXT |
| :--- | :--- | :---: | :---: |
| **全量总池** | 汇总全部真测存活节点，默认推荐 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/v2ray.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/v2ray.txt) |
| **家宽专区** | 需要住宅 IP 特征时使用 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) |
| **机场专线** | 使用机场来源的独立提取结果 | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) |

<details>
<summary><b>复制订阅地址</b></summary>

**全量总池**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/v2ray.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/v2ray.txt
```

**家宽专区**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt
```

**机场专线**

```text
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml
https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt
https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt
```

</details>


---

## 🏠 住宅 IP 家宽订阅

住宅节点会交叉核验 IP 类型、网络归属、ASN、rDNS 与风控信号，只保留通过复核的结果。筛选较严格，因此数量通常少于全量总池。

**六维判定**：`ip-api.com` 的 `hosting/proxy/mobile` 标志 → CDN Anycast 网段比对 → GeoLite2 ASN 黑白名单 → ISP / rDNS 特征复核 → `ipapi.is` 交叉核验 → Scamalytics 风控评分（全局 ≥ 60 剔除；无评分时结合 `ipapi.is` abuser 降级）+ 独立门槛 ≥ 2 Mbps、中位延迟 ≤ 1200ms。

| 家宽地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🌍 **全部家宽合计** | **`18`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | **4** `▰▰▰▰▰▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/HK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/HK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-HK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | **7** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/TW.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/TW.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-TW.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/SG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/SG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-SG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/KR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/KR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-KR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-KR.yaml) |
| 🇬🇧 英国 (United Kingdom) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-GB.yaml) |
| 🇻🇳 越南 (Vietnam) | **3** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/VN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/VN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-by-country/clash-VN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-by-country/clash-VN.yaml) |

---

## 🛫 机场独立线路订阅

机场订阅由自动发现、直发校验与 14 天冷却池维护。当前池状态：活跃待检 **`372`** → 有效域名 **`12`** · 健康订阅 **`34`** · 14 天冷却 **`608`**。机场节点同时包含在全量总池中。

| 机场地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🌍 **全部机场合计** | **`197`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/HK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/HK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-HK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/TW.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/TW.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-TW.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/SG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/SG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-SG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-SG.yaml) |
| 🇺🇸 美国 (United States) | **69** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/US.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/US.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-US.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | **15** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/DE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/DE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-DE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-DE.yaml) |
| 🇨🇦 加拿大 (Canada) | **33** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/CA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/CA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-CA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-CA.yaml) |
| 🇳🇱 荷兰 (Netherlands) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NL.yaml) |
| 🇸🇪 瑞典 (Sweden) | **9** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/SE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/SE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-SE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-SE.yaml) |
| 🌐 其他地区 (Other) | **8** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/OTHER.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/OTHER.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-OTHER.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-OTHER.yaml) |
| 🇧🇪 比利时 (Belgium) | **6** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/BE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/BE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-BE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-BE.yaml) |
| 🇫🇷 法国 (France) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/FR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/FR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-FR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-FR.yaml) |
| 🇲🇽 墨西哥 (Mexico) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/MX.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/MX.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-MX.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-MX.yaml) |
| 🇲🇾 马来西亚 (Malaysia) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/MY.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/MY.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-MY.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-MY.yaml) |
| 🇺🇦 乌克兰 (Ukraine) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/UA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/UA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-UA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-UA.yaml) |
| 🇰🇭 柬埔寨 (Cambodia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/KH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/KH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-KH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-KH.yaml) |
| 🇳🇴 挪威 (Norway) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NO.yaml) |
| 🇮🇸 冰岛 (Iceland) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/IS.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/IS.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-IS.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-IS.yaml) |
| 🇳🇵 尼泊尔 (Nepal) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NP.yaml) |
| 🇪🇸 西班牙 (Spain) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/ES.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/ES.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-ES.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-ES.yaml) |
| 🇹🇷 土耳其 (Turkey) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/TR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/TR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-TR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-TR.yaml) |
| 🇷🇺 俄罗斯 (Russia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/RU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/RU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-RU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-RU.yaml) |
| 🇪🇪 爱沙尼亚 (Estonia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/EE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/EE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-EE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-EE.yaml) |
| 🇧🇷 巴西 (Brazil) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/BR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/BR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-BR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-BR.yaml) |
| 🇹🇯 塔吉克斯坦 (Tajikistan) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/TJ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/TJ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-TJ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-TJ.yaml) |
| 🇮🇳 印度 (India) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/IN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/IN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-IN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-IN.yaml) |
| 🇭🇷 克罗地亚 (Croatia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/HR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/HR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-HR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-HR.yaml) |
| 🇿🇦 南非 (South Africa) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/ZA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/ZA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-ZA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-ZA.yaml) |
| 🇪🇬 埃及 (Egypt) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/EG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/EG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-EG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-EG.yaml) |
| 🇦🇹 奥地利 (Austria) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/AT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/AT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-AT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-AT.yaml) |
| 🇳🇬 尼日利亚 (Nigeria) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/NG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/NG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-NG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-NG.yaml) |
| 🇦🇪 阿联酋 (UAE) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/AE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/AE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-AE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-AE.yaml) |
| 🇹🇭 泰国 (Thailand) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/TH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/TH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-TH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-TH.yaml) |
| 🇦🇺 澳大利亚 (Australia) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/AU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/AU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-AU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-AU.yaml) |
| 🇵🇱 波兰 (Poland) | **1** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/PL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/PL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-by-country/clash-PL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/airport-by-country/clash-PL.yaml) |

---

## 🗺️ 国家与地区订阅

热门地区直接展示，其余地区按区域折叠。每个地区只出现一次，避免重复查找。

### ⭐ 常用热门地区

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇭🇰 中国香港 (Hong Kong) | **23** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | **9** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TW.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TW.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TW.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | **88** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/JP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/JP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-JP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | **82** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | **25** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | **1655** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/US.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/US.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-US.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | **145** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GB.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GB.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GB.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | **349** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DE.yaml) |

<details>
<summary><b>🌏 亚洲与大洋洲 · 其余 14 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇦🇺 澳大利亚 (Australia) | **14** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AU.yaml) |
| 🇮🇳 印度 (India) | **12** `▰▰▰▰▰▰▰▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IN.yaml) |
| 🇹🇭 泰国 (Thailand) | **10** `▰▰▰▰▰▰▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TH.yaml) |
| 🇱🇰 斯里兰卡 (Sri Lanka) | **8** `▰▰▰▰▰▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LK.yaml) |
| 🇳🇵 尼泊尔 (Nepal) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NP.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NP.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NP.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NP.yaml) |
| 🇳🇿 新西兰 (New Zealand) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NZ.yaml) |
| 🇰🇭 柬埔寨 (Cambodia) | **6** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KH.yaml) |
| 🇲🇾 马来西亚 (Malaysia) | **6** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MY.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MY.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MY.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MY.yaml) |
| 🇵🇭 菲律宾 (Philippines) | **6** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PH.yaml) |
| 🇰🇿 哈萨克斯坦 (Kazakhstan) | **5** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/KZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/KZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-KZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-KZ.yaml) |
| 🇧🇩 孟加拉 (Bangladesh) | **5** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BD.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BD.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BD.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BD.yaml) |
| 🇮🇩 印尼 (Indonesia) | **4** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ID.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ID.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ID.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ID.yaml) |
| 🇻🇳 越南 (Vietnam) | **3** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/VN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/VN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-VN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-VN.yaml) |
| 🇨🇳 中国大陆 (China) | **2** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CN.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CN.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CN.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CN.yaml) |

</details>

<details>
<summary><b>🇪🇺 欧洲地区 · 其余 30 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇳🇱 荷兰 (Netherlands) | **238** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NL.yaml) |
| 🇫🇷 法国 (France) | **155** `▰▰▰▰▰▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FR.yaml) |
| 🇨🇭 瑞士 (Switzerland) | **109** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CH.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CH.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CH.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CH.yaml) |
| 🇧🇪 比利时 (Belgium) | **101** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BE.yaml) |
| 🇮🇹 意大利 (Italy) | **87** `▰▰▰▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IT.yaml) |
| 🇸🇪 瑞典 (Sweden) | **69** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SE.yaml) |
| 🇪🇸 西班牙 (Spain) | **64** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ES.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ES.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ES.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ES.yaml) |
| 🇦🇹 奥地利 (Austria) | **36** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AT.yaml) |
| 🇵🇱 波兰 (Poland) | **20** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PL.yaml) |
| 🇫🇮 芬兰 (Finland) | **14** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/FI.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/FI.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-FI.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-FI.yaml) |
| 🇷🇴 罗马尼亚 (Romania) | **14** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RO.yaml) |
| 🇳🇴 挪威 (Norway) | **12** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NO.yaml) |
| 🇮🇸 冰岛 (Iceland) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IS.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IS.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IS.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IS.yaml) |
| 🇪🇪 爱沙尼亚 (Estonia) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/EE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/EE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-EE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-EE.yaml) |
| 🇧🇬 保加利亚 (Bulgaria) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BG.yaml) |
| 🇺🇦 乌克兰 (Ukraine) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/UA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/UA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-UA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-UA.yaml) |
| 🇸🇰 斯洛伐克 (Slovakia) | **9** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SK.yaml) |
| 🇱🇺 卢森堡 (Luxembourg) | **9** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LU.yaml) |
| 🇷🇺 俄罗斯 (Russia) | **8** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RU.yaml) |
| 🇲🇩 摩尔多瓦 (Moldova) | **8** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MD.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MD.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MD.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MD.yaml) |
| 🇮🇪 爱尔兰 (Ireland) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IE.yaml) |
| 🇵🇹 葡萄牙 (Portugal) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PT.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LV.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LV.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LV.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LV.yaml) |
| 🇭🇷 克罗地亚 (Croatia) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HR.yaml) |
| 🇱🇹 立陶宛 (Lithuania) | **7** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/LT.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/LT.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-LT.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-LT.yaml) |
| 🇷🇸 塞尔维亚 (Serbia) | **6** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/RS.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/RS.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-RS.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-RS.yaml) |
| 🇬🇷 希腊 (Greece) | **6** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/GR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/GR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-GR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-GR.yaml) |
| 🇩🇰 丹麦 (Denmark) | **5** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/DK.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/DK.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-DK.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-DK.yaml) |
| 🇨🇿 捷克 (Czech) | **5** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CZ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CZ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CZ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CZ.yaml) |
| 🇭🇺 匈牙利 (Hungary) | **5** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/HU.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/HU.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-HU.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-HU.yaml) |

</details>

<details>
<summary><b>🌎 美洲地区 · 其余 7 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇨🇦 加拿大 (Canada) | **118** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CA.yaml) |
| 🇧🇷 巴西 (Brazil) | **10** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/BR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/BR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-BR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-BR.yaml) |
| 🇲🇽 墨西哥 (Mexico) | **9** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/MX.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/MX.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-MX.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-MX.yaml) |
| 🇦🇷 阿根廷 (Argentina) | **6** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AR.yaml) |
| 🇨🇴 哥伦比亚 (Colombia) | **5** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CO.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CO.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CO.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CO.yaml) |
| 🇵🇪 秘鲁 (Peru) | **4** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/PE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/PE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-PE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-PE.yaml) |
| 🇨🇱 智利 (Chile) | **3** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/CL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/CL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-CL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-CL.yaml) |

</details>

<details>
<summary><b>🌍 中东与非洲 · 其余 7 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇹🇷 土耳其 (Turkey) | **15** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TR.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TR.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TR.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TR.yaml) |
| 🇿🇦 南非 (South Africa) | **12** `▰▰▰▰▰▰▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/ZA.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/ZA.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-ZA.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-ZA.yaml) |
| 🇸🇨 塞舌尔 (Seychelles) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/SC.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/SC.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-SC.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-SC.yaml) |
| 🇮🇱 以色列 (Israel) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/IL.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/IL.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-IL.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-IL.yaml) |
| 🇪🇬 埃及 (Egypt) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/EG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/EG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-EG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-EG.yaml) |
| 🇦🇪 阿联酋 (UAE) | **7** `▰▰▰▰▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/AE.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/AE.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-AE.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-AE.yaml) |
| 🇳🇬 尼日利亚 (Nigeria) | **3** `▰▰▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/NG.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/NG.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-NG.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-NG.yaml) |

</details>

<details>
<summary><b>🌐 其他地区 · 其余 3 个地区</b></summary>

| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
| 🇹🇲 土库曼斯坦 (Turkmenistan) | **9** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TM.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TM.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TM.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TM.yaml) |
| 🇹🇯 塔吉克斯坦 (Tajikistan) | **8** `▰▱▱▱▱▱▱▱` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/TJ.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/TJ.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-TJ.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-TJ.yaml) |
| 🌐 其他地区 (Other) | **77** `▰▰▰▰▰▰▰▰` | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/OTHER.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/OTHER.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/clash-OTHER.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/by-country/clash-OTHER.yaml) |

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
| **真隧道测活** | 由 Mihomo v1.19.34 建立真实代理隧道，执行连续 2 次 HTTPS 零失败探测（取中位延迟）、TLS 可信与防 MITM 校验、出口 IP 与 UDP/DNS 探测，并对全部通过硬过滤的候选执行 30 MB / 3.5s 统一实测速（无 Top N 截断，6 并发防网卡打满）。 |
| **严筛与排序** | 普通/机场要求真实吞吐 ≥ 20 Mbps、中位延迟 ≤ 800ms、`fraud < 60` 且信任 TLS；稀缺家宽独立门槛 ≥ 2 Mbps、≤ 1200ms；最终按真实吞吐降序、中位延迟升序排列。 |
| **住宅 IP 识别** | 对出口 IP 进行六维信号复核，并对通过测速的普通/机场出口 IP 补查 Scamalytics，统一剔除 `fraud ≥ 60`。 |
| **机场订阅池** | 从公开渠道发现机场，支持多邮箱自动注册、直发校验与每域名最多 5 条订阅限流（过滤仅公告空壳站）；不健康结果进入 14 天冷却。 |
| **多格式输出** | 同时生成 Clash YAML 与 Base64 TXT，分别发布到 jsDelivr CDN 与 GitHub Raw。 |
| **统一控制台** | SubHub 运行在 Cloudflare Pages，提供搜索、节点预览、二维码导入与受控订阅网关。 |

```mermaid
flowchart LR
    A["公开聚合源"] --> D["Mihomo 真隧道测活"]
    B["机场发现与自动注册"] --> P["健康订阅池"]
    P --> D
    D --> E["住宅 IP 六维识别"]
    D --> F["YAML + Base64 输出"]
    E --> F
    F --> G["CDN / Raw"]
    F --> H["SubHub 控制台"]
```

**支持协议**：`VLESS (Reality / Vision)`、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`、`AnyTLS`。

---

## 🗂️ 仓库结构与调度

| 路径 | 作用 |
| :--- | :--- |
| `assets/` | README 使用的 Banner、统计卡片与分布图 |
| `scripts/` | Mihomo 测活、住宅 IP 识别、分类导出与 README 生成 |
| `airport/` | 机场发现、多邮箱注册、直发校验与冷却池维护 |
| `web/` | SubHub 控制台与 Cloudflare Pages Functions |
| `output/` | 订阅产物、地区分类、机场池与源健康统计 |
| `.github/workflows/` | 定时调度、产物校验、发布与运行记录清理 |

| Workflow | 时间 | 工作内容 |
| :--- | :--- | :--- |
| `update.yml` | 每 2 小时第 10 分钟（UTC，由 `gh-cron-hub` 触发） | 读取节点源与机场池，完成双探针测活、全量实测速、严筛导出并更新 README |
| `airport.yml` | 每日 19:15 UTC（北京次日 03:15，由 `gh-cron-hub` 触发） | 每日 4 分片注册机场、刷新海选（`pages=5`）并复核直发与健康度 |
| `cleanup-runs.yml` | 每日 02:30、14:30 UTC | 每个工作流保留最新 3 条已完成运行记录 |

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

**公开仓库边界**：`output/airport-pool/subscribes.txt` 中的原始链接在 GitHub Raw 上本身公开可访问；`SUB_KEY` 仅保护 Cloudflare Pages Functions 网关接口。外部原料来源为 [krisxu23/ProxyNodeHub](https://github.com/krisxu23/ProxyNodeHub) 及公开 Telegram 频道，可通过 `TG_DISCOVER_CHANNELS` 自定义。
