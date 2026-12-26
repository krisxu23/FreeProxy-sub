#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费节点自动测活订阅池 v2 — 全协议 · Mihomo 内核 · IPPure 主权威家宽严筛
======================================================================

架构（三阶段流水线）:
  1. 抓取订阅源 (含 airport/ 本地健康机场池) → 解析全部协议 URI 为统一节点对象
     (vless/vmess/trojan/ss/hysteria2/tuic/anytls)
  2. 真实测活（Mihomo v1.19.34 内核，listeners 多 SOCKS 入站 + 节点出站）:
     - 阶段A 端口预检: TCP/QUIC 预检, 快速丢弃死端口
     - 阶段B 真实探测: 连续 2 次 HTTPS 零失败 (取中位延迟) + 防 MITM 校验 + UDP/DNS
       + 经代理初取真实出口 IP (api.ip.sb / ipinfo / ip-api) + 断流检测
     - 阶段B2 链式复测: 基于本地离线 MaxMind 初标候选做双跳复测
  3. 分类、测速与导出:
     - 国家/类型/风控: my.ippure.com/v1/info 两段式复核 (最多 3 次重试) 为唯一在线权威，
       失败回退本地 GeoLite2 (Country/ASN.mmdb) 与 Scamalytics 风险分兜底
     - 测速与严筛: 全量 30MB/3.5s 实测速 (无 Top N 截断；普通/机场 ≥20Mbps / ≤800ms / fraud<70；
       稀缺家宽 ≥0.5Mbps / ≤2000ms / fraud<90，保留已过防 MITM 的 ⚠TLS 并后排)
     - 导出: Mihomo / Clash YAML + 标准 Base64 TXT + SVG 看板 + README
"""

import os
import re
import sys
import copy
import gzip
import json
import tarfile
import time
import base64
import shutil
import socket
import struct
import hashlib
import zipfile
import tempfile
import threading
import subprocess
import ipaddress
import urllib.parse
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED

try:
    import requests
    import yaml
    import maxminddb
except ImportError as e:
    print(f"[!] 缺少依赖: {e} — 请先 pip install -r requirements.txt")
    sys.exit(1)

import vpngate_source as vgs

# ══════════════════════════════════════════════════════════════════
# 配置
# ══════════════════════════════════════════════════════════════════

SOURCE_URLS = [
    # ===== 内置 collector (.NET 10) 发现池 (CI 通过 Artifact 直传本地读取，以下 Release 地址仅作离线/单机兜底) =====
    "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/tg-fresh.txt.gz",
    "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/hot.txt.gz",
    "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/delta-added.txt.gz",
    "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz",
    # ===== 已实测可用的独立公开聚合源 (剔除开放 SOCKS5/HTTP 肉鸡源) =====
    "https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/verified.txt",
    "https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_discovery.txt",
    "https://raw.githubusercontent.com/rtwo2/FastNodes/outputs/sub/top_ipv6_discovery.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/main/subscriptions/mix-normal.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/all.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
]
SOURCE_DIRECTORY_URLS = [
    # 动态公开源目录 (启动时提取 status=="ok" 的 GitHub Raw / jsDelivr 源并去重并入)
    "https://proxynodehub.go.altare.global/api/status",
]
# ===== 独立机场订阅源 (通过环境变量 FREESUB_AIRPORT_SOURCE_URLS 注入，支持逗号或换行分隔，避免在公开仓库泄露 Secret Gist URL) =====
AIRPORT_SOURCE_URLS = []
AIRPORT_RAW_URIS = set()
AIRPORT_KEYS = set()
TG_FRESH_RAW_URIS = set()
TG_FRESH_KEYS = set()
RAW_SOURCE_MAP = {}       # uri -> masked source label (用于按源统计存活/家宽产出率)
RES_HINT_RAWS = set()     # 离线 ASN 预标或历史家宽池命中的直连候选 URI
FUNNEL_STATS = {}         # 只读漏斗埋点，写入 e2e_test_report.json

CONCORD_VERSION = "v0.1.1+3"
CONCORD_ASSET_VERSION = "v0.1.1.3"
CONCORD_SHA256 = {
    "linux": "2715bc68651ac544b02f5d8c10c9fc4aeac22cd1a024a0367e26f8e483614811",
    "windows": "3618d6bbd71a27e94e6a42f20c8380a73c7e1ebf645b842fb8c2bbeb53881394",
}
MIHOMO_VERSION = CONCORD_VERSION  # 仅保留兼容别名，实际测活内核已切换为 Concord (Rust)
WORKDIR = os.path.dirname(os.path.abspath(__file__))          # scripts/
BASEDIR = os.path.dirname(WORKDIR)                              # repo root
OUTPUT_DIR = os.path.join(BASEDIR, "output")
COUNTRY_DIR = os.path.join(OUTPUT_DIR, "by-country")
RESIDENTIAL_COUNTRY_DIR = os.path.join(OUTPUT_DIR, "residential-by-country")
AIRPORT_COUNTRY_DIR = os.path.join(OUTPUT_DIR, "airport-by-country")
RUNTIME_DIR = os.path.join(BASEDIR, "runtime")                  # kernels & db
CONCORD_BIN = os.path.join(RUNTIME_DIR, "concord")
MIHOMO_BIN = CONCORD_BIN
VPNGATE_STATE_PATH = os.path.join(OUTPUT_DIR, "vpngate_state.json")
RESIDENTIAL_STATE_PATH = os.path.join(OUTPUT_DIR, "residential_state.json")
RESIDENTIAL_STATE_TTL_DAYS = 14
FREESUB_ENABLE_VPNGATE = os.environ.get("FREESUB_ENABLE_VPNGATE", "1") != "0"
FREESUB_TG_EXPAND = os.environ.get("FREESUB_TG_EXPAND", "1") != "0"

# --- 测活阈值 (毫秒/秒) ---
# ★ 分层超时: 首击宽 (5.5s 容慢节点), 重试窄 (2.5s 快速放弃死节点); 家宽预标候选独立放宽
PROBE_TIMEOUT          = 5.5     # 活性首击超时 (秒) — 容纳慢启动节点
PROBE_RETRY_TIMEOUT    = 2.5     # 活性重试超时 (秒) — 死节点快速放弃
PROBE_RES_RETRY_TIMEOUT = 5.0    # 家宽预标候选二次探测超时 (秒)
PORT_KNOCK_TIMEOUT     = 1.8     # 端口预检超时
PORT_KNOCK_RES_TIMEOUT = 3.5     # 家宽预标候选端口预检超时
IP_ECHO_TIMEOUT        = 4.0     # 出口 IP 检测超时
SPEED_TEST_BYTES       = 2_500_000   # 2.5MB 下载测速 (2.5MB 足以算准吞吐且 < 70KB/s 判定线不变)
SPEED_TEST_BUDGET      = 5.0         # 测速时间预算 (秒) — 2.5MB@70KB/s=36s 必断流, 5s 预算足够判型
SPEED_MIN_BYTES_PER_S  = 70_000      # 吞吐 < 70KB/s 判定断流/不可用 (标准不变)
IP_ECHO_URLS = [                    # 经代理获取出口 IP (多路冗余)
    "https://api.ip.sb/geoip",                         # JSON: country_code/asn/isp
    "https://ipinfo.io/json",                          # JSON: country/org
    "http://ip-api.com/json/?fields=status,query,countryCode,isp,org,as",  # HTTP free
]
LIVENESS_URLS = [                    # 活性探测 URL (全部强制 HTTPS，防止明文 HTTP 绕过 TLS/MITM 校验)
    "https://www.gstatic.com/generate_204",       # 实测 204 OK
    "https://cp.cloudflare.com/generate_204",
]
SPEED_TEST_URLS = [               # 测速端点多路 (实测部分节点商屏蔽 speed.cloudflare.com)
    "https://speed.cloudflare.com/__down?bytes=" + str(SPEED_TEST_BYTES),
    "https://cachefly.cachefly.net/10mb.test",
]
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"      # warp=on 检测套壳节点
MAX_WORKERS_TEST    = 512           # 同时 Concord 实测节点数 (2 并发批 × 256 节点/批)
BATCH_PROBES_SIZE   = 256           # 单个 Concord 进程承载的并发探测节点数 (坏节点隔离不炸整批)
MAX_WORKERS_FETCH   = 8
MAX_WORKERS_CLASSIFY = 32
IP_INTEL_CACHE_TTL  = 86400         # IP 情报本地缓存有效期 (秒)
TOTAL_TIME_BUDGET_SEC = int(os.environ.get("FREESUB_TIME_BUDGET_SEC", str(85 * 60)))  # 测活阶段 85 分钟软预算 (适配 2h 调度，留 ~35m 给后半程，0=不限时)

# 反雪崩/防收缩保护与严格质量/全量实测速阈值
MIN_SHRINK_RATIO      = 0.4         # 本轮存活 < 上轮 40% 且上轮 >= 30 时拒绝覆盖
MIN_SHRINK_FLOOR      = 30
MIN_SPEED_MBPS        = float(os.environ.get("FREESUB_MIN_SPEED_MBPS", "20.0"))      # 普通/机场硬门槛 (>=20 Mbps = 2.5 MB/s)
RES_MIN_SPEED_MBPS    = float(os.environ.get("FREESUB_RES_MIN_SPEED_MBPS", "0.5"))   # 稀缺家宽独立门槛 (默认 >=0.5 Mbps)
MAX_LATENCY_MS        = int(os.environ.get("FREESUB_MAX_LATENCY_MS", "800"))         # 普通/机场最大中位延迟 (ms)
RES_MAX_LATENCY_MS    = int(os.environ.get("FREESUB_RES_MAX_LATENCY_MS", "2000"))    # 稀缺家宽最大中位延迟 (ms)
MAX_FRAUD_SCORE       = int(os.environ.get("FREESUB_MAX_FRAUD_SCORE", "70"))         # 普通/机场风控剔除阈值 (fraud >= 70 丢弃)
RES_MAX_FRAUD_SCORE   = int(os.environ.get("FREESUB_RES_MAX_FRAUD_SCORE", "90"))     # 稀缺家宽宽松风控阈值 (仅剔除 fraud >= 90，确认真家宽优先)
SPEED_PROBE_TOP_N     = 0           # 0 = 不截断，对全部通过硬过滤的候选做统一实测速
SPEED_PROBE_BYTES     = 30_000_000  # 30MB 高上限 (3.5s 内不限速，可实测 60-100+ Mbps)
SPEED_PROBE_TIMEOUT   = 3.5         # 单节点实测速窗口 (秒)
RES_SPEED_PROBE_TIMEOUT = 6.0       # 稀缺家宽候选实测速窗口 (秒，多源重试降低误杀)
SPEED_PROBE_WORKERS   = 16          # 并发测速上限 (兼顾吞吐与 Runner 网卡稳定)
SPEED_PROBE_BUDGET_SEC = int(os.environ.get("FREESUB_SPEED_PROBE_BUDGET_SEC", "0"))  # 0 = 不限时，跑完为止
IPPURE_INFO_URL       = "https://my.ippure.com/v1/info"
IPPURE_TIMEOUT        = 5.0
IPPURE_MAX_ATTEMPTS   = 3
IPPURE_WORKERS        = 16
IPPURE_BUDGET_SEC     = int(os.environ.get("FREESUB_IPPURE_BUDGET_SEC", "0"))  # 0 = 不限时，跑完为止
FREESUB_ENABLE_IPPURE = os.environ.get("FREESUB_ENABLE_IPPURE", "1") != "0"
FILTER_POLICY_VERSION = f"v2-spd{MIN_SPEED_MBPS:g}-res{RES_MIN_SPEED_MBPS:g}-lat{MAX_LATENCY_MS}-frd{MAX_FRAUD_SCORE}-rfrd{RES_MAX_FRAUD_SCORE}-ippure3"


def _budget_deadline(budget_sec: int, base_ts: float = None):
    """将预算秒数转为截止时间戳；<= 0 表示不限时 (None)。"""
    if budget_sec <= 0:
        return None
    return (time.time() if base_ts is None else base_ts) + budget_sec

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

# ══════════════════════════════════════════════════════════════════
# 出口 IP 情报 (本地离线兜底)
# ══════════════════════════════════════════════════════════════════

# Cloudflare 官方 Anycast 全网段 (命中即 CDN 任播, 绝非家宽)
CLOUDFLARE_IP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
    "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
    "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
    "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22",
)]

# Google / Fastly / Akamai 等常见 CDN 与云入口段 (命中即标 CDN/机房)
CDN_IP_NETWORKS_EXTRA = [ipaddress.ip_network(n) for n in (
    # Google
    "8.8.4.0/24","8.8.8.0/24","8.34.208.0/20","8.35.192.0/20","34.64.0.0/10","35.184.0.0/13",
    "35.192.0.0/14","35.196.0.0/15","35.200.0.0/13","35.216.0.0/15","35.220.0.0/14",
    "64.15.112.0/20","64.233.160.0/19","66.102.0.0/20","66.249.64.0/19","72.14.192.0/18",
    "74.125.0.0/16","108.177.0.0/17","142.250.0.0/15","172.217.0.0/16","173.194.0.0/16",
    "209.85.128.0/17","216.58.192.0/19","216.239.32.0/19",
    # Fastly
    "23.235.32.0/20","43.249.72.0/22","103.244.50.0/24","103.245.222.0/23",
    "104.156.80.0/20","140.248.64.0/18","146.75.0.0/16","151.101.0.0/16",
    "157.52.64.0/18","167.82.0.0/17","199.232.0.0/16","204.129.196.0/22",
    # Akamai (核心段)
    "23.32.0.0/13","23.64.0.0/14","23.192.0.0/11","23.197.0.0/16",
    "95.100.0.0/15","104.64.0.0/10","184.24.0.0/13","184.84.0.0/14",
    # Cloudflare Spectrum / 托管入口
    "104.16.0.0/12",
)]

# 已知云/机房 ASN (离线兜底用; 在线 ip-api hosting=true 为主判据)
DATACENTER_ASNS = {
    13335,  # Cloudflare
    16509, 14618,  # AWS
    15169, 396982,  # Google
    8075, 8068,  # Microsoft
    24940,  # Hetzner
    16276,  # OVH
    14061,  # DigitalOcean
    31898, 63949,  # Oracle
    45102,  # Alibaba
    132203,  # Tencent
    20473,  # Choopa/Vultr 早期
    60068,  # Datacamp (CDN77)
    55081,  # Hostinger
    197540,  # Hostinger EU
    51167,  # Contabo
    8560,  # 1&1 / IONOS
    42708,  # IONOS
    201814, 49981,  # Hosthatch/Hostkey 类
    212238, 46652,  # Serverius/OVH 类
    141995, 200019, 136907, 39351, 9009,  # M247/Hosthatch 等
    174, 3356, 1299, 2914, 6939,  # 骨干 (Cogent/Lumen/Arelion/NTT/Hurricane)
    199524, 206096, 49505,  # Selectel/WorldStream
    62240, 49304, 34665, 209242, 219337, 44477,
    200651, 202685, 210644, 205628, 51852, 204544, 397373, 140224,  # 小型 IDC
    54866,  # Parsebian/HydraTransit 类
    # ★ 实测漏网: 收购家宽段/伪装 DSL rDNS 的云边网络 (ip-api proxy=true 案例补充)
    62610,  # Zenlayer (AS62610, rDNS 带 dsl.speakeasy.net 但 proxy=true)
    60205,  # 62610 关联段
    8342,  # Deltacomputers/Evrasia 类
    47692, 62041, 56630, 57502,  # Serverius/ProXmedia/Clouvider 类
}

# 民用宽带 ASN 白名单 (离线兜底; 关键国家主流运营商; 运行时会再叠加 residential-asns.json 与 openasn.mmdb)
OPENASN_MMDB_URL = "https://github.com/openasn/openasn/releases/latest/download/openasn.mmdb"
RESIDENTIAL_ASN_DATASET_URL = "https://raw.githubusercontent.com/nanoip-org/residential-asn-dataset/main/data/residential-asns.json"
RESIDENTIAL_ASNS = {
    # 台湾
    3462,    # Chunghwa Telecom (中华电信)
    9924, 17709, 4780, 18049,  # 亚太电信/远传/台湾大哥大/凯擘
    9269, 3491,  # 台湾硕网/和宇宽频
    # 香港
    4760, 476, 4515, 9229, 9266, 10103,  # PCCW/HKT/CUHK/HGC/HKBN/HKTBB
    9059, 38861,  # Hong Kong Broadband
    # 日本
    4713, 2516, 17676, 4721, 2497, 9605, 17511, 2518, 20193,
    # Softbank/NTT Communications/KDDI/IIJ/Sony/Plala/@nifty/JCN
    # 韩国
    9318, 17816, 9357, 4766, 3786,  # KT/LG/SK
    # 美国
    701, 7018, 7922, 20115, 22773, 10796, 20057, 11427, 10507, 6128,
    33363, 21928, 10777, 33660, 33661, 33662, 36466, 53417, 55136,
    19024, 12271, 11404, 6983, 33554, 7155, 30162, 10790,
    # Comcast (7922/33487/22263...) / Charter (20115/10796/20057) / Cox / AT&T / Verizon
    702, 703, 704, 705, 706, 709, 710, 711, 712, 713, 714, 715,  # legacy Verizon
    2828, 20001, 3549,  # CenturyLink/Level3 (部分为家宽)
    6167, 6162,  # AT&T
    5056,  # Cox East
    11351,  # TWC
    # 英国
    2856, 5607, 20650, 13285, 12576, 12725, 19541, 33950, 5413,
    # BT/TalkTalk/Orange/Virgin/Plusnet/Sky/Eclipse
    # 德国
    3320, 3209, 6805, 8888, 9145, 13237, 15366, 20879, 16097, 15594,
    # DT/Vodafone/EWE/netcup/Telefónica
    # 法国
    3215, 12322, 15557, 5410, 21590, 22869, 8228, 8220, 12670,
    # Orange/Free/SFR/Bouygues/LDN/9.tel
    # 荷兰 / 比利时
    33915, 20857, 5418, 6777, 15535, 6830, 8683,
    # KPN/Ziggo/Tele2/Solcon/Proximus/Telenet
    # 加拿大
    577, 6539, 812, 7992, 22995, 23498, 30645, 11260, 5645, 13331,
    # Bell/Rogers/Corus/Cogeco/Videotron/Telus
    # 澳大利亚 / 新西兰
    1221, 4764, 4761, 4747, 4802, 4804, 38293, 9443, 23871, 4771,
    # Telstra/Optus/iinet/AAPT/Exetel/SparkNZ
    # 新加坡 / 马来西亚
    9506, 9224, 10091, 4657, 32308, 55553, 177545, 9534, 17971, 24210,
    # Singtel/StarHub/M1/MyRepublic/TM/Maxis/Time
    # 巴西 / 拉美
    28573, 26599, 28598, 22085, 27699, 11014, 16832, 16397, 26615,
    # Claro/Vivo/Algar/Brisanet
    # 土耳其 / 俄罗斯 / 哈萨克
    9121, 34984, 15924, 31103, 47853, 25513, 12714, 8359, 12389,
    # Türk Telekom/Vodafone TR/MTS/Rostelecom/Kazakhtelecom
    # 意大利 / 西班牙
    3269, 30722, 12874, 12392, 12474, 3352, 12479, 12430,
    # Telecom Italia/Fastweb/Vodafone IT/Telefónica ES
    # 印度 / 越南 / 泰国 / 菲律宾 / 印尼
    55836, 9829, 9498, 17813, 7552, 9675, 7568, 45773, 45543,
    7590, 17457, 131293, 9336, 23969, 24099, 38251,
    # 印尼 Telkomsel/Indosat/Smartfren; 越南 Viettel/FPT; 泰国 AIS/True (45899 VNPT 混用较多, 交由在线情报判定)
}

# rDNS / ISP 名称关键词 (大小写不敏感; 离线兜底)
IDC_NAME_PATTERNS = [
    "hosting", "hoster", "datacenter", "data center", "cloud", "server",
    "vps", "dedicated", "colo", "colocation", "compute", "storage",
    "amazon", "aws", "google cloud", "microsoft", "azure", "oracle",
    "digitalocean", "linode", "vultr", "choopa", "hetzner", "ovh",
    "contabo", "m247", "leaseweb", "online s.a.s", "scaleway",
    "alibaba", "tencent", "huawei cloud", "ucloud", "jdcloud", "ksyun",
    "fastly", "cloudflare", "akamai", "cdn", "anycast", "edge network",
    "hostkey", "selectel", "aeza", "justhost", "idnica", "hostinger",
    "ionos", "1&1", "godaddy", "namecheap", "sucuri", "ispxk",
    "zenlayer", "zencom", "g-core", "gcore", "netcup", "hetzner",
]

RESIDENTIAL_NAME_PATTERNS = [
    # 通用家宽特征
    "broadband", "pppoe", "pppoa", "dsl", "cable", "fiber", "ftth",
    "fibre", "dynamic", "dial", "dialup", "residential", "home",
    "consumer", "cust", "customer", "subscriber", "pool", "dynamic-ip",
    # 台湾
    "chunghwa", "hinet", "taiwanmobile", "twn", "aptg", "kbro",
    "tfn", "sparq", "seednet", "data communication business group",
    # 香港
    "hkbn", "hong kong broadband", "pccw", "hkt", "hgc", "smartone",
    "netvigator", "citic telecom", "i-cable", "hk cable",
    # 日本
    "softbank", "ocn", "plala", "so-net", "iiJmio home", "eonet",
    "kddi", "jcom", "au broadband", "biglobe", "nifty",
    # 韩国
    "korea telecom", "kt corp", "sk broadband", "lgu+", "lg uplus",
    # 美国
    "comcast", "charter communications", "spectrum", "cox communications",
    "at&t", "at and t", "bellsouth", "sbc internet", "qwest", "centurylink",
    "verizon fios", "verizon online", "frontier communications", "windstream",
    "altice", "optimum online", "rcn", "wave broadband", "consolidated",
    "hughes", "viasat", "starlink", "mediaserv",
    # 欧洲
    "deutsche telekom", "telekom deutschland", "vodafone d2", "kabel deutschland",
    "british telecom", "bt broadband", "virgin media", "sky uk", "talktalk",
    "orange sa", "free SAS".lower(), "sfr", "bouygues", "bbox", "numericable",
    "kpn", "ziggo", "t-mobile netherlands", "proximus", "telenet",
    "telefonica", "movistar", "vodafone espana", "jazztel", "orange es",
    "telecom italia", "fastweb home", "iliad italia", "windtre",
    "swisscom", "a1 telekom", "magyar telekom", "o2 czech",
    "telia sweden", "telenor", "tele2 sweden", "bredband2",
    "rostelecom home", "mgts", "ertelecom", "dom.ru", "mtu-moscow",
    # 亚太其他
    "singtel", "starhub", "m1 limited", "myrepublic", "viewqwest",
    "maxis", "unifi", "time dotcom", "tm net", "celcom",
    "ais", "true internet", "3bb", "dtac tri", "ntc net",
    "viettel", "vnpt", "fpt telecom", "cmc telecom", "vinaphone",
    "pldt", "globe telecom", "converge ict", "sky broadband ph",
    "telkomsel", "indosat", "xl axiata", "biznet networks", "first media",
    # 拉美 / 土耳其 / 其他
    "claro", "vivo", "tim brasil", "oi internet", "net servicos",
    "turk telekom", "superonline", "ttk", "kablonet", "vodafone net",
    "kazakhtelecom", "beeline kz", "izatelecom",
    "bigpond", "iinet", "optus", "tpg internet", "aussie broadband",
    "spark nz", "vodafone nz", "2degrees", "orcon", "slingshot",
]

# 协议 → 全称 (命名用)
PROTOCOL_LABELS = {
    "vless": "VLESS", "vmess": "VMESS", "trojan": "Trojan",
    "ss": "Shadowsocks", "hysteria2": "Hysteria2", "tuic": "TUIC",
    "anytls": "AnyTLS",
}

COUNTRY_NAMES = {
    "HK": "中国香港 (Hong Kong)", "TW": "中国台湾 (Taiwan)", "JP": "日本 (Japan)",
    "SG": "新加坡 (Singapore)", "US": "美国 (United States)", "KR": "韩国 (South Korea)",
    "DE": "德国 (Germany)", "GB": "英国 (United Kingdom)", "CA": "加拿大 (Canada)",
    "FR": "法国 (France)", "NL": "荷兰 (Netherlands)", "RU": "俄罗斯 (Russia)",
    "IN": "印度 (India)", "AU": "澳大利亚 (Australia)", "IT": "意大利 (Italy)",
    "ES": "西班牙 (Spain)", "TR": "土耳其 (Turkey)", "AE": "阿联酋 (UAE)",
    "BR": "巴西 (Brazil)", "MY": "马来西亚 (Malaysia)", "TH": "泰国 (Thailand)",
    "VN": "越南 (Vietnam)", "PH": "菲律宾 (Philippines)", "ID": "印尼 (Indonesia)",
    "MX": "墨西哥 (Mexico)", "AR": "阿根廷 (Argentina)", "CL": "智利 (Chile)",
    "CO": "哥伦比亚 (Colombia)", "PE": "秘鲁 (Peru)", "ZA": "南非 (South Africa)",
    "EG": "埃及 (Egypt)", "KE": "肯尼亚 (Kenya)", "NG": "尼日利亚 (Nigeria)",
    "UA": "乌克兰 (Ukraine)", "PL": "波兰 (Poland)", "SE": "瑞典 (Sweden)",
    "NO": "挪威 (Norway)", "FI": "芬兰 (Finland)", "DK": "丹麦 (Denmark)",
    "CH": "瑞士 (Switzerland)", "AT": "奥地利 (Austria)", "BE": "比利时 (Belgium)",
    "IE": "爱尔兰 (Ireland)", "PT": "葡萄牙 (Portugal)", "GR": "希腊 (Greece)",
    "CZ": "捷克 (Czech)", "RO": "罗马尼亚 (Romania)", "HU": "匈牙利 (Hungary)",
    "IL": "以色列 (Israel)", "SA": "沙特 (Saudi Arabia)", "QA": "卡塔尔 (Qatar)",
    "KZ": "哈萨克斯坦 (Kazakhstan)", "UZ": "乌兹别克斯坦 (Uzbekistan)",
    "PK": "巴基斯坦 (Pakistan)", "BD": "孟加拉 (Bangladesh)", "LK": "斯里兰卡 (Sri Lanka)",
    "NP": "尼泊尔 (Nepal)", "MM": "缅甸 (Myanmar)", "KH": "柬埔寨 (Cambodia)",
    "LA": "老挝 (Laos)", "NZ": "新西兰 (New Zealand)", "EE": "爱沙尼亚 (Estonia)",
    "LV": "拉脱维亚 (Latvia)", "LT": "立陶宛 (Lithuania)", "BG": "保加利亚 (Bulgaria)",
    "RS": "塞尔维亚 (Serbia)", "HR": "克罗地亚 (Croatia)", "SK": "斯洛伐克 (Slovakia)",
    "SI": "斯洛文尼亚 (Slovenia)", "IS": "冰岛 (Iceland)", "LU": "卢森堡 (Luxembourg)",
    "MT": "马耳他 (Malta)", "CY": "塞浦路斯 (Cyprus)", "GE": "格鲁吉亚 (Georgia)",
    "AM": "亚美尼亚 (Armenia)", "AZ": "阿塞拜疆 (Azerbaijan)", "MD": "摩尔多瓦 (Moldova)",
    "BY": "白俄罗斯 (Belarus)", "SC": "塞舌尔 (Seychelles)", "CN": "中国大陆 (China)",
    "TJ": "塔吉克斯坦 (Tajikistan)", "TM": "土库曼斯坦 (Turkmenistan)", "OTHER": "其他地区 (Other)",
}


# ══════════════════════════════════════════════════════════════════
# 工具函数
# ══════════════════════════════════════════════════════════════════

def get_country_flag(country_code: str) -> str:
    if not country_code:
        return "🌐"
    cc = country_code.upper()
    if cc in ("OTHER", "ZZ", "XX", "T1", "A1", "A2"):
        return "🌐"
    if len(cc) == 2 and cc.isalpha() and cc.isascii():
        return chr(ord(cc[0]) + 127397) + chr(ord(cc[1]) + 127397)
    return "🌐"


def b64_decode(data: str) -> str:
    """容错 base64 解码 (支持标准/URL-safe/缺失 padding)"""
    data = data.strip()
    try:
        pad = -len(data) % 4
        if data and data[-1] not in "=":
            data += "=" * pad
        if "+" in data or "/" in data:
            raw = base64.b64decode(data)
        else:
            raw = base64.urlsafe_b64decode(data)
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        pass
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4))
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


# ══════════════════════════════════════════════════════════════════
# HTTP 会话 (两分离设计):
#
# 【设计定位: 测活视角 = GitHub Actions 美国微软云 (海外直连节点)】
#   节点从海外可达即入库; 大陆用户经前置代理(链式)访问 —— 与 CI 同视角。
#   因此: 本地开发机 (大陆网络) 只用于调试, 抓订阅源需借系统代理过墙;
#   生产环境 (Actions) 无代理直连, 天然正确。
#
#   - DIRECT_SESSION (trust_env=True): 抓订阅源/下载数据库/IP情报/Scamalytics。
#       本地: 经系统代理 (v2rayN) 过墙; Actions: 直连 — 两种环境都正确。
#   - PROBE_SESSION (trust_env=False): 经 sing-box SOCKS 探测节点。
#       强制隔离环境代理, 保证测的是"运行机→节点"真实链路。
#       (本地调试时受 GFW 影响的失败 ≠ 节点死亡, Actions 上会得到真实结果;
#        宁可本地多杀, 不可 CI 误杀 — 生产判定以 Actions 为准)
# ══════════════════════════════════════════════════════════════════

_THREAD_LOCAL = threading.local()

def get_direct_session() -> requests.Session:
    """线程隔离的直连 Session (抓订阅源/下载数据库/IP情报/Scamalytics)"""
    sess = getattr(_THREAD_LOCAL, "direct_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = True
        sess.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        _THREAD_LOCAL.direct_session = sess
    return sess

def get_probe_session() -> requests.Session:
    """线程隔离的节点探测 Session (强制隔离环境代理, 防污染测试结果)"""
    sess = getattr(_THREAD_LOCAL, "probe_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        sess.headers.update({"User-Agent": USER_AGENT})
        _THREAD_LOCAL.probe_session = sess
    return sess

# 兼容单线程调用保留的别名
DIRECT_SESSION = requests.Session()
DIRECT_SESSION.trust_env = True
DIRECT_SESSION.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})

PROBE_SESSION = requests.Session()
PROBE_SESSION.trust_env = False
PROBE_SESSION.headers.update({"User-Agent": USER_AGENT})


MAX_FETCH_RESPONSE_BYTES = 32 * 1024 * 1024  # 32 MiB 单订阅响应硬上限
MAX_DOWNLOAD_FILE_BYTES = 200 * 1024 * 1024  # 200 MiB 外部数据库/内核硬上限
MAX_SECONDARY_AIRPORT_SUBS = 200
PREPARE_FETCH_BUDGET_SEC = int(os.environ.get("FREESUB_PREPARE_BUDGET_SEC", str(10 * 60)))
MIN_SHARD_SUCCESS_RATIO = 0.7


def _is_public_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_safe_public_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return False
    host = parsed.hostname.lower().strip(".")
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return False
    if is_ip_literal(host):
        return _is_public_ip(ipaddress.ip_address(host))
    has_proxy = bool(os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("http_proxy") or os.environ.get("https_proxy"))
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        return has_proxy
    if not infos:
        return has_proxy
    for info in infos:
        addr_str = info[4][0]
        try:
            if not _is_public_ip(ipaddress.ip_address(addr_str)):
                return False
        except ValueError:
            return False
    return True


def http_get(url: str, timeout: int = 15, headers: dict = None, max_bytes: int = MAX_FETCH_RESPONSE_BYTES) -> requests.Response:
    h = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        h.update(headers)
    sess = get_direct_session()
    cur_url = url
    for _ in range(4):
        if not _is_safe_public_url(cur_url):
            raise ValueError(f"SSRF blocked unsafe URL: {cur_url[:80]}")
        r = sess.get(cur_url, timeout=timeout, headers=h, stream=True, allow_redirects=False)
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location") or ""
            r.close()
            if not loc:
                raise ValueError(f"Redirect missing Location from {cur_url[:80]}")
            cur_url = urllib.parse.urljoin(cur_url, loc)
            continue
        cl = r.headers.get("Content-Length")
        if cl and cl.isdigit() and int(cl) > max_bytes:
            r.close()
            raise ValueError(f"Response too large ({cl} bytes > {max_bytes})")
        buf = bytearray()
        try:
            for chunk in r.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise ValueError(f"Response exceeded {max_bytes} bytes")
        finally:
            r.close()
        r._content = bytes(buf)
        return r
    raise ValueError(f"Too many redirects fetching {url[:80]}")


def ensure_directories():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    os.makedirs(COUNTRY_DIR, exist_ok=True)
    os.makedirs(RESIDENTIAL_COUNTRY_DIR, exist_ok=True)
    os.makedirs(RUNTIME_DIR, exist_ok=True)


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip())
        return True
    except ValueError:
        return False


def parse_host_port(hostinfo: str):
    """解析 '[v6]:port' 或 'v4:port' 或 'host:port'"""
    hostinfo = hostinfo.strip()
    if hostinfo.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", hostinfo)
        if m:
            return m.group(1), int(m.group(2)) if m.group(2) else 0
        return hostinfo, 0
    if hostinfo.count(":") == 1:
        host, _, port = hostinfo.rpartition(":")
        if host and port.isdigit():
            return host, int(port)
    if hostinfo.count(":") > 1 and is_ip_literal(hostinfo):
        return hostinfo, 0  # 裸 IPv6 无端口
    parts = hostinfo.rsplit(":", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[0], int(parts[1])
    return hostinfo, 0


# ══════════════════════════════════════════════════════════════════
# 环境准备 (sing-box / GeoLite)
# ══════════════════════════════════════════════════════════════════

def download_file(url: str, dest: str, timeout: int = 300, retries: int = 3,
                  max_bytes: int = MAX_DOWNLOAD_FILE_BYTES, expected_sha256: str = ""):
    """下载文件到本地; 分块流式 + 大小硬上限 + 可选 SHA256 + 原子替换 + 重试 + 镜像切换"""
    if os.path.exists(dest) and os.path.getsize(dest) > 1024:
        if not expected_sha256 or _sha256_file(dest) == expected_sha256.lower():
            return
        print(f"[!] 本地文件 SHA256 不匹配，重新下载: {dest}")
    # 镜像: github.com/OWNER/REPO/... → cdn.jsdelivr.net/gh/OWNER/REPO@...
    mirrors = [url]
    m = re.match(r"^https://(?:github\.com|raw\.githubusercontent\.com)/([^/]+)/([^/]+)/(?:raw|releases/download)/(.+)$", url)
    if m and "releases/download" not in url:
        owner, repo, path = m.groups()
        mirrors.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo.replace('.git','')}@{path}")
    print(f"[*] 下载: {url}")
    tmp = f"{dest}.{os.getpid()}.{threading.get_ident()}.part"
    last_err = None
    for mirror in mirrors:
        for attempt in range(retries):
            try:
                cur_dl = mirror
                for _hop in range(4):
                    if not _is_safe_public_url(cur_dl):
                        raise ValueError(f"SSRF blocked download URL: {cur_dl[:80]}")
                    r = DIRECT_SESSION.get(cur_dl, timeout=timeout, stream=True,
                                           allow_redirects=False, headers={"Accept": "*/*"})
                    if r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get("Location") or ""
                        r.close()
                        if not loc:
                            raise ValueError(f"Redirect missing Location from {cur_dl[:80]}")
                        cur_dl = urllib.parse.urljoin(cur_dl, loc)
                        continue
                    with r:
                        r.raise_for_status()
                        cl = r.headers.get("Content-Length")
                        if cl and cl.isdigit() and int(cl) > max_bytes:
                            raise RuntimeError(f"下载体积超限: {cl} > {max_bytes}")
                        written = 0
                        with open(tmp, "wb") as f:
                            for chunk in r.iter_content(chunk_size=1 << 20):
                                if not chunk:
                                    continue
                                written += len(chunk)
                                if written > max_bytes:
                                    raise RuntimeError(f"下载体积超限: >{max_bytes} bytes")
                                f.write(chunk)
                    break
                else:
                    raise ValueError(f"Too many redirects downloading {mirror[:80]}")
                if os.path.getsize(tmp) < 1024:
                    raise RuntimeError(f"下载不完整: {os.path.getsize(tmp)} bytes")
                if expected_sha256:
                    actual = _sha256_file(tmp)
                    if actual != expected_sha256.lower():
                        raise RuntimeError(f"SHA256 校验失败: 期望 {expected_sha256[:12]}... 实际 {actual[:12]}...")
                os.replace(tmp, dest)
                return
            except Exception as e:
                last_err = e
                if attempt < retries - 1:
                    wait = 3 * (attempt + 1)
                    print(f"[!] 下载失败 (第{attempt+1}次): {str(e)[:70]} — {wait}s 后重试")
                    time.sleep(wait)
        if len(mirrors) > 1 and mirror != mirrors[-1]:
            print(f"[!] 切换镜像: {mirrors[1]}")
    # 清理失败的半截文件
    try:
        if os.path.exists(tmp):
            os.remove(tmp)
    except OSError:
        pass
    raise RuntimeError(f"下载最终失败 ({mirrors[0]}): {last_err}")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def setup_environment():
    print("[*] 准备 Concord 测活内核 (Rust) 与 GeoLite2 离线数据库 ...")
    os.makedirs(RUNTIME_DIR, exist_ok=True)

    # --- Concord (Rust, 单节点异常仅警告跳过不炸整批；导出 YAML 仍 100% 兼容 Mihomo/Clash) ---
    exe = CONCORD_BIN + (".exe" if os.name == "nt" else "")
    if not os.path.exists(exe) or os.path.getsize(exe) < 1024:
        system = "windows" if os.name == "nt" else "linux"
        if system == "windows":
            asset = f"concord-{CONCORD_ASSET_VERSION}-x86_64-pc-windows-msvc.zip"
        else:
            asset = f"concord-{CONCORD_ASSET_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
        tag_enc = urllib.parse.quote(CONCORD_VERSION, safe="")
        url = f"https://github.com/concord-net/concord/releases/download/{tag_enc}/{asset}"
        archive = os.path.join(RUNTIME_DIR, asset)
        download_file(url, archive)
        expected_sha = CONCORD_SHA256[system]
        actual_sha = _sha256_file(archive)
        if actual_sha != expected_sha:
            try:
                os.remove(archive)
            except OSError:
                pass
            raise RuntimeError(f"Concord 压缩包 SHA256 校验失败: got={actual_sha}, expected={expected_sha}")
        if system == "windows":
            with zipfile.ZipFile(archive) as z:
                target = next((n for n in z.namelist() if os.path.basename(n).lower() == "concord.exe"), None)
                if not target:
                    raise RuntimeError("Concord zip 中未找到 concord.exe")
                with z.open(target) as src, open(exe, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        else:
            with tarfile.open(archive, "r:gz") as tf:
                member = next(
                    (m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) in ("concord", f"concord-{CONCORD_ASSET_VERSION}-x86_64-unknown-linux-gnu")),
                    None,
                )
                if not member:
                    raise RuntimeError("Concord tar.gz 中未找到 concord 可执行文件")
                src = tf.extractfile(member)
                if src is None:
                    raise RuntimeError("无法读取 Concord tar.gz 成员内容")
                with src, open(exe, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        os.chmod(exe, 0o755)
        try:
            os.remove(archive)
        except OSError:
            pass
    # 校验内核可运行且版本匹配
    try:
        ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        if ver.returncode != 0:
            raise RuntimeError(f"concord --version 退出码异常: {ver.returncode}")
        first = (ver.stdout or ver.stderr or "").splitlines()[0].strip() or "?"
        print(f"[+] Concord 内核就绪: {first}")
    except Exception as e:
        print(f"[!] Concord 内核无法运行: {e}")
        raise

    # --- GeoLite2 数据库 ---
    country_db = os.path.join(RUNTIME_DIR, "Country.mmdb")
    asn_db = os.path.join(RUNTIME_DIR, "ASN.mmdb")
    download_file("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb", country_db)
    download_file("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb", asn_db)
    print(f"[+] GeoLite 数据库就绪: Country={os.path.getsize(country_db)//1024}KB, ASN={os.path.getsize(asn_db)//1024}KB")

    # --- OpenASN (openasn.mmdb) + residential-asn-dataset (1,368 家宽 ASN) 离线预标增强 (失败降级不中断流水线) ---
    openasn_db = os.path.join(RUNTIME_DIR, "openasn.mmdb")
    res_asn_json = os.path.join(RUNTIME_DIR, "residential-asns.json")
    try:
        download_file(OPENASN_MMDB_URL, openasn_db)
        _test_r = _open_openasn_db(openasn_db)
        if _test_r is not None:
            _test_r.close()
            print(f"[+] OpenASN 离线库就绪: openasn.mmdb={os.path.getsize(openasn_db)//1024}KB")
        else:
            print("[!] openasn.mmdb 类型校验未通过 (非 OpenASN-Core-v1)，已忽略")
    except Exception as e:
        print(f"[!] OpenASN 下载失败 (降级使用 GeoLite2): {str(e)[:80]}")
    try:
        download_file(RESIDENTIAL_ASN_DATASET_URL, res_asn_json)
        extra_asns = _load_extra_residential_asns(res_asn_json, force_reload=True)
        print(f"[+] residential-asn-dataset 就绪: 新增唯一家宽 ASN {len(extra_asns - RESIDENTIAL_ASNS)} 个 (总计 {len(RESIDENTIAL_ASNS | extra_asns)} 个，已剔除机房黑名单重叠)")
    except Exception as e:
        print(f"[!] residential-asn-dataset 下载失败 (降级使用内置白名单): {str(e)[:80]}")


# ═══════════════════════════════════════════N═══════════════════════
# 节点 URI 解析 (全协议 → sing-box outbound JSON)
# ═══════════════════════════════════════════N═══════════════════════

def _query_dict(query: str) -> dict:
    return {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}


def _parse_tls_params(params: dict, host: str) -> dict:
    """从 URI query 提取 TLS/Reality 设置 → sing-box 格式"""
    security = params.get("security", "").lower()
    tls = {}
    if security == "reality":
        pbk = params.get("pbk", "")
        if not pbk:
            return None
        tls = {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "utls": {"enabled": True, "fingerprint": params.get("fp", "chrome")},
            "reality": {"enabled": True, "public_key": pbk, "short_id": params.get("sid", "")},
        }
    elif security in ("tls", "xtls"):
        tls = {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true"),
            "alpn": params.get("alpn", "").split(",") if params.get("alpn") else None,
        }
        if params.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": params["fp"]}
        if tls.get("alpn") is None:
            del tls["alpn"]
    return tls or None


def _parse_transport(params: dict) -> dict:
    """从 URI query 提取传输层 → sing-box transport 格式"""
    network = params.get("type", "tcp").lower()
    if network in ("tcp", "none", "raw"):
        return None
    if network == "ws":
        t = {"type": "ws"}
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        if params.get("host"):
            t["headers"] = {"Host": params["host"]}
        # 0-RTT early data (v2ray ws 0-RTT: path 含 ?ed=2560 时由 max-early-data 指定)
        if params.get("ed"):
            t["max_early_data"] = 2560
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return t
    if network in ("grpc", "gun"):
        t = {"type": "grpc"}
        if params.get("serviceName"):
            t["service_name"] = urllib.parse.unquote(params["serviceName"])
        return t
    if network in ("h2", "http"):   # v2ray 生态两种写法都有: type=h2 / type=http (导出用 http, 兼容两者)
        t = {"type": "http"}
        host = params.get("host", "")
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        return t
    if network == "httpupgrade":
        t = {"type": "httpupgrade"}
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        if params.get("host"):
            t["host"] = params["host"]
        return t
    return None


def parse_vless(uri: str):
    """vless://uuid@host:port?params#name"""
    m = re.match(r"^vless://([^@#]+)@(\[[^\]]+\]|[^:@/]+):(\d+)(?:[/?]([^#]*))?(?:#(.*))?$", uri)
    if not m:
        return None
    user, host, port, query, _name = m.groups()
    params = _query_dict(query or "")
    tls = _parse_tls_params(params, host)
    if params.get("security", "").lower() == "reality" and tls is None:
        return None  # reality 缺 pbk 无法测
    outbound = {
        "type": "vless",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "uuid": user,
    }
    flow = params.get("flow", "")
    if flow and ("vision" in flow or "xtls" in flow):
        outbound["flow"] = flow
    if tls:
        outbound["tls"] = tls
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_vmess(uri: str):
    """vmess://base64({v,ps,add,port,id,aid,net,tls,sni,path,host,type})[#name]"""
    try:
        data = json.loads(b64_decode(uri[8:].split("#", 1)[0]))
    except Exception:
        return None
    if not isinstance(data, dict) or not data:
        return None
    server = str(data.get("add", "")).strip()
    port = int(data.get("port", 0) or 0)
    if not server or port <= 0:
        return None
    outbound = {
        "type": "vmess",
        "tag": "node",
        "server": server,
        "server_port": port,
        "uuid": str(data.get("id", "")).strip(),
        "security": "auto",
    }
    aid = int(data.get("aid", 0) or 0)
    if aid > 0:
        outbound["alter_id"] = aid
    net = str(data.get("net", "tcp")).lower()
    if data.get("tls") in ("tls", "1", 1, True):
        outbound["tls"] = {
            "enabled": True,
            "server_name": str(data.get("sni") or data.get("host") or server).strip(),
            "insecure": str(data.get("verify_cert", "false")).lower() in ("true", "1"),
        }
    transport = None
    if net in ("ws",):
        transport = {"type": "ws"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["headers"] = {"Host": str(data["host"])}
    elif net in ("grpc", "gun"):
        transport = {"type": "grpc"}
        if data.get("path"):
            transport["service_name"] = str(data["path"])
    elif net == "h2":
        transport = {"type": "http"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = [str(data["host"])]
    elif net == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = str(data["host"])
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_trojan(uri: str):
    """trojan://password@host:port?params#name"""
    m = re.match(r"^trojan://([^@#]+)@(\[[^\]]+\]|[^:@/]+):(\d+)(?:[/?]([^#]*))?(?:#(.*))?$", uri)
    if not m:
        return None
    password, host, port, query, _ = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "trojan",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(password),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    if params.get("fp"):
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": params["fp"]}
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_ss(uri: str):
    """ss://base64(method:password)@host:port#name  或  ss://method:password@... (SIP002)"""
    body = uri[5:].split("#", 1)[0]
    name = urllib.parse.unquote(uri.split("#", 1)[1]) if "#" in uri else ""
    # 按 RFC 3986 先剥离 query，防止 ?path=/...@tag 误切
    authority = body.partition("?")[0]
    # SIP002: method:password@host:port
    if "@" in authority:
        userinfo, _, hostinfo = authority.rpartition("@")
        host, port = parse_host_port(hostinfo.split("/")[0])
        method, password = "", ""
        if ":" in userinfo:
            method, _, password = userinfo.partition(":")
        else:
            dec = b64_decode(userinfo)
            if ":" in dec:
                method, _, password = dec.partition(":")
        method = urllib.parse.unquote(method)
        password = urllib.parse.unquote(password)
        if not (host and port > 0 and method and password):
            return None
        return _ss_outbound(host, port, method, password)
    # legacy: base64(method:password@host:port)
    dec = b64_decode(body)
    if "@" in dec:
        userinfo, _, hostinfo = dec.rpartition("@")
        host, port = parse_host_port(hostinfo.strip())
        method, _, password = userinfo.partition(":")
        if host and port > 0 and method:
            return _ss_outbound(host, port, urllib.parse.unquote(method), urllib.parse.unquote(password))
    return None


def _ss_outbound(host, port, method, password):
    return {
        "type": "shadowsocks",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "method": method.strip().lower(),
        "password": password,
    }


def parse_hysteria2(uri: str):
    """hy2:// / hysteria2:// auth@host:port?sni=..&obfs=salamander&obfs-password=..&insecure=1
    注: auth 可能含 : / 等特殊字符 (如 https:// 前缀的密码) — 以最后一个 @ 为锚点分割"""
    prefix = "hysteria2://" if uri.startswith("hysteria2://") else "hy2://"
    body = uri[len(prefix):].split("#", 1)[0]
    # 按 RFC 3986 先剥离 query，再以最后一个 @ 分割 (密码内可能含 @，且防 ?obfs-password=a@b 误切)
    auth_part, q_sep, q_part = body.partition("?")
    at = auth_part.rfind("@")
    if at <= 0:
        return None
    auth, rest = auth_part[:at], auth_part[at+1:] + q_sep + q_part
    m = re.match(r"^(\[[^\]]+\]|[^:/?#]+):(\d+)(?:[/?]([^#]*))?$", rest)
    if not m:
        return None
    host, port, query = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "hysteria2",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(auth),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true") or params.get("insecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    if params.get("obfs", "") and params["obfs"] not in ("none", ""):
        outbound["obfs"] = {"type": params["obfs"], "password": params.get("obfs-password", "")}
    mport = params.get("mport") or params.get("ports")
    if mport:
        # 实测验证: server_ports 只接受 "start:end" 区间; 裸单端口 "443" 会 FATAL
        # 单端口保留在 server_port, 区间放 server_ports (两者可共存, 实测 check 通过)
        singles, ranges = [], []
        for part in str(mport).split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, _, b = part.partition("-")
                if a.strip().isdigit() and b.strip().isdigit():
                    if a.strip() == b.strip():
                        singles.append(a.strip())
                    else:
                        ranges.append(f"{a.strip()}:{b.strip()}")
            elif part.isdigit():
                singles.append(part)
        if ranges or singles:
            # 全部转为 "start:end" 区间格式 (实测: 裸单端口 FATAL)
            outbound["server_ports"] = ranges + [f"{s}:{s}" for s in singles]
            outbound.pop("server_port", None)  # 端口跳跃节点无固定单端口
    return outbound


def _parse_port_range(spec: str):
    """'2087-2097,443' → sing-box server_ports 格式 ['2087:2097', '443:443'] (实测: 裸单端口 FATAL, 必须区间)"""
    result = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.strip().isdigit() and b.strip().isdigit():
                result.append(f"{a.strip()}:{b.strip()}")
        elif part.isdigit():
            result.append(f"{part}:{part}")
    return result


def parse_tuic(uri: str):
    """tuic://uuid:password@host:port?congestion_control=bbr&alpn=h3&sni=..&udp_relay_mode=native#name"""
    m = re.match(r"^tuic://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", uri.split("#")[0])
    if not m:
        return None
    userinfo, host, port, query = m.groups()
    if ":" not in userinfo:
        return None
    uuid_, _, password = userinfo.partition(":")
    params = _query_dict(query or "")
    outbound = {
        "type": "tuic",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "uuid": urllib.parse.unquote(uuid_),
        "password": urllib.parse.unquote(password),
        "congestion_control": params.get("congestion_control", "bbr"),
        "udp_relay_mode": params.get("udp_relay_mode", "native"),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", host),
            "insecure": params.get("allow_insecure", "0") in ("1", "true"),
            "alpn": [a for a in params.get("alpn", "h3").split(",") if a],
        },
    }
    return outbound


def parse_anytls(uri: str):
    """anytls://password@host:port?sni=..&insecure=1#name"""
    m = re.match(r"^anytls://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", uri.split("#")[0])
    if not m:
        return None
    password, host, port, query = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "anytls",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(password),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", host),
            "insecure": params.get("insecure", "0") in ("1", "true") or params.get("allowInsecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    return outbound


def parse_ssh(uri: str):
    """ssh://user:pass@host:port#name (少见于免费池, 顺手支持)"""
    m = re.match(r"^ssh://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)?", uri.split("#")[0])
    if not m:
        return None
    userinfo, host, port = m.groups()
    outbound = {
        "type": "ssh",
        "tag": "node",
        "server": host,
        "server_port": int(port or 22),
        "user": urllib.parse.unquote(userinfo.split(":")[0]),
    }
    if ":" in userinfo:
        outbound["user"] = urllib.parse.unquote(userinfo.split(":")[0])
        outbound["password"] = urllib.parse.unquote(userinfo.split(":", 1)[1])
    return outbound


PARSERS = {
    "vless://": parse_vless,
    "vmess://": parse_vmess,
    "trojan://": parse_trojan,
    "ss://": parse_ss,
    "hy2://": parse_hysteria2,
    "hysteria2://": parse_hysteria2,
    "tuic://": parse_tuic,
    "anytls://": parse_anytls,
    "ssh://": parse_ssh,
    "vpngate://": vgs.parse_vpngate_uri,
}

# 排除明显加密残缺/占位节点
BLACKLIST_NAME_HINTS = re.compile(r"(剩余流量|流量重置|expire|expired|官网|套餐|telegram\.me|t\.me/|获取订阅)", re.I)


def parse_node_uri(uri: str):
    """解析节点 URI → (outbound, server, port, protocol) ; 失败返回 None"""
    for prefix, parser in PARSERS.items():
        if uri.startswith(prefix):
            try:
                out = parser(uri)
            except Exception:
                return None
            if not out:
                return None
            proto = out["type"]
            port = out.get("server_port")
            if port is None:  # 端口跳跃节点: 无固定端口, 取区间首个起点用于预检
                ports = out.get("server_ports") or []
                first = ports[0].split(":")[0] if ports else "0"
                port = int(first)
            if port <= 0:
                return None
            return out, out["server"], int(port), proto
    return None


def _clash_yaml_to_uris(text: str) -> set:
    results = set()
    if "proxies:" not in text:
        return results
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return results
    proxies = doc.get("proxies") if isinstance(doc, dict) else None
    if not isinstance(proxies, list):
        return results
    for p in proxies:
        if not isinstance(p, dict):
            continue
        t = str(p.get("type") or "").lower()
        server = str(p.get("server") or "").strip()
        port = int(p.get("port") or 0) if str(p.get("port") or "").isdigit() else 0
        if not server or port <= 0:
            continue
        name = str(p.get("name") or f"{t}-{server}").strip()
        sni = str(p.get("sni") or p.get("servername") or "").strip()
        insecure = bool(p.get("skip-cert-verify"))
        net = str(p.get("network") or "").lower()
        ws = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        alpn = p.get("alpn") if isinstance(p.get("alpn"), list) else []
        host = f"[{server}]" if ":" in server and not server.startswith("[") else server
        frag = urllib.parse.quote(name)
        if t == "ss" and p.get("cipher") and p.get("password"):
            ui = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode()).decode()
            results.add(f"ss://{ui}@{host}:{port}#{frag}")
        elif t == "trojan" and p.get("password"):
            q = {"security": "tls"}
            if sni:
                q["sni"] = sni
            if insecure:
                q["allowInsecure"] = "1"
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if net == "ws":
                q["type"] = "ws"
                if ws.get("path"):
                    q["path"] = str(ws["path"])
                if isinstance(ws.get("headers"), dict) and ws["headers"].get("Host"):
                    q["host"] = str(ws["headers"]["Host"])
            elif net == "grpc" and grpc.get("grpc-service-name"):
                q["type"] = "grpc"
                q["serviceName"] = str(grpc["grpc-service-name"])
            results.add(f"trojan://{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vless" and p.get("uuid"):
            q = {"security": "tls" if p.get("tls") else "none"}
            ro = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
            if ro.get("public-key"):
                q["security"] = "reality"
                q["pbk"] = str(ro["public-key"])
                q["sid"] = str(ro.get("short-id") or "")
            if sni:
                q["sni"] = sni
            if p.get("flow"):
                q["flow"] = str(p["flow"])
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            if insecure:
                q["allowInsecure"] = "1"
            if net == "ws":
                q["type"] = "ws"
                if ws.get("path"):
                    q["path"] = str(ws["path"])
                if isinstance(ws.get("headers"), dict) and ws["headers"].get("Host"):
                    q["host"] = str(ws["headers"]["Host"])
            elif net == "grpc" and grpc.get("grpc-service-name"):
                q["type"] = "grpc"
                q["serviceName"] = str(grpc["grpc-service-name"])
            results.add(f"vless://{p['uuid']}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vmess" and p.get("uuid"):
            obj = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": str(p["uuid"]),
                "aid": str(p.get("alterId") or 0),
                "scy": str(p.get("cipher") or "auto"),
                "net": net or "tcp",
                "type": "none",
                "tls": "tls" if p.get("tls") else "",
                "sni": sni,
            }
            if net == "ws":
                obj["path"] = str(ws.get("path") or "")
                obj["host"] = str((ws.get("headers") or {}).get("Host") or "") if isinstance(ws.get("headers"), dict) else ""
            elif net == "grpc":
                obj["path"] = str(grpc.get("grpc-service-name") or "")
            results.add("vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode())
        elif t == "hysteria2" and (p.get("password") or p.get("auth")):
            pw = str(p.get("password") or p.get("auth"))
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if p.get("obfs"):
                q["obfs"] = str(p["obfs"])
            if p.get("obfs-password"):
                q["obfs-password"] = str(p["obfs-password"])
            if p.get("ports"):
                q["mport"] = str(p["ports"])
            results.add(f"hysteria2://{urllib.parse.quote(pw)}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "tuic" and p.get("uuid") and p.get("password"):
            q = {
                "congestion_control": str(p.get("congestion-controller") or "bbr"),
                "udp_relay_mode": str(p.get("udp-relay-mode") or "native"),
            }
            if sni:
                q["sni"] = sni
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if insecure:
                q["allow_insecure"] = "1"
            results.add(f"tuic://{p['uuid']}:{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "anytls" and p.get("password"):
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            results.add(f"anytls://{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
    return results


def extract_nodes_from_text(text: str) -> set:
    results = set()
    if not text:
        return results
    probe = text.strip()
    # 最多三层 base64 解包 (订阅常见整体 base64)
    for _ in range(3):
        if any(p in probe for p in ("vmess://", "vless://", "ss://", "trojan://",
                                     "hy2://", "hysteria2://", "tuic://", "anytls://")):
            break
        decoded = b64_decode(probe)
        if not decoded or decoded == probe:
            break
        probe = decoded
    # 直接文本也可能混杂 base64 行
    lines_blob = probe
    pattern = (r'((?:vmess|vless|trojan|ss|hy2|hysteria2|tuic|anytls|ssh)://'
               r'[^\s"\'<>\\]+)')
    for m in re.findall(pattern, lines_blob):
        clean = m.strip().rstrip(".,;'\"")
        if len(clean) > 12:
            results.add(clean)
    if not results and "proxies:" in probe:
        results.update(_clash_yaml_to_uris(probe))
    return results


def resolve_date_url(url: str, ref_date: datetime = None) -> list[str]:
    """支持日期模板占位符 ({YYYY}/{MM}/{DD}/{YYYYMMDD}/{YYYY-MM-DD})，并生成昨日回退候选"""
    if not any(tok in url for tok in ("{YYYY}", "{YY}", "{MM}", "{DD}", "{YYYYMMDD}", "{YYYY-MM-DD}")):
        return [url]
    now = ref_date or datetime.now(timezone.utc)
    candidates = []
    for delta in (0, 1):
        dt = now - timedelta(days=delta)
        resolved = (
            url.replace("{YYYYMMDD}", dt.strftime("%Y%m%d"))
            .replace("{YYYY-MM-DD}", dt.strftime("%Y-%m-%d"))
            .replace("{YYYY}", dt.strftime("%Y"))
            .replace("{YY}", dt.strftime("%y"))
            .replace("{MM}", dt.strftime("%m"))
            .replace("{DD}", dt.strftime("%d"))
        )
        if resolved not in candidates:
            candidates.append(resolved)
    return candidates


def _get_airport_source_urls() -> list[str]:
    env_raw = os.environ.get("FREESUB_AIRPORT_SOURCE_URLS", "")
    extra = [u.strip() for u in re.split(r"[\s,;]+", env_raw) if u.strip().startswith(("http://", "https://"))]
    merged, seen = [], set()
    for u in list(AIRPORT_SOURCE_URLS) + extra:
        if u not in seen:
            seen.add(u)
            merged.append(u)
    return merged


def _mask_source_url(url: str, is_airport: bool = False, idx: int = 0) -> str:
    if not is_airport:
        return url
    return f"airport-secret://{idx}" if idx else "airport-secret://source"


def _sanitize_error_msg(err: object, is_airport: bool = False) -> str:
    msg = str(err or "")
    if is_airport:
        msg = re.sub(r"https?://[^\s'\"<>)]+", "airport-secret://redacted", msg)
        msg = re.sub(r"host=['\"][^'\"]+['\"]", "host='[redacted]'", msg, flags=re.I)
        msg = re.sub(r"url:\s*/[^\s'\"),]+", "url: /[redacted]", msg, flags=re.I)
    return msg[:90]


def _discover_directory_source_urls(existing_urls: set) -> list[str]:
    """从动态公开源目录 JSON (如 altare.global /api/status) 提取活跃 GitHub Raw/jsDelivr 订阅 URL。"""
    extra = []
    seen = set(existing_urls)
    for dir_url in SOURCE_DIRECTORY_URLS:
        try:
            r = http_get(dir_url, timeout=12)
            if r.status_code != 200:
                continue
            payload = r.json()
            items = payload.get("sources") if isinstance(payload, dict) else []
            if not isinstance(items, list):
                continue
            # 跳过同目录下的冗余镜像格式 (已有 v2ray-base64 / mix-normal 时不重复拉 yaml / mix-base64)
            ok_urls = [
                str(it.get("url") or "").strip()
                for it in items
                if isinstance(it, dict) and str(it.get("status") or "").lower() == "ok"
            ]
            ok_set = set(ok_urls)
            added_here = 0
            for u in ok_urls:
                if not u.startswith(("https://raw.githubusercontent.com/", "https://cdn.jsdelivr.net/gh/")):
                    continue
                if u in seen:
                    continue
                base_dir = u.rsplit("/", 1)[0]
                if u.endswith("/clash.yaml") and f"{base_dir}/v2ray-base64.txt" in ok_set:
                    continue
                if u.endswith("/mix-base64.txt") and f"{base_dir}/mix-normal.txt" in ok_set:
                    continue
                seen.add(u)
                extra.append(u)
                added_here += 1
                if len(extra) >= 25:
                    break
            if added_here:
                print(f"[*] 动态源目录 {dir_url} → 新增 {added_here} 条活跃公开订阅")
        except Exception as e:
            print(f"[!] 动态源目录拉取失败 {dir_url}: {str(e)[:80]}")
    return extra


def fetch_raw_nodes() -> list:
    global AIRPORT_RAW_URIS, TG_FRESH_RAW_URIS, RAW_SOURCE_MAP
    AIRPORT_RAW_URIS = set()
    TG_FRESH_RAW_URIS = set()
    RAW_SOURCE_MAP = {}
    nodes = set()
    health_records = []
    print("[*] 抓取全部订阅源 ...")

    collector_dir = (os.environ.get("FREESUB_COLLECTOR_DIR") or "").strip()
    local_collector_used = set()
    if collector_dir and os.path.isdir(collector_dir):
        for fname in ("tg-fresh.txt.gz", "hot.txt.gz", "delta-added.txt.gz", "clean-high-signal.txt.gz"):
            fpath = os.path.join(collector_dir, fname)
            if not os.path.isfile(fpath):
                continue
            t0 = time.time()
            try:
                with gzip.open(fpath, "rt", encoding="utf-8", errors="ignore") as gf:
                    got = extract_nodes_from_text(gf.read())
                if got:
                    if fname == "tg-fresh.txt.gz":
                        TG_FRESH_RAW_URIS.update(got)
                    for u in got:
                        RAW_SOURCE_MAP.setdefault(u, f"collector://{fname}")
                    nodes.update(got)
                    local_collector_used.add(fname)
                    elapsed_ms = round((time.time() - t0) * 1000)
                    print(f"[+] 本地直读 collector/{fname}: {len(got)} 条 ({elapsed_ms}ms，零公网请求)")
                    health_records.append({
                        "url": f"collector://{fname}",
                        "resolved_url": f"collector://{fname}",
                        "source_type": "public",
                        "ok": True,
                        "status_code": 200,
                        "raw_count": len(got),
                        "error": None,
                        "elapsed_ms": elapsed_ms,
                    })
            except Exception as e:
                print(f"[!] 读取本地 collector/{fname} 失败 (回退远端): {e}")

    airport_urls = _get_airport_source_urls()
    airport_url_set = set(airport_urls)
    remote_base_urls = [
        u for u in SOURCE_URLS
        if not any(u.endswith(f"/collector-state/{fn}") and fn in local_collector_used for fn in ("tg-fresh.txt.gz", "hot.txt.gz", "delta-added.txt.gz", "clean-high-signal.txt.gz"))
    ]
    dynamic_urls = _discover_directory_source_urls(set(SOURCE_URLS) | airport_url_set)
    all_public_urls = remote_base_urls + dynamic_urls
    fetch_jobs = [(u, False, 0) for u in all_public_urls] + [
        (u, True, idx) for idx, u in enumerate(airport_urls, start=1)
    ]

    def _extract_sub_url_list(text: str, strict: bool = True) -> list[str]:
        urls, seen = [], set()
        for ln in (text or "").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if not s.startswith(("http://", "https://")) or " " in s or "\t" in s:
                if strict:
                    return []
                continue
            if s not in seen:
                seen.add(s)
                urls.append(s)
        return urls

    def _fetch_secondary_airport(sub_url: str, parent_idx: int, sub_idx: int):
        label = f"airport-local://pool.{sub_idx}" if parent_idx == 0 else f"airport-secret://{parent_idx}.{sub_idx}"
        t0 = time.time()
        last_err, last_status = None, None
        for attempt in range(2):
            try:
                r = http_get(sub_url, timeout=25)
                last_status = r.status_code
                if r.status_code == 200:
                    got = extract_nodes_from_text(r.text)
                    return label, got, None, last_status, round((time.time() - t0) * 1000)
                last_err = f"HTTP {r.status_code}"
                if r.status_code in (404, 410):
                    break
            except Exception as e:
                last_err = _sanitize_error_msg(e, is_airport=True)
            if attempt < 1:
                time.sleep(2)
        return label, set(), last_err, last_status, round((time.time() - t0) * 1000)

    def _fetch(job):
        url, is_airport, idx = job
        candidates = resolve_date_url(url)
        last_err = None
        last_status = None
        t0 = time.time()
        for cand_url in candidates:
            for attempt in range(3):
                try:
                    r = http_get(cand_url, timeout=45 if cand_url.endswith(".gz") else 30)
                    last_status = r.status_code
                    if r.status_code == 200:
                        raw_bytes = r.content or b""
                        if cand_url.endswith(".gz") or raw_bytes[:2] == b"\x1f\x8b":
                            body_text = gzip.decompress(raw_bytes).decode("utf-8", errors="ignore")
                        else:
                            body_text = r.text
                        got = extract_nodes_from_text(body_text)
                        sub_urls = _extract_sub_url_list(body_text, strict=True) if (is_airport and not got) else []
                        return url, cand_url, got, None, last_status, round((time.time() - t0) * 1000), is_airport, idx, sub_urls
                    last_err = f"HTTP {r.status_code}"
                    if r.status_code in (404, 410):
                        break
                except Exception as e:
                    last_err = _sanitize_error_msg(e, is_airport=is_airport)
                if attempt < 2:
                    time.sleep(3)
        return url, candidates[-1], set(), last_err, last_status, round((time.time() - t0) * 1000), is_airport, idx, []

    secondary_jobs = []
    secondary_seen = set()
    fetch_deadline = time.time() + PREPARE_FETCH_BUDGET_SEC if PREPARE_FETCH_BUDGET_SEC > 0 else None

    def _add_secondary(s_url: str, parent_idx: int, sub_idx: int):
        if s_url in secondary_seen or len(secondary_jobs) >= MAX_SECONDARY_AIRPORT_SUBS:
            return
        secondary_seen.add(s_url)
        secondary_jobs.append((s_url, parent_idx, sub_idx))

    local_pool_path = os.path.join(BASEDIR, "output", "airport-pool", "subscribes.txt")
    local_subs = []
    if os.path.isfile(local_pool_path):
        try:
            with open(local_pool_path, "r", encoding="utf-8") as lf:
                local_subs = _extract_sub_url_list(lf.read(), strict=False)
        except Exception as e:
            print(f"[!] 读取本地机场池失败: {e}")
    if not local_subs and os.environ.get("FREESUB_AIRPORT_POOL_RELEASE", "1") != "0":
        pool_rel_url = "https://github.com/krisxu23/FreeProxy-sub/releases/download/airport-pool/subscribes.txt"
        try:
            pr = http_get(pool_rel_url, timeout=20)
            if pr.status_code == 200:
                local_subs = _extract_sub_url_list(pr.text, strict=False)
                if local_subs:
                    print(f"[+] 从 Release airport-pool 读取二级机场订阅: {len(local_subs)} 条")
        except Exception as e:
            print(f"[!] 拉取 Release airport-pool 失败: {str(e)[:80]}")
    if local_subs:
        print(f"[*] 机场池 subscribes.txt → 展开 {len(local_subs)} 条二级订阅 (上限 {MAX_SECONDARY_AIRPORT_SUBS})")
        for sub_idx, s_url in enumerate(local_subs, start=1):
            _add_secondary(s_url, 0, sub_idx)
        health_records.append({
            "url": "airport-local://airport-pool/subscribes.txt",
            "resolved_url": "airport-local://airport-pool/subscribes.txt",
            "source_type": "airport_list",
            "ok": True,
            "status_code": 200,
            "raw_count": len(local_subs),
            "error": None,
            "elapsed_ms": 0,
        })

    ex = ThreadPoolExecutor(MAX_WORKERS_FETCH)
    try:
        futs = {ex.submit(_fetch, j) for j in fetch_jobs}
        pending = set(futs)
        while pending:
            rem = (fetch_deadline - time.time()) if fetch_deadline else None
            if rem is not None and rem <= 0:
                print(f"[!] prepare 主拉取阶段达到时间预算 ({PREPARE_FETCH_BUDGET_SEC}s)，取消剩余 {len(pending)} 个任务并提前进入分片")
                break
            done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
            if not done:
                print(f"[!] prepare 主拉取阶段超时 ({PREPARE_FETCH_BUDGET_SEC}s)，取消剩余 {len(pending)} 个任务")
                break
            for f in done:
                url, resolved_url, got, err, status_code, elapsed_ms, is_airport, idx, sub_urls = f.result()
                display_url = _mask_source_url(url, is_airport=is_airport, idx=idx)
                display_resolved = _mask_source_url(resolved_url, is_airport=is_airport, idx=idx)
                if sub_urls:
                    print(f"[*] {display_url} [机场清单] → 展开 {len(sub_urls)} 条二级订阅")
                    for sub_idx, s_url in enumerate(sub_urls, start=1):
                        _add_secondary(s_url, idx, sub_idx)
                    health_records.append({
                        "url": display_url,
                        "resolved_url": display_resolved,
                        "source_type": "airport_list",
                        "ok": True,
                        "status_code": status_code,
                        "raw_count": len(sub_urls),
                        "error": None,
                        "elapsed_ms": elapsed_ms,
                    })
                    continue
                health_records.append({
                    "url": display_url,
                    "resolved_url": display_resolved,
                    "source_type": "airport" if is_airport else "public",
                    "ok": err is None,
                    "status_code": status_code,
                    "raw_count": len(got),
                    "error": err,
                    "elapsed_ms": elapsed_ms,
                })
                if err:
                    print(f"[!] 拉取失败 {display_url} → {err}")
                else:
                    tag = " [机场]" if is_airport else ""
                    print(f"[+] {display_url}{tag} → {len(got)} 节点")
                if is_airport or url in airport_url_set:
                    AIRPORT_RAW_URIS.update(got)
                if url.endswith("/collector-state/tg-fresh.txt.gz"):
                    TG_FRESH_RAW_URIS.update(got)
                for u_raw in got:
                    RAW_SOURCE_MAP.setdefault(u_raw, display_url)
                nodes.update(got)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    if secondary_jobs and (not fetch_deadline or time.time() < fetch_deadline):
        ex2 = ThreadPoolExecutor(MAX_WORKERS_FETCH)
        try:
            pending2 = {ex2.submit(_fetch_secondary_airport, su, pi, si) for su, pi, si in secondary_jobs}
            while pending2:
                rem2 = (fetch_deadline - time.time()) if fetch_deadline else None
                if rem2 is not None and rem2 <= 0:
                    print(f"[!] prepare 二级机场拉取达到时间预算，取消剩余 {len(pending2)} 个任务")
                    break
                done2, pending2 = wait(pending2, timeout=rem2, return_when=FIRST_COMPLETED)
                if not done2:
                    print(f"[!] prepare 二级机场拉取超时，取消剩余 {len(pending2)} 个任务")
                    break
                for f in done2:
                    label, got, err, status_code, elapsed_ms = f.result()
                    health_records.append({
                        "url": label,
                        "resolved_url": label,
                        "source_type": "airport",
                        "ok": err is None,
                        "status_code": status_code,
                        "raw_count": len(got),
                        "error": err,
                        "elapsed_ms": elapsed_ms,
                    })
                    if err:
                        print(f"[!] 拉取失败 {label} [机场] → {err}")
                    else:
                        print(f"[+] {label} [机场] → {len(got)} 节点")
                    AIRPORT_RAW_URIS.update(got)
                    for u_raw in got:
                        RAW_SOURCE_MAP.setdefault(u_raw, label)
                    nodes.update(got)
        finally:
            ex2.shutdown(wait=False, cancel_futures=True)
    elif secondary_jobs:
        print(f"[!] prepare 已达总拉取预算 ({PREPARE_FETCH_BUDGET_SEC}s)，跳过 {len(secondary_jobs)} 条二级机场订阅")

    if AIRPORT_RAW_URIS:
        print(f"[*] 机场源去重原始节点: {len(AIRPORT_RAW_URIS)}")

    if FREESUB_ENABLE_VPNGATE:
        t_vg = time.time()
        try:
            vg_uris, vg_src = vgs.fetch_vpngate_uris(
                session=get_direct_session(),
                state_path=VPNGATE_STATE_PATH,
            )
            nodes.update(vg_uris)
            health_records.append({
                "url": "vpngate://api/iphone",
                "resolved_url": vg_src,
                "ok": len(vg_uris) > 0,
                "status_code": 200 if vg_uris else None,
                "raw_count": len(vg_uris),
                "error": None if vg_uris else "empty vpngate list",
                "elapsed_ms": round((time.time() - t_vg) * 1000),
            })
            print(f"[+] VPN Gate ({vg_src}) → {len(vg_uris)} 个去重志愿节点")
        except Exception as e:
            health_records.append({
                "url": "vpngate://api/iphone",
                "resolved_url": "none",
                "ok": False,
                "status_code": None,
                "raw_count": 0,
                "error": str(e)[:70],
                "elapsed_ms": round((time.time() - t_vg) * 1000),
            })
            print(f"[!] VPN Gate 拉取失败: {e}")

    try:
        ensure_directories()
        health_payload = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "total_sources": len(health_records),
            "ok_sources": sum(1 for h in health_records if h["ok"]),
            "failed_sources": sum(1 for h in health_records if not h["ok"]),
            "total_raw_unique": len(nodes),
            "sources": sorted(health_records, key=lambda x: (not x["ok"], -x["raw_count"], x["url"])),
        }
        with open(os.path.join(OUTPUT_DIR, "sources_health.json"), "w", encoding="utf-8") as f:
            json.dump(health_payload, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 sources_health.json 失败: {e}")

    print(f"[*] 初始抓取总量: {len(nodes)}")
    return list(nodes)


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 A: 端口预检 (削减死节点, 避免后面浪费 sing-box 全流程)
# ═══════════════════════════════════════════N═══════════════════════

# DoH 域名解析 (Cloudflare): 防 DNS 污染 (本地大陆网络); Actions 上顺带跳过其国内 DNS 限制
_DNS_CACHE = {}
_DNS_NEG_CACHE = {}  # host -> expiry monotonic timestamp
_DNS_NEG_TTL = 60.0
_DNS_LOCK = threading.Lock()
_DNS_HOST_LOCKS = {}


def resolve_host(host: str) -> str:
    """线程安全的 DoH 解析 (支持 A/AAAA、单飞去重与短 TTL 负缓存); 失败退回系统 DNS"""
    if not host or is_ip_literal(host):
        return host or ""
    now = time.monotonic()
    with _DNS_LOCK:
        if host in _DNS_CACHE:
            return _DNS_CACHE[host]
        neg_exp = _DNS_NEG_CACHE.get(host, 0.0)
        if neg_exp > now:
            return ""
        host_lock = _DNS_HOST_LOCKS.setdefault(host, threading.Lock())

    with host_lock:
        now = time.monotonic()
        with _DNS_LOCK:
            if host in _DNS_CACHE:
                return _DNS_CACHE[host]
            if _DNS_NEG_CACHE.get(host, 0.0) > now:
                return ""

        doh_timeout = 2.5 if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else 5.0
        # 1) DoH (Cloudflare 1.1.1.1, 走线程隔离 DIRECT_SESSION 可过墙)
        sess = get_direct_session()
        for qtype, rtype in (("A", 1), ("AAAA", 28)):
            try:
                r = sess.get(
                    f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type={qtype}",
                    headers={"Accept": "application/dns-json"}, timeout=doh_timeout)
                if r.status_code == 200:
                    answers = r.json().get("Answer") or []
                    for a in answers:
                        if a.get("type") == rtype and a.get("data"):
                            ip = a["data"].strip()
                            with _DNS_LOCK:
                                _DNS_CACHE[host] = ip
                                _DNS_NEG_CACHE.pop(host, None)
                            return ip
            except Exception:
                pass
        # 2) 系统 DNS 兜底 (同时支持 IPv4 / IPv6)
        try:
            ip = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)[0][4][0]
            with _DNS_LOCK:
                _DNS_CACHE[host] = ip
                _DNS_NEG_CACHE.pop(host, None)
            return ip
        except Exception:
            with _DNS_LOCK:
                _DNS_NEG_CACHE[host] = time.monotonic() + _DNS_NEG_TTL
            return ""


def knock_port(server: str, port: int, protocol_type: str, transport_proto: str = "", timeout: float = None) -> bool:
    """TCP 直连预检 (DoH 解析防本地 DNS 污染); QUIC 与 UDP OpenVPN 直接放行阶段B
    注: 预检失败不淘汰 (本地大陆视角的假死 ≠ 节点死亡), 只影响排序;
        生死由阶段B Mihomo 全流程测活裁决 (Actions 海外视角)"""
    if protocol_type in ("hysteria2", "tuic") or (protocol_type == "openvpn" and transport_proto == "udp"):
        # QUIC / UDP OpenVPN 无法轻量预检 UDP 端口连通性, 且本地 UDP 常被 QoS → 放行交阶段B
        return True
    try:
        ip = resolve_host(server)
        if not ip:
            return False
        eff_timeout = PORT_KNOCK_TIMEOUT if timeout is None else timeout
        with socket.create_connection((ip, port), timeout=eff_timeout):
            return True
    except Exception:
        return False


_EXTRA_RES_ASNS_CACHE = None


def _load_extra_residential_asns(path: str = None, force_reload: bool = False) -> frozenset:
    """加载 nanoip-org/residential-asn-dataset JSON (剔除 DATACENTER_ASNS 重叠项)。"""
    global _EXTRA_RES_ASNS_CACHE
    use_default = path is None
    if use_default and _EXTRA_RES_ASNS_CACHE is not None and not force_reload:
        return _EXTRA_RES_ASNS_CACHE
    target = path or os.path.join(RUNTIME_DIR, "residential-asns.json")
    loaded = set()
    try:
        if os.path.isfile(target):
            with open(target, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            for country_entry in (data.get("countries") if isinstance(data, dict) else []) or []:
                if not isinstance(country_entry, dict):
                    continue
                for item in country_entry.get("asns") or []:
                    asn_val = item.get("asn") if isinstance(item, dict) else None
                    if isinstance(asn_val, int) and asn_val > 0 and asn_val not in DATACENTER_ASNS:
                        loaded.add(asn_val)
    except Exception:
        loaded = set()
    result = frozenset(loaded)
    if use_default or target == os.path.join(RUNTIME_DIR, "residential-asns.json"):
        _EXTRA_RES_ASNS_CACHE = result
    return result


def _get_all_residential_asns():
    extra = _load_extra_residential_asns()
    return RESIDENTIAL_ASNS | extra if extra else RESIDENTIAL_ASNS


def _open_openasn_db(path: str = None):
    """打开并校验 OpenASN-Core-v1 MMDB，失败或类型不匹配时返回 None。"""
    target = path or os.path.join(RUNTIME_DIR, "openasn.mmdb")
    if not os.path.isfile(target):
        return None
    try:
        reader = maxminddb.open_database(target)
        meta = reader.metadata()
        if getattr(meta, "database_type", "") != "OpenASN-Core-v1":
            reader.close()
            return None
        return reader
    except Exception:
        return None


def openasn_lookup_verdict(ip_str: str, openasn_reader) -> str:
    """按 OpenASN EXPORT_FORMATS.md §6.4 查询 core_verdict。
    仅归一化 ::ffff:0:0/96 为 IPv4，拒绝 ::/96 非映射地址，避免共享树误查 IPv4。"""
    if not ip_str or openasn_reader is None:
        return ""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str))
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                lookup_ip = str(ip_obj.ipv4_mapped)
            elif int(ip_obj) >> 32 == 0:
                return ""
            else:
                lookup_ip = str(ip_obj)
        else:
            lookup_ip = str(ip_obj)
        rec = openasn_reader.get(lookup_ip)
        if not isinstance(rec, dict):
            return ""
        return str(rec.get("core_verdict") or "").strip().lower()
    except Exception:
        return ""


def _is_residential_asn_ip(ip_str: str, asn_reader, openasn_reader=None) -> bool:
    """零网络开销离线判断入口 IP 是否属于民用/移动宽带 (排除硬编码 CDN、机房 ASN 与 OpenASN hosting/vpn/enterprise_gateway)。"""
    if not ip_str or (asn_reader is None and openasn_reader is None):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        for net in CLOUDFLARE_IP_NETWORKS:
            if ip_obj in net:
                return False
        for net in CDN_IP_NETWORKS_EXTRA:
            if ip_obj in net:
                return False
        if openasn_reader is not None:
            verdict = openasn_lookup_verdict(ip_str, openasn_reader)
            if verdict in ("hosting", "vpn", "enterprise_gateway"):
                return False
            if verdict in ("residential_isp", "mobile"):
                # 仍核对一次本地黑名单 ASN，双保险防误标
                if asn_reader is not None:
                    rec_chk = asn_reader.get(ip_str)
                    asn_chk = rec_chk.get("autonomous_system_number") if isinstance(rec_chk, dict) else None
                    if isinstance(asn_chk, int) and asn_chk in DATACENTER_ASNS:
                        return False
                return True
        if asn_reader is None:
            return False
        rec = asn_reader.get(ip_str)
        if not isinstance(rec, dict):
            return False
        asn_num = rec.get("autonomous_system_number")
        if not isinstance(asn_num, int) or asn_num in DATACENTER_ASNS:
            return False
        return asn_num in _get_all_residential_asns()
    except Exception:
        return False


def prefilter_candidates(candidates: list, priority_raws: set = None) -> list:
    """端口预检 + 零成本离线 ASN 预标 (反转漏斗):
    CI 海外环境下直接淘汰 TCP 预检失败的死节点 (hy2/tuic/UDP-OpenVPN 已放行);
    对命中 OpenASN / residential-asn-dataset / RESIDENTIAL_ASNS 的直连候选放宽 TCP 超时并提升探测优先级。"""
    global RES_HINT_RAWS
    extra_res_cnt = len(_load_extra_residential_asns())
    asn_reader = None
    openasn_reader = None
    try:
        asn_path = os.path.join(RUNTIME_DIR, "ASN.mmdb")
        if os.path.isfile(asn_path):
            asn_reader = maxminddb.open_database(asn_path)
    except Exception:
        asn_reader = None
    openasn_reader = _open_openasn_db()
    print(f"[*] 端口预检 (TCP {PORT_KNOCK_TIMEOUT}s / 家宽预标 {PORT_KNOCK_RES_TIMEOUT}s, 512 并发, OpenASN={'ON' if openasn_reader else 'OFF'}, 扩展ASN={extra_res_cnt}): {len(candidates)} 候选 ...")
    passed, deferred = [], []
    res_hint_new = set()
    res_hint_passed = 0
    res_hint_dropped = 0

    def _knock(item):
        raw, outbound, server, port, proto = item
        t_proto = str((outbound or {}).get("proto") or "").lower()
        is_udp = proto in ("hysteria2", "tuic") or (proto == "openvpn" and t_proto == "udp")
        ip = resolve_host(server)
        is_res_hint = (raw in RES_HINT_RAWS) or _is_residential_asn_ip(ip, asn_reader, openasn_reader)
        if is_udp:
            return True, is_res_hint
        if not ip:
            return False, is_res_hint
        eff_timeout = PORT_KNOCK_RES_TIMEOUT if is_res_hint else PORT_KNOCK_TIMEOUT
        try:
            with socket.create_connection((ip, port), timeout=eff_timeout):
                return True, is_res_hint
        except Exception:
            return False, is_res_hint

    try:
        with ThreadPoolExecutor(max_workers=512) as ex:
            total = len(candidates)
            chunk_size = 10000
            for start in range(0, total, chunk_size):
                chunk = candidates[start:start + chunk_size]
                for item, (ok, is_rh) in zip(chunk, ex.map(_knock, chunk)):
                    if is_rh:
                        res_hint_new.add(item[0])
                        if ok:
                            res_hint_passed += 1
                        else:
                            res_hint_dropped += 1
                    (passed if ok else deferred).append(item)
                done = min(start + chunk_size, total)
                if total > chunk_size and done < total:
                    print(f"[*] 端口预检进度: {done}/{total}, 通过 {len(passed)} (家宽ASN预标 {len(res_hint_new)})")
    finally:
        if asn_reader:
            asn_reader.close()
        if openasn_reader:
            openasn_reader.close()

    RES_HINT_RAWS.update(res_hint_new)
    FUNNEL_STATS.update({
        "prefilter_total": len(candidates),
        "prefilter_passed": len(passed),
        "prefilter_dropped": len(deferred),
        "prefilter_res_hint_total": len(res_hint_new),
        "prefilter_res_hint_passed": res_hint_passed,
        "prefilter_res_hint_dropped": res_hint_dropped,
    })

    # 将新命中的家宽 ASN 预标候选前置到 priority 之后、普通轮转之前
    if priority_raws is not None and res_hint_new:
        pri = [it for it in passed if it[0] in priority_raws]
        rh = [it for it in passed if it[0] not in priority_raws and it[0] in res_hint_new]
        rest = [it for it in passed if it[0] not in priority_raws and it[0] not in res_hint_new]
        passed = pri + rh + rest

    in_ci = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    if in_ci:
        print(f"[+] 预检通过: {len(passed)} | 离线家宽ASN预标: {len(res_hint_new)} (过 {res_hint_passed}/弃 {res_hint_dropped}) | CI 淘汰死端口: {len(deferred)}")
        return passed
    print(f"[+] 预检通过: {len(passed)} | 离线家宽ASN预标: {len(res_hint_new)} (过 {res_hint_passed}/弃 {res_hint_dropped}) | 预检未过(本地调试保留): {len(deferred)}")
    return passed + deferred


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B: sing-box 真实测活
# ═══════════════════════════════════════════N═══════════════════════

def _alloc_socks_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _resolve_front_proxy():
    """读取 FRONT_PROXY 环境变量，返回 (front_clash_proxy, front_str) 或 (None, '')"""
    front = os.environ.get("FRONT_PROXY", "").strip()
    if not front:
        return None, ""
    m = re.match(r"^(socks5h?|http)://([^:]+):(\d+)$", front)
    if not m:
        return None, ""
    scheme, fhost, fport = m.groups()
    ftype = "socks5" if scheme.startswith("socks5") else "http"
    front_out = {
        "name": "front-proxy",
        "type": ftype,
        "server": fhost,
        "port": int(fport),
        "udp": (ftype == "socks5"),
    }
    return front_out, front


def _mihomo_test_scaffold(listeners: list, proxies: list) -> dict:
    return {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "silent",
        "ipv6": True,
        "geodata-mode": False,
        "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "listeners": listeners,
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
    }


def _resolve_test_relay(chain_relay: dict = None) -> tuple[dict | None, str | None]:
    if chain_relay:
        relay_proxy = outbound_to_clash(chain_relay, "chain-relay")
        if relay_proxy:
            relay_proxy.pop("dialer-proxy", None)
            return relay_proxy, "chain-relay"
        return None, None
    front_out, front_str = _resolve_front_proxy()
    if front_out:
        print_once("_FRONT_ENABLED", f"[*] 前置代理已启用: {front_str} (模拟 CI 海外视角)")
        return front_out, "front-proxy"
    return None, None


def build_test_config(outbound: dict, socks_port: int, chain_relay: dict = None) -> dict | None:
    """构建单节点 Mihomo 测活 YAML 字典; 不支持转换的协议返回 None"""
    node_proxy = outbound_to_clash(outbound, "node")
    if not node_proxy:
        return None
    proxies = [node_proxy]
    relay_proxy, relay_name = _resolve_test_relay(chain_relay)
    if relay_proxy and relay_name:
        proxies.append(relay_proxy)
        node_proxy["dialer-proxy"] = relay_name
    listeners = [{
        "name": "socks-in",
        "type": "socks",
        "listen": "127.0.0.1",
        "port": socks_port,
        "proxy": "node",
    }]
    return _mihomo_test_scaffold(listeners, proxies)


def build_batch_test_config(outbounds_with_ports: list, chain_relay: dict = None) -> dict:
    """构建单 Mihomo 多 listener 多出站批量探测配置: [(outbound, socks_port), ...]"""
    proxies = []
    listeners = []
    relay_proxy, relay_name = _resolve_test_relay(chain_relay)
    if relay_proxy:
        proxies.append(relay_proxy)

    for idx, (ob, socks_port) in enumerate(outbounds_with_ports):
        out_tag = f"node-{idx}"
        node_proxy = outbound_to_clash(ob, out_tag)
        if not node_proxy:
            continue
        if relay_name:
            node_proxy["dialer-proxy"] = relay_name
        proxies.append(node_proxy)
        listeners.append({
            "name": f"socks-in-{idx}",
            "type": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "proxy": out_tag,
        })

    return _mihomo_test_scaffold(listeners, proxies)


_PRINTED_ONCE = set()
_PRINT_LOCK = threading.Lock()


def print_once(key: str, msg: str):
    with _PRINT_LOCK:
        if key not in _PRINTED_ONCE:
            _PRINTED_ONCE.add(key)
            print(msg)


def check_udp_dns(socks_port: int, timeout: float = 2.5) -> tuple:
    """经 SOCKS5 UDP Associate 向 1.1.1.1:53 发送 DNS 查询，验证 UDP 转发与远程 DNS 解析能力。
    返回 (udp_ok, dns_ok)
    """
    ctrl = None
    udp_sock = None
    try:
        ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
        ctrl.settimeout(timeout)
        # SOCKS5 握手: 无认证
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            return False, False
        # UDP ASSOCIATE (0.0.0.0:0)
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        resp = ctrl.recv(22)
        if len(resp) < 10 or resp[0] != 5 or resp[1] != 0:
            return False, False
        atyp = resp[3]
        if atyp == 1:  # IPv4
            relay_ip = socket.inet_ntoa(resp[4:8])
            relay_port = struct.unpack("!H", resp[8:10])[0]
        elif atyp == 4 and len(resp) >= 22:  # IPv6
            relay_ip = socket.inet_ntop(socket.AF_INET6, resp[4:20])
            relay_port = struct.unpack("!H", resp[20:22])[0]
        else:
            return False, False
        if relay_ip in ("0.0.0.0", "::"):
            relay_ip = "127.0.0.1"

        # 构造最小 DNS A 查询: www.gstatic.com
        txid = 0x4242
        qname = b"\x03www\x07gstatic\x03com\x00"
        dns_req = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
        # SOCKS5 UDP 封装头: RSV(2) FRAG(1) ATYP(1=IPv4) DST.ADDR(4) DST.PORT(2)
        udp_pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_req

        af = socket.AF_INET6 if ":" in relay_ip else socket.AF_INET
        udp_sock = socket.socket(af, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)
        udp_sock.sendto(udp_pkt, (relay_ip, relay_port))
        data, _ = udp_sock.recvfrom(2048)
        if len(data) < 12:
            return False, False
        # 解包 SOCKS5 UDP 头
        r_atyp = data[3]
        hdr_len = 10 if r_atyp == 1 else (22 if r_atyp == 4 else 0)
        if hdr_len == 0 or len(data) < hdr_len + 12:
            return False, False
        dns_resp = data[hdr_len:]
        r_txid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", dns_resp[:12])
        if r_txid != txid:
            return False, False
        rcode = flags & 0x0F
        return True, (rcode == 0 and ancount >= 1)
    except Exception:
        return False, False
    finally:
        for s in (udp_sock, ctrl):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


def _probe_via_socks(item, socks_port: int, fast_liveness: bool = False) -> dict:
    """对已就绪的本地 SOCKS5 端口执行健康度探测 (双 HTTPS 零失败/中位延迟/出口IP/MITM/WARP/UDP/断流)。
    注: fast_liveness 参数仅保留签名兼容，全部节点均执行连续 2 次 HTTPS 零失败探测。"""
    raw, outbound, server, port, proto = item
    sess = get_probe_session()
    proxies = {"http": f"socks5h://127.0.0.1:{socks_port}",
               "https": f"socks5h://127.0.0.1:{socks_port}"}

    # --- 1) 活性探测: 强制连续 2 次 HTTPS 零失败，取中位延迟 (首击失败立即淘汰，避免死节点双超时) ---
    is_res_hint = (raw in RES_HINT_RAWS)
    lat_samples = []
    first_probe_url = None
    first_probe_empty = False
    probe_urls = LIVENESS_URLS[:2]
    for i, url in enumerate(probe_urls):
        timeout = PROBE_TIMEOUT if i == 0 else (PROBE_RES_RETRY_TIMEOUT if is_res_hint else PROBE_RETRY_TIMEOUT)
        t_req = time.time()
        try:
            r = sess.get(url, proxies=proxies, timeout=timeout, allow_redirects=False, verify=True)
            if r.status_code in (204, 200):
                lat_samples.append(int((time.time() - t_req) * 1000))
                if i == 0:
                    first_probe_url = url
                    first_probe_empty = (len(r.content) == 0)
                continue
        except Exception:
            pass
        return None
    if len(lat_samples) < 2:
        return None
    lat_sorted = sorted(lat_samples)
    latency_ms = int(round((lat_sorted[0] + lat_sorted[1]) / 2.0))

    # --- 2+3) 并行探测: 真实出口 IP / MITM 劫持(仅首击未测 gstatic 时补测) / WARP trace / UDP+DNS ---
    need_mitm_recheck = not (first_probe_url == "https://www.gstatic.com/generate_204" and first_probe_empty)

    def _fetch_exit_ip():
        s_local = get_probe_session()
        e_ip = e_cc = e_asn = e_org = e_isp = None
        for url in IP_ECHO_URLS:
            try:
                r = s_local.get(url, proxies=proxies, timeout=IP_ECHO_TIMEOUT)
                if r.status_code != 200:
                    continue
                j = r.json()
                ip = (j.get("ip") or j.get("query") or j.get("your_ip") or "").strip()
                if not ip:
                    continue
                e_ip = ip
                if url.startswith("https://api.ip.sb"):
                    e_cc = j.get("country_code")
                    e_asn = j.get("asn")
                    e_org = (j.get("asn_organization") or j.get("organization") or "")
                    e_isp = (j.get("isp") or j.get("organization") or "")
                elif url.startswith("https://ipinfo.io"):
                    e_cc = e_cc or (j.get("country") or "").upper()
                    org = j.get("org") or ""
                    if org and not e_asn:
                        mm = re.match(r"^AS(\d+)\s+(.*)", org)
                        if mm:
                            e_asn, e_org = int(mm.group(1)), mm.group(2)
                    e_isp = e_isp or org
                elif "ip-api.com" in url:
                    e_cc = e_cc or (j.get("countryCode") or "").upper()
                    e_asn = e_asn or j.get("as")
                    e_org = e_org or j.get("asname") or j.get("org") or ""
                    e_isp = e_isp or j.get("isp") or j.get("org") or ""
                break
            except Exception:
                continue
        return e_ip, e_cc, e_asn, e_org, e_isp

    def _check_mitm():
        if not need_mitm_recheck:
            return False
        s_local = get_probe_session()
        try:
            r = s_local.get("https://www.gstatic.com/generate_204", proxies=proxies,
                            timeout=PROBE_RETRY_TIMEOUT, allow_redirects=False, verify=True)
            return not (r.status_code in (204, 200) and len(r.content) == 0)
        except Exception:
            return True

    def _check_warp():
        s_local = get_probe_session()
        try:
            r = s_local.get(TRACE_URL, proxies=proxies, timeout=PROBE_RETRY_TIMEOUT, verify=True)
            return r.status_code == 200 and bool(re.search(r"^warp=on", r.text, re.M))
        except Exception:
            return False

    meta_workers = 4 if need_mitm_recheck else 3
    with ThreadPoolExecutor(max_workers=meta_workers) as meta_ex:
        fut_ip = meta_ex.submit(_fetch_exit_ip)
        fut_warp = meta_ex.submit(_check_warp)
        fut_udp = meta_ex.submit(check_udp_dns, socks_port, 2.5)
        fut_mitm = meta_ex.submit(_check_mitm) if need_mitm_recheck else None

        exit_ip, exit_country, exit_asn, exit_asn_org, exit_isp = fut_ip.result()
        is_warp = fut_warp.result()
        udp_ok, dns_ok = fut_udp.result()
        mitm_risk = fut_mitm.result() if fut_mitm else False

    # --- 4) 断流检测: TTFB 后开始计传输时间, 区分测速源拦截(403/429等)与真实断流 ---
    speed_bps = 0
    ttfb_ms = 0
    speed_measured = False
    saw_http_block = False
    for speed_url in SPEED_TEST_URLS:
        downloaded = 0
        t_req_start = time.time()
        t_transfer = None
        last_chunk_time = None
        try:
            with sess.get(speed_url, proxies=proxies,
                          timeout=(5, SPEED_TEST_BUDGET), stream=True) as r:
                if r.status_code in (403, 404, 429, 451, 503):
                    saw_http_block = True
                    continue
                if r.status_code != 200:
                    continue
                speed_measured = True
                t_transfer = time.time()
                ttfb_ms = int((t_transfer - t_req_start) * 1000)
                last_chunk_time = t_transfer
                for chunk in r.iter_content(chunk_size=65536):
                    now = time.time()
                    if chunk:
                        downloaded += len(chunk)
                        last_chunk_time = now
                    if now - t_transfer > SPEED_TEST_BUDGET:
                        break
                    if now - last_chunk_time > 3.0:
                        break
            if downloaded > 0 and t_transfer is not None:
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                break
        except Exception:
            if downloaded > 0 and t_transfer is not None:
                # 已进入传输后中途断流/超时: 如实按已耗时计算吞吐，不重试掩盖
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                break
            continue

    speed_status = "measured" if speed_measured else ("blocked" if saw_http_block else "failed")
    # 家宽预标候选跳过阶段 B 70KB/s 盲杀，交由后续 IPPure + 0.5Mbps 独立门槛裁决 (彻底消除分类前误杀)
    if is_res_hint and speed_status != "failed":
        is_stalled = False
    else:
        is_stalled = (speed_measured and speed_bps < SPEED_MIN_BYTES_PER_S) or (speed_status == "failed")

    return {
        "raw": raw,
        "outbound": outbound,
        "server": server,
        "port": port,
        "proto": proto,
        "alive": True,
        "probe_hits": len(lat_samples),
        "latencies_ms": lat_samples,
        "latency_ms": int(latency_ms),
        "ttfb_ms": ttfb_ms,
        "exit_ip": exit_ip,
        "exit_country_online": exit_country,
        "exit_asn_online": exit_asn,
        "exit_asn_org_online": (exit_asn_org or "")[:120],
        "exit_isp_online": (exit_isp or "")[:120],
        "mitm_risk": mitm_risk,
        "is_warp": is_warp,
        "udp_ok": udp_ok,
        "dns_ok": dns_ok,
        "speed_bps": speed_bps,
        "speed_status": speed_status,
        "is_stalled": is_stalled,
    }


def _wait_ready_ports(proc, ports: list, timeout: float = 6.0, settle_sec: float = 2.0) -> list:
    """等待 SOCKS 端口就绪；兼容 Concord 跳过单个畸形节点（部分就绪稳定 settle_sec 后立即放行）。"""
    if not ports:
        return []
    deadline = time.time() + timeout
    pending = list(ports)
    ready = []
    last_ready_change = None
    while time.time() < deadline and pending:
        if proc.poll() is not None:
            return ready
        next_pending = []
        newly_ready = 0
        for p in pending:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.35):
                    ready.append(p)
                    newly_ready += 1
            except Exception:
                next_pending.append(p)
        if newly_ready:
            last_ready_change = time.time()
        pending = next_pending
        if not pending:
            break
        if ready and last_ready_change is not None and (time.time() - last_ready_change) >= settle_sec:
            break
        time.sleep(0.12)
    return ready


def _wait_ports_ready(proc, ports: list, timeout: float = 6.0) -> bool:
    return len(_wait_ready_ports(proc, ports, timeout=timeout)) == len(ports)


def _mihomo_exe() -> str:
    return CONCORD_BIN + (".exe" if os.name == "nt" else "")


def _check_mihomo_cfg(exe: str, cfg_path: str, home_dir: str, timeout: int = 15) -> bool:
    try:
        chk = subprocess.run(
            [exe, "-t", "-c", cfg_path],
            capture_output=True, text=True, timeout=timeout,
            cwd=home_dir,
            creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
        return chk.returncode == 0
    except Exception:
        return False


def _start_mihomo(exe: str, cfg_path: str, home_dir: str):
    return subprocess.Popen(
        [exe, "run", "-d", home_dir, "-f", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
    )


def _stop_mihomo(proc, home_dir: str = None):
    if proc and proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    if home_dir:
        shutil.rmtree(home_dir, ignore_errors=True)


def test_single_node(item, keep_alive_check=True, chain_relay: dict = None, fast_liveness: bool = False):
    """单节点独立 Mihomo 测活 (用于单测、异常回退与链式复测)"""
    raw, outbound, server, port, proto = item
    socks_port = _alloc_socks_port()
    config = build_test_config(outbound, socks_port, chain_relay=chain_relay)
    if not config:
        return None

    os.makedirs(RUNTIME_DIR, exist_ok=True)
    home_dir = tempfile.mkdtemp(prefix="mh_one_", dir=RUNTIME_DIR)
    cfg_path = os.path.join(home_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

    exe = _mihomo_exe()
    proc = None
    try:
        proc = _start_mihomo(exe, cfg_path, home_dir)
        ready_timeout = 12.0 if proto == "openvpn" else 6.0
        if not _wait_ports_ready(proc, [socks_port], timeout=ready_timeout):
            return None
        return _probe_via_socks(item, socks_port, fast_liveness=fast_liveness)
    except Exception:
        return None
    finally:
        _stop_mihomo(proc, home_dir)


def test_batch_nodes(items: list, chain_relay: dict = None, fast_liveness: bool = False) -> list:
    """批量常驻单 Mihomo 进程并发探测一组节点; 正常路径跳过冗余 mihomo -t，失败时二分隔离坏节点。"""
    if not items:
        return []
    if len(items) == 1:
        r = test_single_node(items[0], chain_relay=chain_relay, fast_liveness=fast_liveness)
        return [r] if r else []

    def _fallback_split():
        FUNNEL_STATS["batch_bisect_fallbacks"] = FUNNEL_STATS.get("batch_bisect_fallbacks", 0) + 1
        if len(items) > 8:
            mid = len(items) // 2
            return (
                test_batch_nodes(items[:mid], chain_relay=chain_relay, fast_liveness=fast_liveness)
                + test_batch_nodes(items[mid:], chain_relay=chain_relay, fast_liveness=fast_liveness)
            )
        results_fb = []
        with ThreadPoolExecutor(max_workers=min(8, len(items))) as sub_ex:
            for r in sub_ex.map(lambda it: test_single_node(it, chain_relay=chain_relay, fast_liveness=fast_liveness), items):
                if r:
                    results_fb.append(r)
        return results_fb

    ports = [_alloc_socks_port() for _ in items]
    outbounds_with_ports = [(it[1], p) for it, p in zip(items, ports)]
    config = build_batch_test_config(outbounds_with_ports, chain_relay=chain_relay)
    if not config.get("listeners"):
        return []

    os.makedirs(RUNTIME_DIR, exist_ok=True)
    home_dir = tempfile.mkdtemp(prefix="mh_bat_", dir=RUNTIME_DIR)
    cfg_path = os.path.join(home_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

    exe = _mihomo_exe()
    active_ports = [ls["port"] for ls in config["listeners"]]
    port_to_item = {}
    for ls in config["listeners"]:
        proxy_tag = ls.get("proxy", "")
        if proxy_tag.startswith("node-"):
            idx = int(proxy_tag.split("-", 1)[1])
            if 0 <= idx < len(items):
                port_to_item[ls["port"]] = items[idx]
    proc = None
    try:
        proc = _start_mihomo(exe, cfg_path, home_dir)
        wait_sec = 18.0 if len(items) >= 128 else (12.0 if len(items) >= 64 else 8.0)
        ready_ports = _wait_ready_ports(proc, active_ports, timeout=wait_sec)
        if not ready_ports:
            raise RuntimeError("batch concord ports not ready")
        if len(ready_ports) < len(active_ports):
            FUNNEL_STATS["concord_skipped_ports"] = FUNNEL_STATS.get("concord_skipped_ports", 0) + (len(active_ports) - len(ready_ports))
        results = []
        pairs = [(port_to_item[p], p) for p in ready_ports if p in port_to_item]
        with ThreadPoolExecutor(max_workers=len(pairs)) as sub_ex:
            for r in sub_ex.map(lambda pair: _probe_via_socks(pair[0], pair[1], fast_liveness=fast_liveness), pairs):
                if r:
                    results.append(r)
        return results
    except Exception:
        _stop_mihomo(proc, home_dir)
        proc = None
        home_dir = None
        return _fallback_split()
    finally:
        _stop_mihomo(proc, home_dir)


def run_liveness_test(candidates: list, deadline_ts: float = None, priority_raws: set = None) -> list:
    batches = [candidates[i:i + BATCH_PROBES_SIZE] for i in range(0, len(candidates), BATCH_PROBES_SIZE)]
    batch_workers = max(1, MAX_WORKERS_TEST // BATCH_PROBES_SIZE)
    print(f"[*] Mihomo 批量常驻真实测活: {len(candidates)} 节点 ({len(batches)} 批, 每批≤{BATCH_PROBES_SIZE}, 并发批={batch_workers}) ...")
    results = []
    done_count = 0
    next_print = 160
    budget_hit = False

    with ThreadPoolExecutor(max_workers=batch_workers) as ex:
        batch_iter = iter(batches)
        pending = {}
        max_inflight = batch_workers * 2

        def _submit_more():
            while len(pending) < max_inflight:
                if deadline_ts and time.time() >= deadline_ts:
                    return True
                try:
                    b = next(batch_iter)
                except StopIteration:
                    return False
                batch_fast = bool(priority_raws is not None and not any(it[0] in priority_raws for it in b))
                pending[ex.submit(test_batch_nodes, b, None, batch_fast)] = len(b)
            return False

        budget_hit = _submit_more()
        while pending:
            done_futs, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
            for fut in done_futs:
                b_len = pending.pop(fut)
                batch_res = fut.result() or []
                done_count += b_len
                results.extend(batch_res)
            if done_count >= next_print or (not pending and done_count == len(candidates)):
                print(f"[*] 测活进度: {done_count}/{len(candidates)}, 通过 {len(results)}")
                while next_print <= done_count:
                    next_print += 160
            if not budget_hit:
                budget_hit = _submit_more()
                if budget_hit:
                    print(f"[*] 已达 {TOTAL_TIME_BUDGET_SEC // 60} 分钟时间预算上限，停止派发新批次 (已完成 {done_count}/{len(candidates)})，等待在跑批次收尾...")

    alive = [r for r in results if r["alive"] and not r["is_stalled"]]
    mitm = sum(1 for r in results if r["mitm_risk"])
    stalled = sum(1 for r in results if r["is_stalled"])
    udp_ok = sum(1 for r in alive if r.get("udp_ok"))
    print(f"[+] 测活完成: 真活 {len(alive)} (UDP通 {udp_ok}) | 断流淘汰 {stalled} | MITM 风险 {mitm}")
    return results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B2: 家宽链式复测 (chain relay retest)
# ════════════════════════════════════════════════════════════════════

def chain_retest(test_results: list) -> list:
    """家宽链式复测: 模拟用户 v2rayN 链式 (前置 → 家宽节点 → 目标)

    改进:
      - 选取最多 3 个不同 ASN/协议的最低延迟节点作备选 relay (优先支持 UDP 的节点)
      - 并发双跳复测，任一 relay 通过即保留家宽资格，避免单点 relay 误杀
      - 通过函数参数传递 chain_relay，不再污染全局 os.environ
    """
    # 改用本地离线 GeoLite2 (Country/ASN.mmdb) 粗筛候选，不再调用已弃用的 ip-api.com/batch
    country_reader = asn_reader = None
    openasn_reader = _open_openasn_db()
    try:
        country_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "Country.mmdb"))
        asn_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "ASN.mmdb"))
    except Exception:
        pass

    res_candidates = {}
    ip_type_cache = {}  # 按 exit_ip 去重缓存，避免回填后对上万重复 IP 单线程狂打 rDNS
    try:
        for r in test_results:
            if not (r.get("alive") and not r.get("is_stalled")):
                continue
            eip = r.get("exit_ip")
            if r.get("ippure_checked") and r.get("net_type"):
                t, c = r.get("net_type"), int(r.get("confidence") or 0)
            elif eip and eip in ip_type_cache:
                t, c = ip_type_cache[eip]
            else:
                cc = r.get("exit_country_online")
                asn = r.get("exit_asn_online")
                org = r.get("exit_asn_org_online")
                if country_reader and eip and (not cc or not asn):
                    off_c, off_asn, off_org = offline_ip_lookup(eip, country_reader, asn_reader)
                    cc = cc or off_c
                    asn = asn or off_asn
                    org = org or off_org
                t, c = classify_network_type(eip, cc, asn, org, None, openasn_reader=openasn_reader)
                if eip:
                    ip_type_cache[eip] = (t, c)
            if t in ("residential", "mobile") and c >= 60:
                res_candidates[(r["server"].lower(), r["port"], r["proto"])] = r
    finally:
        if country_reader:
            country_reader.close()
        if asn_reader:
            asn_reader.close()
        if openasn_reader:
            openasn_reader.close()

    if not res_candidates:
        print("[*] 链式复测: 无家宽候选, 跳过")
        return test_results
    print(f"[*] 链式复测: {len(res_candidates)} 个家宽候选")

    # 选最多 3 个不同 ASN/协议的低延迟节点作 relay (优先 UDP 通且非 WARP)
    alive_sorted = sorted(
        [r for r in test_results if r.get("alive") and not r.get("is_stalled") and not r.get("mitm_risk")],
        key=lambda x: (0 if x.get("udp_ok") else 1, 0 if not x.get("is_warp") else 1, x.get("latency_ms", 99999)))

    relays = []
    seen_relay_asn = set()
    for r in alive_sorted:
        if r.get("proto") == "openvpn":
            continue
        if (r["server"].lower(), r["port"], r["proto"]) in res_candidates:
            continue
        relay_asn = r.get("exit_asn_online") or r["proto"]
        if relay_asn in seen_relay_asn and len(alive_sorted) > 5:
            continue
        relay_out = r.get("outbound")
        if not relay_out:
            p = parse_node_uri(r["raw"])
            if p:
                relay_out = p[0]
        if not relay_out or not outbound_to_clash(relay_out, "relay-check"):
            continue
        relay_out = dict(relay_out)
        relay_out.pop("detour", None)
        relay_out.pop("dialer-proxy", None)
        relays.append((r, relay_out))
        seen_relay_asn.add(relay_asn)
        if len(relays) >= 3:
            break

    if not relays:
        print("[!] 链式复测: 无可用 relay 节点, 跳过")
        return test_results

    print("[*] 链式备选 relay: " + ", ".join(
        f"{rr['proto']} {rr['server']}:{rr['port']}({rr['latency_ms']}ms)" for rr, _ in relays))

    # 逐个 relay 并发复测未通过的家宽候选，任一 relay 通过即算过关
    pending_keys = list(res_candidates.keys())
    passed_keys = set()
    for relay_meta, relay_out in relays:
        if not pending_keys:
            break
        relay_udp = bool(relay_meta.get("udp_ok"))
        items_to_test = []
        key_for_raw = {}
        for k in pending_keys:
            r = res_candidates[k]
            ob = r.get("outbound") or (parse_node_uri(r["raw"]) or [None])[0]
            if not ob:
                continue
            # UDP OpenVPN 节点必须经过支持 UDP 的前置 relay 测试，避免非 UDP relay 误杀
            if r.get("proto") == "openvpn" and ob.get("proto") == "udp" and not relay_udp:
                continue
            items_to_test.append((r["raw"], ob, r["server"], r["port"], r["proto"]))
            key_for_raw[r["raw"]] = k
        if not items_to_test:
            continue

        batches = [items_to_test[i:i + BATCH_PROBES_SIZE] for i in range(0, len(items_to_test), BATCH_PROBES_SIZE)]
        with ThreadPoolExecutor(max_workers=min(3, len(batches))) as ex:
            for batch_res in ex.map(lambda b: test_batch_nodes(b, chain_relay=relay_out), batches):
                for recheck in batch_res:
                    if recheck and recheck.get("alive") and not recheck.get("is_stalled"):
                        k = key_for_raw.get(recheck.get("raw"))
                        if k:
                            passed_keys.add(k)
        pending_keys = [k for k in pending_keys if k not in passed_keys]

    for k in pending_keys:
        res_candidates[k]["_chain_failed"] = True

    print(f"[+] 链式复测完成: 双跳可用 {len(passed_keys)} | 双跳失败降级 {len(pending_keys)}")
    return test_results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 C: 出口 IP 离线字典 (GeoLite2) + 缓存 + Scamalytics 兜底
# ═══════════════════════════════════════════N═══════════════════════

_IP_CACHE_LOCK = threading.Lock()
_IP_CACHE_MEM = None


def _ip_cache_path() -> str:
    return os.path.join(RUNTIME_DIR, "ip_intel_cache.json")


def _load_ip_cache() -> dict:
    global _IP_CACHE_MEM
    with _IP_CACHE_LOCK:
        if _IP_CACHE_MEM is not None:
            return _IP_CACHE_MEM
        path = _ip_cache_path()
        data = {}
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                now = time.time()
                if isinstance(raw, dict):
                    data = {k: v for k, v in raw.items()
                            if isinstance(v, dict) and (now - v.get("ts", 0) < IP_INTEL_CACHE_TTL)}
            except Exception:
                data = {}
        _IP_CACHE_MEM = data
        return _IP_CACHE_MEM


def _save_ip_cache():
    with _IP_CACHE_LOCK:
        if _IP_CACHE_MEM is None:
            return
        try:
            os.makedirs(RUNTIME_DIR, exist_ok=True)
            tmp = _ip_cache_path() + ".part"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_IP_CACHE_MEM, f)
            os.replace(tmp, _ip_cache_path())
        except Exception:
            pass


def offline_ip_lookup(ip: str, country_reader, asn_reader) -> tuple:
    """GeoLite2 离线查询 → (country, asn, org)"""
    country, asn, org = None, None, None
    try:
        c = country_reader.get(ip)
        if c and c.get("country", {}).get("iso_code"):
            country = c["country"]["iso_code"]
    except Exception:
        pass
    try:
        a = asn_reader.get(ip)
        if a:
            asn = a.get("autonomous_system_number")
            org = a.get("autonomous_system_organization", "")
    except Exception:
        pass
    return country, asn, org


def get_rdns(ip: str) -> str:
    """基于 DoH PTR 的反向域名解析 (带内存/文件缓存，不修改全局 socket.setdefaulttimeout)"""
    ip_str = str(ip or "").strip()
    if not ip_str:
        return ""
    cache = _load_ip_cache()
    key = f"rdns:{ip_str}"
    with _IP_CACHE_LOCK:
        ent = cache.get(key)
        if ent and (time.time() - ent.get("ts", 0) < IP_INTEL_CACHE_TTL):
            return str(ent.get("val") or "")
    rdns = ""
    try:
        ptr = ipaddress.ip_address(ip_str).reverse_pointer
        r = get_direct_session().get(
            f"https://cloudflare-dns.com/dns-query?name={ptr}&type=PTR",
            headers={"Accept": "application/dns-json"}, timeout=3)
        if r.status_code == 200:
            for ans in r.json().get("Answer") or []:
                if ans.get("type") == 12 and ans.get("data"):
                    rdns = ans["data"].rstrip(".").lower()
                    break
    except Exception:
        pass
    with _IP_CACHE_LOCK:
        cache[key] = {"ts": time.time(), "val": rdns}
    return rdns


# 商宽/固定IP/机房特征词 (即使在民用 ASN 下出现也应降级, 防止商宽VPS混入家宽)
BUSINESS_STATIC_PATTERNS = [
    "static", "business", "corp", "enterprise", "office", "leased",
    "dedicated", "vps", "server", "colo", "colocation", "hosting", "cloud",
]


def _match_name_pattern(text: str, patterns: list, word_boundary_short: bool = True) -> bool:
    """对民用短词 (<=4 字符纯字母数字) 使用边界正则，避免如 cust->custom / ais->maison 误命中"""
    if not text:
        return False
    for kw in patterns:
        if word_boundary_short and len(kw) <= 4 and kw.isalnum():
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text):
                return True
        elif kw in text:
            return True
    return False


def classify_network_type(ip: str, country: str, asn, org: str, ip_api_rec: dict = None, openasn_reader=None) -> tuple:
    """
    返回 (net_type, confidence):
      net_type ∈ {datacenter, residential, mobile, cdn, unknown}
    优先级: CDN 网段 > ip-api hosting/proxy/mobile > ASN 黑白名单(配合商宽/rDNS复核) > 名称关键词
    """
    ip_str = str(ip)
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "unknown", 0

    # 1) CDN / Anycast 网段 (硬判据)
    for net in CLOUDFLARE_IP_NETWORKS:
        if ip_obj in net:
            return "cdn", 100
    for net in CDN_IP_NETWORKS_EXTRA:
        if ip_obj in net:
            return "cdn", 95

    asn_int = None
    if isinstance(asn, int):
        asn_int = asn
    elif isinstance(asn, str) and asn:
        m = re.match(r"AS(\d+)", asn)
        if m:
            asn_int = int(m.group(1))

    org_lower = (org or "").lower()
    idc_text = org_lower
    hosting_flag = False
    mobile_flag = False
    proxy_flag = False

    # 2) ip-api.com 在线字段 (最高可信)
    api_reverse = ""
    if ip_api_rec:
        hosting_flag = bool(ip_api_rec.get("hosting"))
        mobile_flag = bool(ip_api_rec.get("mobile"))
        proxy_flag = bool(ip_api_rec.get("proxy"))
        rec_asn = ip_api_rec.get("as") or ""
        m = re.match(r"AS(\d+)", str(rec_asn))
        if m and asn_int is None:
            asn_int = int(m.group(1))
        name_parts = [
            str(ip_api_rec.get("asname") or "").strip(),
            str(ip_api_rec.get("org") or "").strip(),
            str(ip_api_rec.get("isp") or "").strip(),
            str(org or "").strip(),
        ]
        # 正向识别合并 asname/org/isp/离线 org，避免缩写漏认；
        # 商宽/机房关键词检查保留在线优先语义并剔除已知民用运营商法定名称，防止误杀 HiNet 等宽带
        org_lower = " ".join(p for p in name_parts if p).lower()
        idc_text = (ip_api_rec.get("asname") or ip_api_rec.get("org") or org or "").lower()
        api_reverse = str(ip_api_rec.get("reverse") or "").strip().rstrip(".").lower()

    def _sanitize_isp_for_business_check(text: str) -> str:
        # 台湾中华电信 HiNet (AS3462) 的官方 AS 名称即 "Data Communication Business Group"；
        # 以及日韩美主流宽带商名称普遍含 Corp./Corporation/Enterprises，仅剔除这些法定后缀，rDNS 仍严格校验
        cleaned = text.replace("data communication business group", " ")
        cleaned = re.sub(r"\b(corporation|corp\.?|enterprises)\b", " ", cleaned)
        return cleaned

    def _resolve_rdns() -> str:
        return api_reverse or get_rdns(ip_str)

    if hosting_flag:
        return "datacenter", 90
    if proxy_flag:
        return "datacenter", 88
    if mobile_flag:
        return "mobile", 85

    # 3) ASN 黑名单
    if asn_int and asn_int in DATACENTER_ASNS:
        return "datacenter", 80

    # 3a) OpenASN 离线辅助判定 (仅在在线情报缺失时生效；最终在线权威仍归 IPPure)
    openasn_verdict = openasn_lookup_verdict(ip_str, openasn_reader) if (not ip_api_rec and openasn_reader is not None) else ""
    if openasn_verdict in ("hosting", "vpn", "enterprise_gateway"):
        return "datacenter", 82
    if openasn_verdict == "mobile":
        return "mobile", 78

    # 3b) 民用 ASN 白名单 (含 residential-asn-dataset) 或 OpenASN residential_isp: 需复核 ISP 名称与 rDNS 是否含商宽/固定IP/机房特征
    if (asn_int and asn_int in _get_all_residential_asns()) or openasn_verdict == "residential_isp":
        idc_checked = _sanitize_isp_for_business_check(idc_text)
        if _match_name_pattern(idc_text, IDC_NAME_PATTERNS, False) or _match_name_pattern(idc_checked, BUSINESS_STATIC_PATTERNS, False):
            return "datacenter", 75
        rdns = _resolve_rdns()
        if rdns and (_match_name_pattern(rdns, IDC_NAME_PATTERNS, False) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, False)):
            return "datacenter", 75
        return "residential", 82

    # 4) ISP 名称关键词
    if org_lower:
        if _match_name_pattern(idc_text, IDC_NAME_PATTERNS, False):
            return "datacenter", 70
        if _match_name_pattern(org_lower, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 70

    # 5) rDNS 兜底
    rdns = _resolve_rdns()
    if rdns:
        if _match_name_pattern(rdns, IDC_NAME_PATTERNS, False) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, False):
            return "datacenter", 60
        if _match_name_pattern(rdns, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 60

    return "unknown", 30


# ═══════════════════════════════════════════N═══════════════════════
# 节点 → 各客户端配置转换
# ═══════════════════════════════════════════N═══════════════════════

def outbound_to_clash(node: dict, name: str) -> dict:
    """sing-box outbound → Clash (Meta/mihomo) proxy dict"""
    t = node.get("type")
    server = node["server"]
    # 端口跳跃节点 (hy2 mport) 的 outbound 只有 server_ports, 没有 server_port —
    # clash-meta 仍要求 port 字段 (跳跃区间由下方 ports 承载), 取首区间起始端口兜底。
    # 两者都没有 → 该节点无法用 clash 表达, 直接跳过, 不能拖垮整轮导出。
    if node.get("server_port"):
        port = node["server_port"]
    elif node.get("server_ports"):
        try:
            port = int(str(node["server_ports"][0]).split(":")[0])
        except (IndexError, ValueError):
            return None
    else:
        return None
    proxy = {"name": name, "server": server, "port": port, "udp": True}

    if t == "vless":
        proxy["type"] = "vless"
        proxy["uuid"] = node["uuid"]
        if node.get("flow"):
            proxy["flow"] = node["flow"]
        tls = node.get("tls") or {}
        if tls.get("reality"):
            proxy["tls"] = True
            proxy["reality-opts"] = {"public-key": tls["reality"]["public_key"]}
            if tls["reality"].get("short_id"):
                proxy["reality-opts"]["short-id"] = tls["reality"]["short_id"]
            proxy["servername"] = tls.get("server_name") or server
            if tls.get("utls"):
                proxy["client-fingerprint"] = tls["utls"].get("fingerprint", "chrome")
        elif tls.get("enabled"):
            proxy["tls"] = True
            proxy["servername"] = tls.get("server_name") or server
            proxy["skip-cert-verify"] = bool(tls.get("insecure"))
            if tls.get("utls"):
                proxy["client-fingerprint"] = tls["utls"].get("fingerprint", "chrome")
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
                if transport.get("headers"):
                    proxy["ws-opts"]["headers"] = transport["headers"]
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
            elif transport["type"] == "http":
                proxy["network"] = "h2"
                proxy["h2-opts"] = {"host": transport.get("host", []),
                                    "path": transport.get("path", "/")}
            elif transport["type"] == "httpupgrade":
                proxy["network"] = "httpupgrade"
                proxy["httpupgrade-opts"] = {"path": transport.get("path", "/"),
                                              "headers": {"Host": transport.get("host", "")}}
    elif t == "vmess":
        proxy["type"] = "vmess"
        proxy["uuid"] = node["uuid"]
        proxy["alterId"] = node.get("alter_id", 0)
        proxy["cipher"] = "auto"
        tls = node.get("tls") or {}
        if tls.get("enabled"):
            proxy["tls"] = True
            proxy["servername"] = tls.get("server_name") or server
            proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
                if transport.get("headers"):
                    proxy["ws-opts"]["headers"] = transport["headers"]
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
            elif transport["type"] == "http":
                proxy["network"] = "h2"
                proxy["h2-opts"] = {"host": transport.get("host", []),
                                    "path": transport.get("path", "/")}
    elif t == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
    elif t == "shadowsocks":
        proxy["type"] = "ss"
        proxy["cipher"] = node["method"]
        proxy["password"] = node["password"]
    elif t == "hysteria2":
        proxy["type"] = "hysteria2"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if node.get("obfs"):
            proxy["obfs"] = node["obfs"].get("type")
            proxy["obfs-password"] = node["obfs"].get("password", "")
        if node.get("server_ports"):
            proxy["ports"] = ",".join(p.replace(":", "-") for p in node["server_ports"])
    elif t == "tuic":
        proxy["type"] = "tuic"
        proxy["uuid"] = node["uuid"]
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        proxy["congestion-controller"] = node.get("congestion_control", "bbr")
        proxy["udp-relay-mode"] = node.get("udp_relay_mode", "native")
        if tls.get("alpn"):
            proxy["alpn"] = tls["alpn"]
    elif t == "anytls":
        proxy["type"] = "anytls"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
    elif t == "openvpn":
        ovpn_proto = str(node.get("proto") or "tcp").lower()
        cipher = node.get("cipher") or "AES-128-CBC"
        ca = (node.get("ca") or "").strip()
        if not ca:
            return None
        proxy["type"] = "openvpn"
        proxy["proto"] = ovpn_proto
        proxy["udp"] = (ovpn_proto == "udp")
        proxy["username"] = "vpn"
        proxy["password"] = "vpn"
        proxy["cipher"] = cipher
        # 必须仅列出节点自身声明的 cipher: Mihomo 会优先选用 data-ciphers 首项，
        # 若把 GCM 排在 CBC 节点前会导致握手成功但数据全黑洞超时
        proxy["data-ciphers"] = [cipher]
        proxy["data-ciphers-fallback"] = cipher
        proxy["auth"] = node.get("auth") or "SHA1"
        proxy["comp-lzo"] = "no"
        proxy["ca"] = ca + "\n"
        if node.get("cert"):
            proxy["cert"] = node["cert"].strip() + "\n"
        if node.get("key"):
            proxy["key"] = node["key"].strip() + "\n"
    else:
        return None
    if node.get("dialer_proxy"):
        proxy["dialer-proxy"] = node["dialer_proxy"]
    return proxy


def outbound_to_v2ray_link(node: dict, name: str) -> str:
    """内部节点对象 → v2rayN 兼容 Base64 URI (OpenVPN 不支持标准 URI，直接跳过)"""
    t = node.get("type")
    if t == "openvpn":
        return ""
    # 端口跳跃节点 (hy2 mport): 无 server_port 时取 server_ports 首区间起始端口
    if "server_port" in node:
        port = node["server_port"]
    elif node.get("server_ports"):
        port = int(str(node["server_ports"][0]).split(":")[0])
    else:
        return ""
    server = node["server"]
    tls = node.get("tls") or {}
    transport = node.get("transport") or {}

    if t == "vmess":
        ttype = transport.get("type", "tcp")
        data = {
            "v": "2", "ps": name, "add": server, "port": str(port),
            "id": node["uuid"], "aid": str(node.get("alter_id", 0)),
            "scy": "auto", "net": ttype,
            "type": "none",
            "host": "", "path": "",
            "tls": "tls" if tls.get("enabled") else "",
            "sni": tls.get("server_name", ""),
        }
        if ttype == "ws":
            if transport.get("path"):
                data["path"] = transport["path"]
            if (transport.get("headers") or {}).get("Host"):
                data["host"] = transport["headers"]["Host"]
            if transport.get("max_early_data"):
                data["path"] = (data["path"] or "") + f"?ed={transport['max_early_data']}"
        elif ttype == "grpc":
            if transport.get("service_name"):
                data["path"] = transport["service_name"]
        elif ttype == "http":
            if transport.get("path"):
                data["path"] = transport["path"]
            if transport.get("host"):
                data["host"] = ",".join(transport["host"])
        elif ttype == "httpupgrade":
            if transport.get("path"):
                data["path"] = transport["path"]
            if transport.get("host"):
                data["host"] = transport["host"]
        return "vmess://" + base64.b64encode(json.dumps(data, ensure_ascii=False).encode()).decode()
    if t == "vless":
        q = {}
        ttype = transport.get("type")
        if ttype:
            q["type"] = ttype
            if ttype == "ws":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if (transport.get("headers") or {}).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "http":
                if transport.get("host"):
                    q["host"] = ",".join(transport["host"])
                if transport.get("path"):
                    q["path"] = transport["path"]
            elif ttype == "httpupgrade":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if transport.get("host"):
                    q["host"] = transport["host"]
        if tls.get("reality"):
            q["security"] = "reality"
            q["pbk"] = tls["reality"]["public_key"]
            q["sid"] = tls["reality"].get("short_id", "")
            q["fp"] = (tls.get("utls") or {}).get("fingerprint", "chrome")
            if tls.get("server_name"):
                q["sni"] = tls["server_name"]
        elif tls.get("enabled"):
            q["security"] = "tls"
            if tls.get("server_name"):
                q["sni"] = tls["server_name"]
            if tls.get("alpn"):
                q["alpn"] = ",".join(tls["alpn"])
            if tls.get("utls"):
                q["fp"] = tls["utls"].get("fingerprint", "chrome")
            if tls.get("insecure"):
                q["allowInsecure"] = "1"
        if node.get("flow"):
            q["flow"] = node["flow"]
        query = urllib.parse.urlencode(q)
        return f"vless://{node['uuid']}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "trojan":
        q = {"security": "tls"}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(tls["alpn"])
        if (tls.get("utls") or {}).get("fingerprint"):
            q["fp"] = tls["utls"]["fingerprint"]
        if tls.get("insecure"):
            q["allowInsecure"] = "1"
        ttype = transport.get("type")
        if ttype:
            q["type"] = ttype
            if ttype == "ws":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if (transport.get("headers") or {}).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "httpupgrade":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if transport.get("host"):
                    q["host"] = transport["host"]
        query = urllib.parse.urlencode(q)
        return f"trojan://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "shadowsocks":
        # SIP002: userinfo = urlsafe-base64(method:password), ★ 必须保留 padding ("=")
        # 实测: rstrip("=") 砍 padding 后 v2rayN 解析失败 (无 padding 的畸形 base64)
        # urlsafe 字母表 (A-Za-z0-9-_) + "=" 均为 URI 合法字符, 不需再 quote (quote 反而破坏 "=")
        userinfo = base64.urlsafe_b64encode(
            f"{node['method']}:{node['password']}".encode()).decode()
        return f"ss://{userinfo}@{server}:{port}#{urllib.parse.quote(name)}"
    if t == "hysteria2":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["insecure"] = "1"
        if node.get("obfs"):
            q["obfs"] = node["obfs"].get("type", "salamander")
            q["obfs-password"] = node["obfs"].get("password", "")
        if node.get("server_ports"):
            q["mport"] = ",".join(p.replace(":", "-") for p in node["server_ports"])
        query = urllib.parse.urlencode(q)
        return f"hysteria2://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "tuic":
        q = {
            "congestion_control": node.get("congestion_control", "bbr"),
            "udp_relay_mode": node.get("udp_relay_mode", "native"),
            "alpn": ",".join((tls.get("alpn") or ["h3"])),
        }
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["allow_insecure"] = "1"
        query = urllib.parse.urlencode(q)
        return f"tuic://{urllib.parse.quote(node['uuid'])}:{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "anytls":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["insecure"] = "1"
        query = urllib.parse.urlencode(q)
        return f"anytls://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    return ""


# ═══════════════════════════════════════════N═══════════════════════
# 分类 + 导出
# ═══════════════════════════════════════════N═══════════════════════

def scamalytics_fraud_score(ip: str) -> int:
    """Scamalytics 免费风控评分 (带 24h 本地缓存)
    返回 0-100: 越高越危险; 失败返回 -1 (不参与判定)"""
    cache = _load_ip_cache()
    with _IP_CACHE_LOCK:
        ent = cache.get(f"scam:{ip}")
        if ent and (time.time() - ent.get("ts", 0) < IP_INTEL_CACHE_TTL):
            return int(ent["val"])
    try:
        r = get_direct_session().get(f"https://scamalytics.com/ip/{ip}", timeout=10)
        if r.status_code != 200:
            return -1
        m = re.search(r"Fraud Score:\s*(\d+)", r.text)
        if not m:
            return -1
        score = int(m.group(1))
        with _IP_CACHE_LOCK:
            cache[f"scam:{ip}"] = {"ts": time.time(), "val": score}
        return score
    except Exception:
        return -1


def classify_and_export(test_results: list):
    print("[*] 出口 IP 离线初标 (MaxMind GeoLite2；在线权威统一走 IPPure) ...")
    country_reader = asn_reader = None
    openasn_reader = _open_openasn_db()
    try:
        country_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "Country.mmdb"))
        asn_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "ASN.mmdb"))
    except Exception as e:
        print(f"[!] MaxMind 数据库打开失败: {e}")

    nodes = []
    for r in test_results:
        exit_ip = r["exit_ip"]
        online_country = r.get("exit_country_online")
        country = online_country
        asn, org = r.get("exit_asn_online"), r.get("exit_asn_org_online")
        if isinstance(asn, int):
            pass
        elif isinstance(asn, str):
            m = re.match(r"AS(\d+)", asn)
            asn = int(m.group(1)) if m else None

        # 在线情报缺失 → 本地 MaxMind 离线字典兜底
        if country_reader and (not country or not asn):
            off_c, off_asn, off_org = offline_ip_lookup(exit_ip, country_reader, asn_reader)
            country = country or off_c
            asn = asn or off_asn
            org = org or off_org

        # ★ 仅当有 exit_ip 但查不到国家 (如出口为内网/特殊段) 时，才谨慎回退入口 IP；
        #    无任何 exit_ip 的节点直接归为 OTHER，避免把出站异常节点混入具体国家
        if exit_ip and (not country or country in ("OTHER", "ZZ")) and r.get("server"):
            srv_ip = r["server"] if is_ip_literal(r["server"]) else resolve_host(r["server"])
            if srv_ip and country_reader:
                off_c, srv_asn, srv_org = offline_ip_lookup(srv_ip, country_reader, asn_reader)
                if off_c and off_c not in ("OTHER", "ZZ"):
                    country = off_c
                    asn, org = asn or srv_asn, org or srv_org

        if r.get("ippure_checked") and r.get("net_type"):
            country = r.get("country") or country
            asn = r.get("asn") if r.get("asn") is not None else asn
            org = r.get("org") or org
            net_type = r["net_type"]
            confidence = int(r.get("confidence") or 0)
        else:
            net_type, confidence = classify_network_type(
                exit_ip, country, asn, org, None, openasn_reader=openasn_reader)

        # 无真实出口 IP 的节点: 国家未知, 不入家宽区
        if not exit_ip:
            country = country or "OTHER"

        ob_for_key = r.get("outbound")
        node_key = (
            ((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(ob_for_key, r.get("proto", "")))
            if isinstance(ob_for_key, dict)
            else None
        )
        is_airport = bool(r.get("raw") in AIRPORT_RAW_URIS or (node_key and node_key in AIRPORT_KEYS))

        item_node = {
            "raw": r["raw"],
            "server": r["server"],
            "port": r["port"],
            "proto": r["proto"],
            "outbound": r.get("outbound"),
            "country": (country or "OTHER").upper(),
            "net_type": net_type,
            "confidence": confidence,
            "exit_ip": exit_ip,
            "asn": asn,
            "org": org,
            "isp": r.get("exit_isp_online") or "",
            "fraud_score": int(r["fraud_score"]) if r.get("fraud_score") is not None else -1,
            "latency_ms": r["latency_ms"],
            "speed_bps": r["speed_bps"],
            "udp_ok": bool(r.get("udp_ok")),
            "dns_ok": bool(r.get("dns_ok")),
            "is_warp": bool(r.get("is_warp")),
            "is_airport": is_airport,
            "mitm_risk": r["mitm_risk"],
            "is_stalled": r["is_stalled"],
        }
        # 保留分片阶段已完成的 IPPure 与实测速结果，避免 merge 重复执行
        for extra_k in (
            "ippure_checked", "ippure_attempted", "ippure_is_residential", "ippure_is_broadcast",
            "ippure_fraud_score", "is_native", "speed_mbps", "speed_probed",
            "speed_probe_failed", "speed_stalled", "insecure_tls", "security_note",
        ):
            if extra_k in r:
                item_node[extra_k] = r[extra_k]
        nodes.append(item_node)

    if country_reader:
        country_reader.close()
    if asn_reader:
        asn_reader.close()
    if openasn_reader:
        openasn_reader.close()

    # ── 风险过滤 ──
    # MITM 劫持节点: 高危, 直接丢弃 (204 能通但证书被劫持 = 中间人)
    safe_nodes = [n for n in nodes if not n["mitm_risk"]]
    mitm_dropped = len(nodes) - len(safe_nodes)
    # 断流节点已无 (在 liveness 阶段淘汰), 但 double-check
    safe_nodes = [n for n in safe_nodes if not n["is_stalled"]]
    print(f"[*] MITM 劫持高风险节点已剔除: {mitm_dropped}")

    # ── 去重 (同 出口IP+入口地址+端口+协议 只留最快，保留不同入口/CDN边缘/协议的多路可用节点) ──
    best_by_key = {}
    for n in safe_nodes:
        srv = (n.get("server") or "").lower()
        key = (f"{n['exit_ip']}|{srv}:{n['port']}|{n['proto']}"
               if n["exit_ip"] else f"{srv}:{n['port']}|{n['proto']}|{n['raw'][:64]}")
        cur = best_by_key.get(key)
        if not cur or n["latency_ms"] < cur["latency_ms"]:
            best_by_key[key] = n
    unique_nodes = list(best_by_key.values())
    dup_dropped = len(safe_nodes) - len(unique_nodes)
    print(f"[*] 去重: {len(safe_nodes)} → {len(unique_nodes)} (剔除重复 {dup_dropped})")

    # 收集家宽候选 (同 exit_ip 多条入口路线先全部保留参与测速，测速排序后再按 exit_ip 择优去重，避免唯一慢入口误杀真家宽)
    # ★ 链式复测 (chain_retest) 双跳失败的家宽候选 → OpenVPN 降级普通，其余标记 chain_failed
    chain_failed_raws = set()
    for r in test_results:
        if r.get("_chain_failed"):
            chain_failed_raws.add(r.get("raw"))
    residential = []
    for n in unique_nodes:
        if n["net_type"] in ("residential", "mobile") and n["confidence"] >= 60:
            if n.get("raw") in chain_failed_raws:
                if n.get("proto") == "openvpn":
                    n["net_type"] = "datacenter"
                    n["confidence"] = 70
                    continue
                n["chain_failed"] = True
            residential.append(n)

    res_ids = {id(n) for n in residential}
    non_residential = [n for n in unique_nodes if id(n) not in res_ids]
    print(f"[*] 离线初标家宽候选: {len(residential)} | 普通(机房/CDN/待检): {len(non_residential)}")

    # IPPure 第一段: 在安全/延迟/20Mbps 砍刀前，经代理复核「已有家宽候选 + unknown」(最多 3 次重试)
    # 以 IPPure countryCode / isResidential / isBroadcast / fraudScore 为唯一在线权威
    ippure_stage1_targets = [
        n for n in unique_nodes
        if not n.get("ippure_checked") and not n.get("ippure_attempted") and (id(n) in res_ids or n.get("net_type") == "unknown")
    ]
    if ippure_stage1_targets:
        probe_nodes_ippure(
            ippure_stage1_targets,
            label="IPPure 一段(家宽+unknown)",
            deadline_ts=_budget_deadline(IPPURE_BUDGET_SEC),
        )
        prev_res_cnt = len(residential)
        residential = [
            n for n in unique_nodes
            if n.get("net_type") in ("residential", "mobile")
            and n.get("confidence", 0) >= 60
            and not (0 <= n.get("fraud_score", -1) >= RES_MAX_FRAUD_SCORE)
        ]
        res_ids = {id(n) for n in residential}
        unique_nodes = [
            n for n in unique_nodes
            if not (0 <= n.get("fraud_score", -1) >= (RES_MAX_FRAUD_SCORE if id(n) in res_ids else MAX_FRAUD_SCORE))
        ]
        residential = [n for n in residential if id(n) in {id(x) for x in unique_nodes}]
        res_ids = {id(n) for n in residential}
        non_residential = [n for n in unique_nodes if id(n) not in res_ids]
        print(f"[+] IPPure 一段校正后家宽候选: {prev_res_cnt} → {len(residential)}")

    # 排序: 家宽在前, 延迟升序
    unique_nodes.sort(key=lambda x: (0 if id(x) in res_ids else 1, x["latency_ms"]))
    residential.sort(key=lambda x: x["latency_ms"])
    non_residential.sort(key=lambda x: x["latency_ms"])
    # ★ 链式复测双跳失败的家宽 → 降级普通区 (v2rayN 链式场景不可靠)
    #    保留在总订阅/国家订阅里 (直连场景仍可用), 只是退出家宽专区

    # 重建 outbound (测活阶段的 outbound 已验证可用); 剥离测试专用字段 (detour 等绝不入订阅)
    # P2 安全分级: 剔除明文/弱加密协议；普通/机场严格剔除不信任 TLS，稀缺家宽若已过端到端防 MITM 校验则保留并标 ⚠TLS 后排
    filtered_nodes = []
    weak_dropped = 0
    insecure_tls_dropped = 0
    res_insecure_tls_kept = 0
    for n in unique_nodes:
        parsed = parse_node_uri(n["raw"])
        ob = parsed[0] if parsed else (dict(n["outbound"]) if isinstance(n.get("outbound"), dict) else None)
        if ob:
            ob.pop("detour", None)
            ob.pop("dialer_proxy", None)
            n["outbound"] = ob
            sec_ok, insecure_tls, sec_reason = assess_node_security(ob, n.get("proto", ""))
            if not sec_ok:
                weak_dropped += 1
                continue
            if insecure_tls:
                if id(n) in res_ids and not n.get("mitm_risk"):
                    res_insecure_tls_kept += 1
                else:
                    insecure_tls_dropped += 1
                    continue
            n["insecure_tls"] = insecure_tls
            if sec_reason:
                n["security_note"] = sec_reason
        else:
            n["outbound"] = None
        filtered_nodes.append(n)
    if weak_dropped or insecure_tls_dropped or res_insecure_tls_kept:
        print(f"[*] 安全策略剔除: 弱加密/明文 {weak_dropped} 个 | 普通/机场不信任 TLS {insecure_tls_dropped} 个 | 家宽保留 ⚠TLS(已过端到端防MITM) {res_insecure_tls_kept} 个")
    unique_nodes = filtered_nodes
    unique_set = {id(n) for n in unique_nodes}
    residential = [n for n in residential if id(n) in unique_set]
    res_ids = {id(n) for n in residential}
    non_residential = [n for n in unique_nodes if id(n) not in res_ids]

    # 严格中位延迟硬过滤 (普通/机场 ≤ MAX_LATENCY_MS，家宽 ≤ RES_MAX_LATENCY_MS)
    def _lat_val(node):
        v = node.get("latency_ms")
        return int(v) if v is not None else 99999
    res_before_lat, non_before_lat = len(residential), len(non_residential)
    residential = [n for n in residential if 0 <= _lat_val(n) <= RES_MAX_LATENCY_MS]
    non_residential = [n for n in non_residential if 0 <= _lat_val(n) <= MAX_LATENCY_MS]
    lat_dropped_res = res_before_lat - len(residential)
    lat_dropped_non = non_before_lat - len(non_residential)
    if lat_dropped_res or lat_dropped_non:
        print(f"[*] 延迟硬过滤剔除: 普通/机场(>{MAX_LATENCY_MS}ms) {lat_dropped_non} 个 | 家宽(>{RES_MAX_LATENCY_MS}ms) {lat_dropped_res} 个")
    unique_nodes = residential + non_residential

    # 回填 stage-B speed_bps 作为基准 speed_mbps (修复 compute_node_score 忽略 speed_bps 的旧缺陷)
    for n in unique_nodes:
        bps = float(n.get("speed_bps") or 0.0)
        if bps > 0 and not n.get("speed_mbps"):
            n["speed_mbps"] = round(bps * 8.0 / 1_000_000.0, 2)

    # 统一全量实测速 (若分片阶段已完成测速则直接跳过，仅补测未测节点)
    need_spd_res = [n for n in residential if not n.get("speed_probed") and not n.get("speed_probe_failed")]
    need_spd_non = [n for n in non_residential if not n.get("speed_probed") and not n.get("speed_probe_failed")]
    if need_spd_res or need_spd_non:
        speed_deadline_ts = _budget_deadline(SPEED_PROBE_BUDGET_SEC)
        probe_top_nodes_speed(need_spd_res, need_spd_non, deadline_ts=speed_deadline_ts)

    # 严格真实吞吐硬门槛 (普通/机场 ≥ MIN_SPEED_MBPS，家宽 ≥ RES_MIN_SPEED_MBPS)
    def _pass_speed(node, min_mbps: float) -> bool:
        if node.get("speed_probe_failed") or node.get("speed_stalled"):
            return False
        return float(node.get("speed_mbps") or 0.0) >= min_mbps
    res_before_spd, non_before_spd = len(residential), len(non_residential)
    residential = [n for n in residential if _pass_speed(n, RES_MIN_SPEED_MBPS)]
    non_residential = [n for n in non_residential if _pass_speed(n, MIN_SPEED_MBPS)]
    spd_dropped_res = res_before_spd - len(residential)
    spd_dropped_non = non_before_spd - len(non_residential)
    print(f"[*] 吞吐硬门槛: 普通/机场(≥{MIN_SPEED_MBPS:g}Mbps) {len(non_residential)}/{non_before_spd} (剔除 {spd_dropped_non}) | 家宽(≥{RES_MIN_SPEED_MBPS:g}Mbps) {len(residential)}/{res_before_spd} (剔除 {spd_dropped_res})")
    FUNNEL_STATS["res_before_speed"] = res_before_spd
    FUNNEL_STATS["res_dropped_speed"] = spd_dropped_res
    FUNNEL_STATS["ippure_unchecked_dc"] = sum(
        1 for n in non_residential if not n.get("ippure_checked") and n.get("net_type") == "datacenter"
    )
    unique_nodes = residential + non_residential

    # IPPure 第二段: 对全部通过测速且尚未在分片尝试复核的高速节点执行主权威复核 (最多 3 次重试，默认不限时)
    ippure_stage2_targets = [n for n in non_residential if not n.get("ippure_checked") and not n.get("ippure_attempted")]
    if ippure_stage2_targets:
        probe_nodes_ippure(
            ippure_stage2_targets,
            label="IPPure 二段(高速终筛)",
            deadline_ts=_budget_deadline(IPPURE_BUDGET_SEC),
        )
        res_set_cur = {id(n) for n in residential}
        new_non = []
        added_cnt = 0
        for n in non_residential:
            if (
                id(n) not in res_set_cur
                and n.get("net_type") in ("residential", "mobile")
                and n.get("confidence", 0) >= 60
            ):
                residential.append(n)
                res_set_cur.add(id(n))
                added_cnt += 1
            else:
                new_non.append(n)
        non_residential = new_non
        unique_nodes = residential + non_residential
        if added_cnt:
            print(f"[+] IPPure 二段从高速池晋升真家宽: +{added_cnt} (当前家宽候选 {len(residential)})")

    # 仅对 IPPure 重试 3 次仍未拿到风险分的节点，回退 Scamalytics 补查 (绝不覆盖 IPPure 评分)
    fallback_scam_ips = sorted({
        n["exit_ip"] for n in unique_nodes
        if n.get("exit_ip") and int(n.get("fraud_score") if n.get("fraud_score") is not None else -1) < 0
    })
    if fallback_scam_ips:
        print(f"[*] Scamalytics 兜底补查 (仅 IPPure 缺失风险分): {len(fallback_scam_ips)} 个唯一出口 IP ...")
        scam_fallback = {}
        with ThreadPoolExecutor(max_workers=6) as ex:
            for ip, score in ex.map(lambda ip: (ip, scamalytics_fraud_score(ip)), fallback_scam_ips):
                if score >= 0:
                    scam_fallback[ip] = score
        if scam_fallback:
            for n in unique_nodes:
                if int(n.get("fraud_score") if n.get("fraud_score") is not None else -1) < 0 and n.get("exit_ip") in scam_fallback:
                    n["fraud_score"] = scam_fallback[n["exit_ip"]]
                    n["scamalytics_score"] = scam_fallback[n["exit_ip"]]
        print(f"[+] Scamalytics 兜底完成: {len(scam_fallback)}/{len(fallback_scam_ips)}")
        _save_ip_cache()

    before_final_fraud = len(unique_nodes)
    residential = [n for n in residential if not (0 <= n.get("fraud_score", -1) >= RES_MAX_FRAUD_SCORE)]
    non_residential = [n for n in non_residential if not (0 <= n.get("fraud_score", -1) >= MAX_FRAUD_SCORE)]
    unique_nodes = residential + non_residential
    if len(unique_nodes) < before_final_fraud:
        print(f"[*] 终筛高危节点剔除 (普通/机场≥{MAX_FRAUD_SCORE}, 家宽≥{RES_MAX_FRAUD_SCORE}): {before_final_fraud - len(unique_nodes)} 个")

    # P2 多维综合评分 + 排序 (可信 TLS 与低风控优先，家宽内原生优先于广播，其后按真实吞吐降序、中位延迟升序)
    res_ids = {id(n) for n in residential}
    for n in unique_nodes:
        n["quality_score"] = compute_node_score(n, is_residential=(id(n) in res_ids))
    sort_key_non = lambda x: (
        1 if x.get("insecure_tls") else 0,
        1 if (0 <= x.get("fraud_score", -1) >= MAX_FRAUD_SCORE) else 0,
        -float(x.get("speed_mbps") or 0.0),
        _lat_val(x),
        -x["quality_score"],
    )
    sort_key_res = lambda x: (
        1 if x.get("insecure_tls") else 0,
        1 if (0 <= x.get("fraud_score", -1) >= MAX_FRAUD_SCORE) else 0,
        0 if x.get("is_native") is True else (1 if x.get("is_native") is None else 2),
        -float(x.get("speed_mbps") or 0.0),
        _lat_val(x),
        -x["quality_score"],
    )
    residential.sort(key=sort_key_res)
    # 测速排序后再对家宽按 exit_ip 择优去重，防同 IP 刷屏且不浪费多入口候选
    res_dedup = []
    res_seen_ip = set()
    for n in residential:
        eip = n.get("exit_ip")
        if eip:
            if eip in res_seen_ip:
                continue
            res_seen_ip.add(eip)
        res_dedup.append(n)
    if len(res_dedup) < len(residential):
        print(f"[*] 家宽测后择优去重(按出口IP): {len(residential)} → {len(res_dedup)}")
    FUNNEL_STATS["res_before_ip_dedup"] = len(residential)
    FUNNEL_STATS["res_after_ip_dedup"] = len(res_dedup)
    residential = res_dedup

    # P1 对精选家宽节点执行 AI 解锁探测 (OpenAI GPT⁺/GPT · Gemini · Claude)
    probe_residential_ai_unlock(residential)

    # AI 探测完成后重算家宽评分并保持最终排序一致
    for n in residential:
        n["quality_score"] = compute_node_score(n, is_residential=True)
    unique_nodes = residential + non_residential
    unique_nodes.sort(key=sort_key_non)
    residential.sort(key=sort_key_res)
    non_residential.sort(key=sort_key_non)

    return unique_nodes, residential, non_residential


_WEAK_SS_CIPHERS = {
    "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "chacha20",
    "salsa20", "none", "plain", "table",
}
_GEMINI_REGION_RE = re.compile(r'\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"')
_GEMINI_BLOCKED_REGIONS = {"CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR"}


def assess_node_security(outbound: dict, proto: str) -> tuple[bool, bool, str]:
    """评估节点传输安全策略 (借鉴 node-quality security.go):
    返回 (is_allowed, is_insecure_tls, reason)
    """
    if not isinstance(outbound, dict):
        return False, False, "empty outbound"
    kind = (outbound.get("type") or proto or "").lower()
    tls_cfg = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
    insecure_tls = bool(tls_cfg.get("insecure"))

    if kind == "shadowsocks":
        method = str(outbound.get("method") or "").lower().strip()
        if method in _WEAK_SS_CIPHERS or method.startswith("camellia-"):
            return False, insecure_tls, f"weak ss cipher: {method}"
    elif kind == "vmess":
        if int(outbound.get("alter_id") or 0) > 0:
            return False, insecure_tls, "vmess legacy alterId > 0"
        sec = str(outbound.get("security") or "auto").lower().strip()
        if sec == "none" and not tls_cfg.get("enabled"):
            return False, insecure_tls, "vmess plaintext without TLS"
    elif kind == "vless":
        if not tls_cfg.get("enabled"):
            return False, insecure_tls, "vless plaintext without TLS"
    return True, insecure_tls, ("insecure TLS" if insecure_tls else "")


def compute_node_score(node: dict, is_residential: bool = False) -> float:
    """多维综合质量评分: 越高越靠前"""
    score = 300.0 if is_residential else 0.0
    lat = max(0, int(node.get("latency_ms") or 0))
    score += max(0.0, 200.0 - lat * 0.2)
    speed_mbps = float(node.get("speed_mbps") or 0.0)
    if speed_mbps > 0:
        score += min(400.0, speed_mbps * 5.0)
    ai_tags = node.get("ai_tags") or []
    score += len(ai_tags) * 40.0
    if node.get("udp_ok"):
        score += 20.0
    if node.get("is_native") is True:
        score += 25.0
    if node.get("insecure_tls"):
        score -= 150.0
    fraud = int(node.get("fraud_score") if node.get("fraud_score") is not None else -1)
    if fraud >= 40:
        score -= fraud * 1.5
    if node.get("speed_stalled"):
        score -= 250.0
    return round(score, 2)


def probe_top_nodes_speed(residential_nodes: list, non_residential_nodes: list, deadline_ts: float = None):
    """对全部通过硬过滤的候选节点做统一高上限真实吞吐测速 (30MB / 3.5s / 低并发，无 Top N 截断)"""
    candidates = []
    seen = set()
    # 测速优先级: 家宽 → 机场 → 其他普通节点，防止极端预算截断误砍机场专线
    airport_first = [n for n in non_residential_nodes if n.get("is_airport")]
    other_non = [n for n in non_residential_nodes if not n.get("is_airport")]
    for n in residential_nodes + airport_first + other_non:
        if not n.get("outbound") or n.get("speed_probed") or n.get("speed_probe_failed"):
            continue
        k = id(n)
        if k not in seen:
            seen.add(k)
            candidates.append(n)
        if SPEED_PROBE_TOP_N > 0 and len(candidates) >= SPEED_PROBE_TOP_N:
            break
    if not candidates:
        return
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return
    probe_urls = [
        f"https://speed.cloudflare.com/__down?bytes={SPEED_PROBE_BYTES}",
        "https://cachefly.cachefly.net/10mb.test",
    ]
    res_id_set = {id(n) for n in residential_nodes}
    print(f"[*] 全量节点统一实测速 (≤{SPEED_PROBE_BYTES // 1_000_000}MB / {SPEED_PROBE_TIMEOUT:.1f}s, 家宽 {RES_SPEED_PROBE_TIMEOUT:.1f}s 多源重试 / 并发={SPEED_PROBE_WORKERS}): {len(candidates)} 个 ...")
    batch_size = min(16, len(candidates))
    budget_hit = False
    for i in range(0, len(candidates), batch_size):
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            print(f"[!] 实测速时间预算已到 ({i}/{len(candidates)})，其余未测节点按未达标剔除")
            for rest_node in candidates[i:]:
                rest_node["speed_probe_failed"] = True
            break
        batch = candidates[i:i + batch_size]
        ports = [_alloc_socks_port() for _ in batch]
        cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(batch, ports)])
        if not cfg.get("listeners"):
            for node in batch:
                node["speed_probe_failed"] = True
            continue
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = tempfile.mkdtemp(prefix="mh_spd_", dir=RUNTIME_DIR)
        cfg_path = os.path.join(home_dir, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("spd_no_port", f"[!] 实测速批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                for node in batch:
                    node["speed_probe_failed"] = True
                continue
            ready_set = set(ready_ports)

            def _speed_one(pair):
                node, sport = pair
                is_res_cand = (id(node) in res_id_set)
                win_sec = RES_SPEED_PROBE_TIMEOUT if is_res_cand else SPEED_PROBE_TIMEOUT
                conn_sec = 6.0 if is_res_cand else 4.0
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                best_bytes = 0
                best_dt = 0.0
                best_mbps = 0.0
                for url in probe_urls:
                    t_transfer = None
                    cur_bytes = 0
                    try:
                        with sess.get(url, proxies=proxies, timeout=(conn_sec, win_sec), stream=True) as r:
                            if r.status_code != 200:
                                continue
                            t_transfer = time.time()
                            for chunk in r.iter_content(chunk_size=65536):
                                if chunk:
                                    cur_bytes += len(chunk)
                                if cur_bytes >= SPEED_PROBE_BYTES or (time.time() - t_transfer) >= win_sec:
                                    break
                    except Exception:
                        pass
                    if cur_bytes > 0 and t_transfer is not None:
                        cur_dt = max(0.05, time.time() - t_transfer)
                        cur_mbps = (cur_bytes * 8.0) / (cur_dt * 1_000_000.0)
                        if cur_mbps > best_mbps:
                            best_bytes, best_dt, best_mbps = cur_bytes, cur_dt, cur_mbps
                        # 普通节点拿到有效结果即止; 家宽候选若低于门槛则继续试备用测速源取最高值
                        if (not is_res_cand) or cur_mbps >= RES_MIN_SPEED_MBPS:
                            break
                if best_bytes > 0 and best_dt > 0:
                    node["speed_mbps"] = round(best_mbps, 2)
                    node["speed_probed"] = True
                    node["speed_probe_failed"] = False
                    if (best_bytes / best_dt) < SPEED_MIN_BYTES_PER_S and not is_res_cand:
                        node["speed_stalled"] = True
                else:
                    node["speed_probe_failed"] = True

            pairs = [(n, p) for n, p in zip(batch, ports) if p in ready_set]
            for n, p in zip(batch, ports):
                if p not in ready_set:
                    n["speed_probe_failed"] = True
            with ThreadPoolExecutor(max_workers=min(SPEED_PROBE_WORKERS, len(pairs))) as ex:
                list(ex.map(_speed_one, pairs))
        except Exception:
            for node in batch:
                if not node.get("speed_probed"):
                    node["speed_probe_failed"] = True
        finally:
            _stop_mihomo(proc, home_dir)
    measured = [n for n in candidates if n.get("speed_probed") and n.get("speed_mbps")]
    if measured:
        avg_mbps = sum(n["speed_mbps"] for n in measured) / len(measured)
        max_mbps = max(n["speed_mbps"] for n in measured)
        tag = " (预算截断)" if budget_hit else ""
        print(f"[+] 全量实测速完成{tag}: {len(measured)}/{len(candidates)} 有效测速 (均值 {avg_mbps:.1f} Mbps / 峰值 {max_mbps:.1f} Mbps)")


def apply_ippure_info(nodes: list, info: dict, expected_ip: str = "") -> bool:
    """将 my.ippure.com/v1/info 作为家宽判定(isResidential)与风险分(fraudScore)主权威源回填；
    返回是否新晋升为真家宽（仅保留硬编码 CDN 段防护，GeoLite2 与 Scamalytics 作为失败兜底）。
    若双栈/分流导致 info['ip'] 与 expected_ip 不一致，仅回填首节点避免污染同组其他节点。"""
    if not isinstance(info, dict):
        return False
    has_res = isinstance(info.get("isResidential"), bool)
    has_bc = isinstance(info.get("isBroadcast"), bool)
    fscore_raw = info.get("fraudScore")
    has_fs = isinstance(fscore_raw, (int, float)) and not isinstance(fscore_raw, bool)
    is_res_val = info.get("isResidential") if has_res else None
    is_bc_val = info.get("isBroadcast") if has_bc else None
    fscore_val = int(fscore_raw) if has_fs and 0 <= int(fscore_raw) <= 100 else -1

    rescued_any = False
    cc_val = str(info.get("countryCode") or "").strip().upper()
    asn_raw = info.get("asn")
    asn_val = int(asn_raw) if isinstance(asn_raw, int) and not isinstance(asn_raw, bool) else None
    org_val = str(info.get("asOrganization") or "").strip()[:120]
    ip_val = str(info.get("ip") or "").strip()
    targets = nodes
    if expected_ip and ip_val and ip_val != expected_ip and len(nodes) > 1:
        targets = nodes[:1]
    for n in targets:
        n["ippure_checked"] = True
        if ip_val and not n.get("exit_ip"):
            n["exit_ip"] = ip_val
        if cc_val and len(cc_val) == 2 and cc_val.isalpha():
            n["country"] = cc_val
        if asn_val is not None:
            n["asn"] = asn_val
        if org_val:
            n["org"] = org_val
        if has_res:
            n["ippure_is_residential"] = is_res_val
        if has_bc:
            n["ippure_is_broadcast"] = is_bc_val
            n["is_native"] = not is_bc_val
        if fscore_val >= 0:
            n["ippure_fraud_score"] = fscore_val
            # 主 fraud_score 始终以 IPPure 为准
            n["fraud_score"] = fscore_val
        # 主权威判定: IPPure isResidential 决定是否家宽（仅跳过硬编码 CDN/Anycast 段）
        if is_res_val is True and n.get("net_type") != "cdn":
            if n.get("net_type") not in ("residential", "mobile"):
                rescued_any = True
            n["net_type"] = "residential"
            n["confidence"] = max(int(n.get("confidence") or 0), 90)
        elif is_res_val is False and n.get("net_type") in ("residential", "mobile", "unknown"):
            n["net_type"] = "datacenter"
            n["confidence"] = 85
    return rescued_any


def probe_nodes_ippure(nodes: list, label: str = "IPPure", deadline_ts: float = None) -> int:
    """经节点自身 SOCKS5 代理调用 my.ippure.com/v1/info (按 exit_ip 去重, fail-open)"""
    if not FREESUB_ENABLE_IPPURE or not nodes:
        return 0
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return 0

    groups = {}
    representatives = []
    seen_ids = set()
    for n in nodes:
        if not n.get("outbound") or n.get("ippure_checked") or id(n) in seen_ids:
            continue
        seen_ids.add(id(n))
        eip = n.get("exit_ip")
        key = f"ip:{eip}" if eip else f"id:{id(n)}"
        if key not in groups:
            groups[key] = [n]
            representatives.append((key, n))
        else:
            groups[key].append(n)
    if not representatives:
        return 0

    print(f"[*] {label} 复核 (my.ippure.com/v1/info): {len(representatives)} 个唯一出口 IP (映射 {len(seen_ids)} 节点) ...")
    batch_size = min(16, len(representatives))
    checked_ok = 0
    rescued_cnt = 0
    native_cnt = 0
    broadcast_cnt = 0
    budget_hit = False

    for i in range(0, len(representatives), batch_size):
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            print(f"[!] {label} 时间预算已到 ({i}/{len(representatives)})，其余保持原判定")
            break
        batch = representatives[i:i + batch_size]
        ports = [_alloc_socks_port() for _ in batch]
        cfg = build_batch_test_config([(n["outbound"], p) for (_, n), p in zip(batch, ports)])
        if not cfg.get("listeners"):
            continue
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        active_set = set(active_ports)
        home_dir = tempfile.mkdtemp(prefix="mh_ipp_", dir=RUNTIME_DIR)
        cfg_path = os.path.join(home_dir, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("probe_no_port", f"[!] 探测批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                continue
            ready_set = set(ready_ports)

            def _fetch_one(item):
                key, _rep, sport = item
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                for attempt in range(IPPURE_MAX_ATTEMPTS):
                    timeout = IPPURE_TIMEOUT + attempt * 1.0
                    try:
                        r = sess.get(IPPURE_INFO_URL, proxies=proxies, timeout=timeout, verify=True)
                        if r.status_code == 200:
                            j = r.json()
                            if isinstance(j, dict) and ("isResidential" in j or "isBroadcast" in j):
                                return key, j
                    except Exception:
                        pass
                    if attempt + 1 < IPPURE_MAX_ATTEMPTS:
                        time.sleep(0.4)
                return key, None

            items = [(k, n, p) for (k, n), p in zip(batch, ports) if p in ready_set]
            with ThreadPoolExecutor(max_workers=min(IPPURE_WORKERS, len(items))) as ex:
                for key, info in ex.map(_fetch_one, items):
                    if not info:
                        continue
                    checked_ok += 1
                    if info.get("isBroadcast") is False:
                        native_cnt += 1
                    elif info.get("isBroadcast") is True:
                        broadcast_cnt += 1
                    expected_ip = key[3:] if key.startswith("ip:") else ""
                    prev_res_ids = {id(m) for m in groups[key] if m.get("net_type") == "residential"}
                    if apply_ippure_info(groups[key], info, expected_ip=expected_ip):
                        rescued_cnt += sum(
                            1 for m in groups[key]
                            if id(m) not in prev_res_ids
                            and m.get("net_type") == "residential"
                            and m.get("ippure_is_residential") is True
                        )
        except Exception:
            pass
        finally:
            _stop_mihomo(proc, home_dir)

    tag = " (预算截断)" if budget_hit else ""
    print(f"[+] {label} 完成{tag}: 命中 {checked_ok}/{len(representatives)} | 原生 {native_cnt} / 广播 {broadcast_cnt} | 新识别家宽 {rescued_cnt}")
    return rescued_cnt


def probe_residential_ai_unlock(residential_nodes: list):
    """对全部家宽节点分批探测 ChatGPT (Web+App -> GPT⁺/GPT) / Gemini / Claude 可达性"""
    all_targets = [n for n in residential_nodes if n.get("outbound")]
    if not all_targets:
        return
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return
    print(f"[*] 精选家宽 AI 解锁探测 (ChatGPT / Gemini / Claude): {len(all_targets)} 个节点 ...")
    for b_idx in range(0, len(all_targets), 16):
        targets = all_targets[b_idx:b_idx + 16]
        ports = [_alloc_socks_port() for _ in targets]
        cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(targets, ports)])
        if not cfg.get("listeners"):
            continue
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = tempfile.mkdtemp(prefix="mh_ai_", dir=RUNTIME_DIR)
        cfg_path = os.path.join(home_dir, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("probe_no_port", f"[!] 探测批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                continue
            ready_set = set(ready_ports)

            def _check_one(pair):
                node, sport = pair
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                tags = []
                # 1) OpenAI Web + Mobile App 双检测 (参考 subs-check-pro/check/platform/openai.go)
                cookies_ok = False
                client_ok = False
                try:
                    r = sess.get("https://api.openai.com/compliance/cookie_requirements", proxies=proxies, timeout=5)
                    if r.status_code < 500 and "unsupported_country" not in (r.text or "").lower():
                        cookies_ok = True
                except Exception:
                    pass
                try:
                    r = sess.get(
                        "https://ios.chat.openai.com",
                        proxies=proxies,
                        timeout=5,
                        headers={
                            "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0",
                            "X-Requested-With": "com.openai.chatgpt",
                            "Accept": "application/json",
                        },
                    )
                    low = (r.text or "").lower()
                    if r.status_code < 500 and "unsupported_country" not in low and "vpn" not in low:
                        client_ok = True
                except Exception:
                    pass
                if cookies_ok and client_ok:
                    tags.append("GPT⁺")
                elif cookies_ok or client_ok:
                    tags.append("GPT")

                # 2) Gemini 检测 (参考 subs-check-pro/check/platform/gemini.go)
                try:
                    r = sess.get("https://gemini.google.com/", proxies=proxies, timeout=5, allow_redirects=True)
                    sorry_hit = "/sorry/" in (r.url or "") or any("/sorry/" in (h.url or "") for h in (r.history or []))
                    if not sorry_hit and r.status_code == 200:
                        m = _GEMINI_REGION_RE.search(r.text or "")
                        if m and m.group(1) not in _GEMINI_BLOCKED_REGIONS:
                            tags.append("Gemini")
                except Exception:
                    pass

                # 3) Claude 检测
                try:
                    r = sess.get("https://claude.ai/", proxies=proxies, timeout=5, allow_redirects=False)
                    cf_mitigated = (r.headers.get("cf-mitigated") or "").lower()
                    if r.status_code in (200, 301, 302, 307, 308) and "challenge" not in cf_mitigated:
                        tags.append("Claude")
                except Exception:
                    pass
                node["ai_tags"] = tags

            pairs = [(n, p) for n, p in zip(targets, ports) if p in ready_set]
            with ThreadPoolExecutor(max_workers=min(8, len(pairs))) as ex:
                list(ex.map(_check_one, pairs))
        except Exception:
            pass
        finally:
            _stop_mihomo(proc, home_dir)
    unlocked = sum(1 for n in all_targets if n.get("ai_tags"))
    print(f"[+] AI 解锁探测完成: {unlocked}/{len(all_targets)} 个家宽支持 GPT/Gemini/Claude")


def make_node_name(item, idx, force_residential=False, force_airport=False):
    cc = item["country"]
    flag = get_country_flag(cc)
    cname = COUNTRY_NAMES.get(cc, cc)
    is_res = item["net_type"] in ("residential", "mobile") and (item["confidence"] >= 60 or force_residential)
    is_air = bool(item.get("is_airport") or force_airport)
    tags = []
    if is_res:
        base_tag = "家宽" if item["net_type"] == "residential" else "移动家宽"
        if item.get("is_native") is True:
            base_tag = f"{base_tag}·原生"
        elif item.get("is_native") is False:
            base_tag = f"{base_tag}·广播"
        ai_tags = item.get("ai_tags") or []
        tags.append(f"{base_tag}·{'+'.join(ai_tags)}" if ai_tags else base_tag)
    if is_air:
        tags.append("机场")
    tag = f" ({'·'.join(tags)})" if tags else ""
    # IPPure 风控分: 40..MAX_FRAUD_SCORE-1 标 R分数, >= MAX_FRAUD_SCORE 标 ⚠R, 低危不标 (保持简洁)
    fraud = item.get("fraud_score", -1)
    risk_tag = f" R{fraud}" if 40 <= fraud < MAX_FRAUD_SCORE else (" ⚠R" if fraud >= MAX_FRAUD_SCORE else "")
    speed_mbps = float(item.get("speed_mbps") or 0.0)
    spd_tag = f" ⚡{speed_mbps:.1f}M" if speed_mbps >= 1.0 else ""
    tls_tag = " ⚠TLS" if item.get("insecure_tls") else ""
    return f"{flag} {cname} {idx:02d}{tag}{spd_tag}{risk_tag}{tls_tag}"


def export_all(unique_nodes, residential, non_residential):
    ensure_directories()

    skipped = []

    def build_group(nodes_list, force_res=False, force_air=False, include_openvpn=False):
        links, proxies = [], []
        for idx, item in enumerate(nodes_list, start=1):
            name = make_node_name(item, idx, force_res, force_air)
            ob = item.get("outbound")
            if not ob:
                continue
            if not include_openvpn and ob.get("type") == "openvpn":
                continue
            # 单节点转换失败必须隔离
            try:
                lk = outbound_to_v2ray_link(ob, name)
                if lk:
                    links.append(lk)
                cp = outbound_to_clash(ob, name)
                if cp:
                    proxies.append(cp)
            except Exception as e:
                skipped.append(f"{item.get('proto')}/{ob.get('type')}: {type(e).__name__}: {e}")
        return links, proxies

    # 1) 全量 (常规协议，兼容普通 Clash 与 Base64 客户端)
    all_links, all_proxies = build_group(unique_nodes, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "v2ray.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(all_links).encode()).decode())
    export_clash_yaml(all_proxies, os.path.join(OUTPUT_DIR, "clash.yaml"), concord=False)
    export_clash_yaml(all_proxies, os.path.join(OUTPUT_DIR, "concord.yaml"), concord=True)

    # 2) 家宽总订阅 (Base64 TXT 不支持 dialer-proxy；YAML 全量走下方 Top 100 链式前置输出)
    res_links, res_proxies = build_group(residential, force_res=True, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "residential.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(res_links).encode()).decode())

    # 2.2) 机场总订阅 (独立提取，总合计仍保留在上方 v2ray.txt / clash.yaml / concord.yaml 中)
    airport_nodes = [
        n for n in unique_nodes
        if n.get("is_airport") and (n.get("outbound") or {}).get("type") != "openvpn"
    ]
    air_links, air_proxies = build_group(airport_nodes, force_air=True, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "airport.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(air_links).encode()).decode())
    if air_proxies:
        export_clash_yaml(air_proxies, os.path.join(OUTPUT_DIR, "airport-clash.yaml"), concord=False)
        export_clash_yaml(air_proxies, os.path.join(OUTPUT_DIR, "airport-concord.yaml"), concord=True)
    else:
        for fn in ("airport-clash.yaml", "airport-concord.yaml"):
            p = os.path.join(OUTPUT_DIR, fn)
            if os.path.exists(p):
                os.remove(p)

    # 2.5) 链式家宽订阅 (精选 Top 100 高质量普通节点做前置，全部家宽落地统一挂 dialer-proxy: 前置)
    front_candidates = _select_top_front_candidates(non_residential, limit=CHAIN_FRONT_TOP_N)
    front_proxies = []
    udp_front_names = []
    for idx, item in enumerate(front_candidates, start=1):
        ob = item.get("outbound")
        if not ob:
            continue
        fname = f"前置 | {make_node_name(item, idx, False)}"
        try:
            cp = outbound_to_clash(ob, fname)
            if cp:
                front_proxies.append(cp)
                if item.get("udp_ok") and not item.get("is_warp"):
                    udp_front_names.append(fname)
        except Exception as e:
            skipped.append(f"front/{ob.get('type')}: {type(e).__name__}: {e}")

    landing_proxies = []
    alive_vg_keys = []
    for idx, item in enumerate(residential, start=1):
        ob = dict(item.get("outbound") or {})
        if not ob:
            continue
        if ob.get("type") == "openvpn":
            if ob.get("proto") == "udp":
                if not udp_front_names:
                    continue
                ob["dialer_proxy"] = "前置-UDP专线"
            elif front_proxies:
                ob["dialer_proxy"] = "前置"
            alive_vg_keys.append(f"{ob.get('server')}:{ob.get('server_port')}:{ob.get('proto')}")
        elif front_proxies:
            # 常规协议家宽落地统一挂前置链式代理（前置默认选中自动优选/智能选择，并保留 DIRECT 可随时切直连）
            ob["dialer_proxy"] = "前置"
        lname = make_node_name(item, idx, force_residential=True)
        try:
            cp = outbound_to_clash(ob, lname)
            if cp:
                landing_proxies.append(cp)
        except Exception as e:
            skipped.append(f"landing/{ob.get('type')}: {type(e).__name__}: {e}")

    if alive_vg_keys:
        try:
            vgs.update_vpngate_state(VPNGATE_STATE_PATH, alive_vg_keys)
        except Exception as e:
            print(f"[!] 更新 vpngate_state.json 失败: {e}")

    for res_fname, is_concord in (
        ("residential-clash.yaml", False),
        ("residential-mihomo.yaml", False),
        ("residential-concord.yaml", True),
    ):
        res_path = os.path.join(OUTPUT_DIR, res_fname)
        if landing_proxies:
            export_residential_mihomo_yaml(
                front_proxies, landing_proxies, res_path, udp_front_names=udp_front_names, concord=is_concord
            )
        elif os.path.exists(res_path):
            os.remove(res_path)

    # 3) 按国家 - 普通区
    shutil.rmtree(COUNTRY_DIR, ignore_errors=True)
    os.makedirs(COUNTRY_DIR, exist_ok=True)
    by_cc = {}
    for n in non_residential:
        by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in by_cc.items():
        l, p = build_group(lst, include_openvpn=False)
        with open(os.path.join(COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(COUNTRY_DIR, f"clash-{cc}.yaml"))

    # 4) 按国家 - 家宽区 (常规协议; VPN Gate OpenVPN 已收录于 residential-mihomo.yaml)
    shutil.rmtree(RESIDENTIAL_COUNTRY_DIR, ignore_errors=True)
    os.makedirs(RESIDENTIAL_COUNTRY_DIR, exist_ok=True)
    res_by_cc = {}
    for n in residential:
        if (n.get("outbound") or {}).get("type") == "openvpn":
            continue
        res_by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in res_by_cc.items():
        l, p = build_group(lst, force_res=True, include_openvpn=False)
        with open(os.path.join(RESIDENTIAL_COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(RESIDENTIAL_COUNTRY_DIR, f"clash-{cc}.yaml"))

    # 5) 按国家 - 机场区 (独立提取，总合计仍保留在上方全量与普通区中)
    shutil.rmtree(AIRPORT_COUNTRY_DIR, ignore_errors=True)
    os.makedirs(AIRPORT_COUNTRY_DIR, exist_ok=True)
    air_by_cc = {}
    for n in airport_nodes:
        air_by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in air_by_cc.items():
        l, p = build_group(lst, force_air=True, include_openvpn=False)
        with open(os.path.join(AIRPORT_COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(AIRPORT_COUNTRY_DIR, f"clash-{cc}.yaml"))

    if skipped:
        uniq_skip = sorted(set(skipped))
        print(f"[!] 导出跳过 {len(skipped)} 个节点 (转换失败已隔离): {len(uniq_skip)} 类原因")
        for s in uniq_skip[:5]:
            print(f"    - {s}")

    print(f"[*] 导出完毕: 全量 {len(all_links)} | 常规家宽 {len(res_links)} | 机场 {len(air_links)} | Mihomo家宽落地 {len(landing_proxies)} (前置 {len(front_proxies)})")
    return len(all_links), len(landing_proxies), len(air_links)


_REGION_DEFS = [
    ("香港", "🇭🇰", "HongKong.svg", re.compile(r"🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong", re.I)),
    ("日本", "🇯🇵", "Japan.svg", re.compile(r"🇯🇵|日本|东京|大阪|(?<![A-Za-z])JPN?(?![A-Za-z])|japan", re.I)),
    ("美国", "🇺🇸", "America.svg", re.compile(r"🇺🇸|美国|纽约|洛杉矶|(?<![A-Za-z])USA?(?![A-Za-z])|united\s*states|america", re.I)),
    ("新加坡", "🇸🇬", "Singapore.svg", re.compile(r"🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore", re.I)),
    ("台湾", "🇹🇼", "Taiwan.svg", re.compile(r"🇹🇼|台湾|台北|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan", re.I)),
]
_HOME_REGION_RE = re.compile(r"家宽|住宅|原生\s*IP|家庭宽带|\bISP\b|\bRES\b|residential", re.I)


def _group_names_by_region(names: list) -> tuple:
    """按 MyClash 规则把节点名归类到香港/日本/美国/新加坡/台湾/家宽节点/其他节点"""
    buckets = {r[0]: [] for r in _REGION_DEFS}
    home_names = []
    other_names = []
    for n in names:
        matched_region = False
        for rname, _, _, rx in _REGION_DEFS:
            if rx.search(n):
                buckets[rname].append(n)
                matched_region = True
        if _HOME_REGION_RE.search(n):
            home_names.append(n)
        if not matched_region:
            other_names.append(n)
    return buckets, home_names, other_names


CHAIN_FRONT_TOP_N = 100   # 链式家宽前置精选高质量普通节点上限 (防手机测速耗电/卡顿)


def _select_top_front_candidates(non_residential: list, limit: int = CHAIN_FRONT_TOP_N) -> list:
    """从非家宽普通节点中按可信 TLS、非 WARP、低风控、高吞吐、低延迟精选 Top N 前置节点。"""
    eligible = [
        n for n in non_residential
        if n.get("outbound")
        and n["outbound"].get("type") != "openvpn"
        and not n.get("mitm_risk")
        and not n.get("is_stalled")
        and n.get("net_type") not in ("residential", "mobile")
    ]
    def _rank_key(n: dict):
        fs = n.get("fraud_score")
        fs_val = fs if isinstance(fs, int) and fs >= 0 else 999
        spd = float(n.get("speed_mbps") or 0.0)
        lat = n.get("latency_ms")
        lat_val = int(lat) if lat is not None else 99999
        return (bool(n.get("insecure_tls")), bool(n.get("is_warp")), fs_val, -spd, lat_val)
    return sorted(eligible, key=_rank_key)[:max(1, int(limit))]


MYCLASH_TEMPLATE_DIR = os.path.join(BASEDIR, "config", "myclash")
_MYCLASH_TEMPLATE_FILES = {
    False: "mihomoConfigLite.yaml",
    True: "concordConfigLite.yaml",
}
_MYCLASH_RUNTIME_KEYS = (
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "ipv6",
    "mode",
    "log-level",
    "unified-delay",
    "tcp-concurrent",
    "keep-alive-interval",
    "keep-alive-idle",
    "disable-keep-alive",
    "find-process-mode",
    "global-client-fingerprint",
    "etag-support",
    "geodata-mode",
    "geodata-loader",
    "geo-auto-update",
    "geo-update-interval",
    "geox-url",
    "external-controller",
    "external-ui",
    "external-ui-url",
    "profile",
    "ntp",
    "tun",
    "sniffer",
    "dns",
    "hosts",
    "tls",
    "experimental",
)
_MYCLASH_TEMPLATE_CACHE = {}


def _strip_concord_forbidden(cfg: dict) -> dict:
    for bad_k in ("external-controller", "external-ui", "external-ui-url"):
        cfg.pop(bad_k, None)
    tun_cfg = cfg.get("tun")
    if isinstance(tun_cfg, dict):
        tun_cfg.pop("auto-redirect", None)
        tun_cfg.pop("stack", None)
    rp_map = cfg.get("rule-providers")
    if isinstance(rp_map, dict):
        for rp in rp_map.values():
            if isinstance(rp, dict):
                rp.pop("path-in-bundle", None)
    return cfg


def _load_myclash_template(concord: bool = False) -> dict:
    """读取仓库内同步的 AIsouler/MyClash Lite YAML 快照并解析锚点，返回独立深拷贝字典。"""
    fname = _MYCLASH_TEMPLATE_FILES[bool(concord)]
    path = os.path.join(MYCLASH_TEMPLATE_DIR, fname)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"缺少 MyClash Lite 模板快照: {path}")
    mtime_ns = os.stat(path).st_mtime_ns
    cache_key = (path, bool(concord))
    cached = _MYCLASH_TEMPLATE_CACHE.get(cache_key)
    if cached and cached[0] == mtime_ns:
        return copy.deepcopy(cached[1])

    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if not isinstance(raw, dict):
        raise ValueError(f"MyClash Lite 模板格式异常: {path}")

    globals_cfg = {k: raw[k] for k in _MYCLASH_RUNTIME_KEYS if k in raw}
    rule_providers = raw.get("rule-providers")
    rules = raw.get("rules")
    if not isinstance(rule_providers, dict) or not isinstance(rules, list) or not rules:
        raise ValueError(f"MyClash Lite 模板缺少 rule-providers 或 rules: {path}")

    direct_proxies = [
        p for p in (raw.get("proxies") or [])
        if isinstance(p, dict) and str(p.get("type", "")).lower() == "direct" and p.get("name")
    ]
    if not direct_proxies:
        direct_proxies = [
            {"name": "🇨🇳 直连 | 双栈", "type": "direct"},
            {"name": "🇨🇳 直连 | IPv4优先", "type": "direct", "ip-version": "ipv4-prefer"},
            {"name": "🇨🇳 直连 | IPv6优先", "type": "direct", "ip-version": "ipv6-prefer"},
        ]

    icon_base = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
    group_base = {
        "timeout": 5000,
        "url": "https://captive.apple.com",
        "max-failed-times": 3,
        "empty-fallback": "REJECT",
    }
    auto_type = "smart" if concord else "url-test"
    auto_params = {
        "interval": 600,
        "lazy": True,
        "tolerance": 30,
        "exclude-type": "direct",
        "icon": f"{icon_base}{'Smart.svg' if concord else 'Auto.svg'}",
    }
    for g in (raw.get("proxy-groups") or []):
        if not isinstance(g, dict):
            continue
        gtype = g.get("type")
        if gtype == "select" and g.get("name") == "默认代理":
            for k in ("timeout", "url", "max-failed-times", "empty-fallback"):
                if k in g:
                    group_base[k] = g[k]
        elif gtype in ("smart", "url-test") and g.get("name") in ("智能选择", "自动选择"):
            for k in ("interval", "lazy", "tolerance", "exclude-type", "icon"):
                if k in g:
                    auto_params[k] = g[k]
            auto_type = gtype

    parsed = {
        "path": path,
        "globals": globals_cfg,
        "direct_proxies": direct_proxies,
        "rule_providers": rule_providers,
        "rules": rules,
        "group_base": group_base,
        "auto_params": auto_params,
        "auto_type": auto_type,
    }
    _MYCLASH_TEMPLATE_CACHE[cache_key] = (mtime_ns, parsed)
    return copy.deepcopy(parsed)


def _rewrite_dns_exit_group(dns_cfg: dict, dns_exit_group: str) -> dict:
    if not isinstance(dns_cfg, dict) or not dns_exit_group or dns_exit_group == "默认代理":
        return dns_cfg
    for k in ("nameserver", "fallback"):
        vals = dns_cfg.get(k)
        if isinstance(vals, list):
            dns_cfg[k] = [
                v.replace("#默认代理", f"#{dns_exit_group}") if isinstance(v, str) else v
                for v in vals
            ]
    return dns_cfg


def _clash_rule_providers(concord: bool = False) -> dict:
    rp = _load_myclash_template(concord=concord)["rule_providers"]
    if concord:
        for v in rp.values():
            if isinstance(v, dict):
                v.pop("path-in-bundle", None)
    return rp


def _clash_assemble_config(proxies: list, proxy_groups: list, dns_exit_group: str = "默认代理", concord: bool = False) -> dict:
    tpl = _load_myclash_template(concord=concord)
    cfg = {}
    for k, v in tpl["globals"].items():
        if k in ("dns", "hosts", "ntp", "tun"):
            continue
        cfg[k] = v
    for k in ("tun", "dns", "hosts", "ntp"):
        if k in tpl["globals"]:
            cfg[k] = tpl["globals"][k]
    if "dns" in cfg:
        cfg["dns"] = _rewrite_dns_exit_group(cfg["dns"], dns_exit_group)
    cfg["proxies"] = proxies
    cfg["proxy-groups"] = proxy_groups
    cfg["rule-providers"] = tpl["rule_providers"]
    cfg["rules"] = tpl["rules"]
    if concord:
        _strip_concord_forbidden(cfg)
    return cfg


def build_clash_config(clash_proxies: list, concord: bool = False) -> dict:
    """基于同步的 AIsouler/MyClash Lite 模板生成 Mihomo (url-test) 或 Concord (smart、零告警) 配置。"""
    tpl = _load_myclash_template(concord=concord)
    names = [p["name"] for p in clash_proxies]
    all_names = names if names else ["DIRECT"]
    buckets, home_names, other_names = _group_names_by_region(names)

    icon_base = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
    direct_proxies = tpl["direct_proxies"]
    direct_names = [p["name"] for p in direct_proxies]

    group_base = dict(tpl["group_base"])
    auto_type = "smart" if concord else "url-test"
    auto_label = "智能选择" if concord else "自动选择"
    auto_icon = f"{icon_base}Smart.svg" if concord else f"{icon_base}Auto.svg"
    url_test_base = {
        **group_base,
        **tpl["auto_params"],
        "type": auto_type,
        "icon": tpl["auto_params"].get("icon") or auto_icon,
        "hidden": True,
    }

    region_groups = []
    region_select_names = []

    def _add_region(rname, icon_file, r_nodes):
        if not r_nodes:
            return
        auto_name = f"{rname}-{auto_label}"
        region_select_names.append(rname)
        region_groups.append({
            **group_base, "type": "select", "name": rname,
            "icon": f"{icon_base}{icon_file}", "proxies": [auto_name] + r_nodes,
        })
        region_groups.append({
            **url_test_base, "name": auto_name, "proxies": r_nodes,
        })

    for rname, _, icon_file, _ in _REGION_DEFS:
        _add_region(rname, icon_file, buckets[rname])
    _add_region("家宽节点", "Home.svg", home_names)
    _add_region("其他节点", "WorldMap.svg", other_names)

    base_group_names = [auto_label, "手动选择"]
    svc_candidates = ["默认代理"] + base_group_names + region_select_names
    ai_default = "美国" if "美国" in region_select_names else "默认代理"

    functional_groups = [
        {**group_base, "type": "select", "name": "默认代理", "icon": f"{icon_base}Proxy.svg",
         "proxies": [auto_label] + region_select_names + ["手动选择"]},
        {**group_base, "type": "select", "name": "手动选择", "icon": f"{icon_base}Static.svg",
         "proxies": all_names},
        {**url_test_base, "name": auto_label, "proxies": all_names, "hidden": True},
        {**group_base, "type": "select", "name": "Google", "icon": f"{icon_base}Google.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "AI", "icon": f"{icon_base}OpenAI.svg",
         "proxies": svc_candidates, "default-selected": ai_default},
        {**group_base, "type": "select", "name": "Telegram", "icon": f"{icon_base}Telegram.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "Steam", "icon": f"{icon_base}Steam.svg",
         "proxies": svc_candidates + ["直连"]},
        {**group_base, "type": "select", "name": "AdBlock", "icon": f"{icon_base}AdBlock.svg",
         "proxies": ["REJECT", "REJECT-DROP", "PASS"]},
        {**group_base, "type": "select", "name": "漏网之鱼", "icon": f"{icon_base}Stack.svg",
         "proxies": ["默认代理", "直连"] + region_select_names},
    ]
    direct_group = {
        **group_base, "type": "select", "name": "直连",
        "icon": f"{icon_base}China.svg", "proxies": direct_names,
    }
    global_group = {
        **group_base, "type": "select", "name": "GLOBAL", "icon": f"{icon_base}Global.svg",
        "proxies": [g["name"] for g in functional_groups] + [direct_group["name"]] + [g["name"] for g in region_groups],
    }
    return _clash_assemble_config(
        proxies=clash_proxies + direct_proxies,
        proxy_groups=[global_group] + functional_groups + [direct_group] + region_groups,
        dns_exit_group="默认代理",
        concord=concord,
    )


def export_clash_yaml(clash_proxies, filepath, concord: bool = False):
    config = build_clash_config(clash_proxies, concord=concord)
    with open(filepath, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)


_CHAIN_REGION_DEFS = [
    ("香港", re.compile(r"🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong", re.I)),
    ("日本", re.compile(r"🇯🇵|日本|东京|大阪|(?<![A-Za-z])JPN?(?![A-Za-z])|japan", re.I)),
    ("韩国", re.compile(r"🇰🇷|韩国|首尔|(?<![A-Za-z])KOR?(?![A-Za-z])|\bKR\b|korea", re.I)),
    ("新加坡", re.compile(r"🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore", re.I)),
    ("台湾", re.compile(r"🇹🇼|台湾|台北|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan", re.I)),
    ("美国", re.compile(r"🇺🇸|美国|纽约|洛杉矶|(?<![A-Za-z])USA?(?![A-Za-z])|united\s*states|america", re.I)),
    ("英国", re.compile(r"🇬🇧|英国|伦敦|(?<![A-Za-z])GBR?(?![A-Za-z])|\bUK\b|united\s*kingdom", re.I)),
    ("德国", re.compile(r"🇩🇪|德国|法兰克福|(?<![A-Za-z])DEU?(?![A-Za-z])|germany", re.I)),
]


def _bucket_proxies_by_country(names: list) -> list[tuple[str, list[str]]]:
    buckets = {rname: [] for rname, _ in _CHAIN_REGION_DEFS}
    other = []
    for n in names:
        hit = False
        for rname, rx in _CHAIN_REGION_DEFS:
            if rx.search(n):
                buckets[rname].append(n)
                hit = True
                break
        if not hit:
            other.append(n)
    ordered = [(rname, buckets[rname]) for rname, _ in _CHAIN_REGION_DEFS if buckets[rname]]
    if other:
        ordered.append(("其他", other))
    return ordered


def build_residential_mihomo_config(
    front_proxies: list, landing_proxies: list, udp_front_names: list | None = None, concord: bool = False
) -> dict:
    """生成链式家宽配置（Mihomo url-test 或 Concord smart 零告警版）：
    - 前置: 精选 Top 100 高质量普通节点，默认走 前置-自动优选 / 前置-智能选择，并支持手动切地区或 DIRECT 直连
    - 落地: 全部家宽落地节点（含常规协议与 VPN Gate）统一挂 dialer-proxy: 前置 (UDP OpenVPN 走 前置-UDP专线)
    - DNS: 强制经 #家宽落地 远程 DoH 解析，防止前置或本地 DNS 泄漏
    """
    tpl = _load_myclash_template(concord=concord)
    icon_base = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
    direct_proxies = tpl["direct_proxies"]
    direct_names = [p["name"] for p in direct_proxies]

    auto_type = "smart" if concord else "url-test"
    auto_icon = tpl["auto_params"].get("icon") or f"{icon_base}{'Smart.svg' if concord else 'Auto.svg'}"
    front_auto_name = "前置-智能选择" if concord else "前置-自动优选"
    landing_auto_name = "落地-智能选择" if concord else "落地-自动换班"
    reg_auto_suffix = "智能" if concord else "自动"

    group_base = {
        **tpl["group_base"],
        "url": "https://1.1.1.1/cdn-cgi/trace",
        "expected-status": 200,
    }
    if concord:
        group_base.pop("expected-status", None)
    landing_url_test_base = {
        **group_base,
        "type": auto_type,
        "interval": 180,
        "lazy": False,
        "tolerance": 80,
        "exclude-type": tpl["auto_params"].get("exclude-type", "direct"),
        "icon": auto_icon,
    }
    front_url_test_base = {
        **group_base,
        **tpl["auto_params"],
        "type": auto_type,
        "icon": auto_icon,
    }
    front_lb_base = {
        **group_base,
        "type": "load-balance",
        "strategy": "consistent-hashing",
        "interval": 600,
        "lazy": True,
        "exclude-type": "DIRECT",
        "icon": f"{icon_base}Auto.svg",
    }

    # --- 1. 前置组 (精选 Top 100 高质量普通节点，默认自动优选/智能选择，保留 DIRECT 兜底直连) ---
    front_names = [p["name"] for p in front_proxies]
    front_groups = []
    front_region_selects = []
    front_entry_groups = []
    if front_names:
        for rname, r_nodes in _bucket_proxies_by_country(front_names):
            sel_name = f"前置-{rname}"
            auto_name = f"前置-{rname}-{reg_auto_suffix}"
            lb_name = f"前置-{rname}-均衡"
            front_region_selects.append(sel_name)
            if concord:
                front_groups.append({
                    **group_base, "type": "select", "name": sel_name,
                    "proxies": [auto_name] + r_nodes,
                })
                front_groups.append({
                    **front_url_test_base, "name": auto_name, "proxies": r_nodes, "hidden": True,
                })
            else:
                front_groups.append({
                    **group_base, "type": "select", "name": sel_name,
                    "proxies": [auto_name, lb_name] + r_nodes,
                })
                front_groups.append({
                    **front_url_test_base, "name": auto_name, "proxies": r_nodes, "hidden": True,
                })
                front_groups.append({
                    **front_lb_base, "name": lb_name, "proxies": r_nodes, "hidden": True,
                })
        front_groups.append({
            **front_url_test_base, "name": front_auto_name, "proxies": front_names, "hidden": True,
        })
        if not concord:
            front_groups.append({
                **front_lb_base, "name": "前置-负载均衡", "proxies": front_names, "hidden": True,
            })
        front_groups.append({
            **group_base, "type": "select", "name": "前置-手动全选", "proxies": front_names,
        })
        root_members = (
            [front_auto_name] + front_region_selects + ["前置-手动全选", "DIRECT"]
            if concord
            else [front_auto_name, "前置-负载均衡"] + front_region_selects + ["前置-手动全选", "DIRECT"]
        )
        if udp_front_names:
            udp_auto = f"前置-UDP-{reg_auto_suffix}"
            if concord:
                front_groups.append({
                    **group_base, "type": "select", "name": "前置-UDP专线",
                    "proxies": [udp_auto] + list(udp_front_names) + ["DIRECT"],
                })
                front_groups.append({
                    **front_url_test_base, "name": udp_auto,
                    "proxies": list(udp_front_names), "hidden": True,
                })
            else:
                front_groups.append({
                    **group_base, "type": "select", "name": "前置-UDP专线",
                    "proxies": [udp_auto, "前置-UDP-均衡"] + list(udp_front_names) + ["DIRECT"],
                })
                front_groups.append({
                    **front_url_test_base, "name": udp_auto,
                    "proxies": list(udp_front_names), "hidden": True,
                })
                front_groups.append({
                    **front_lb_base, "name": "前置-UDP-均衡",
                    "proxies": list(udp_front_names), "hidden": True,
                })
            root_members.insert(-1, "前置-UDP专线")
        front_root = {
            **group_base, "type": "select", "name": "前置",
            "icon": f"{icon_base}Proxy.svg",
            "proxies": root_members,
        }
        front_entry_groups = (
            ["前置", front_auto_name] + front_region_selects + ["前置-手动全选"]
            if concord
            else ["前置", front_auto_name, "前置-负载均衡"] + front_region_selects + ["前置-手动全选"]
        )
    else:
        front_root = {
            **group_base, "type": "select", "name": "前置",
            "icon": f"{icon_base}Proxy.svg", "proxies": ["DIRECT"],
        }
        front_entry_groups = ["前置"]

    # --- 2. 落地组 (自动优选/智能选择置首，具体单节点顺位在后便于手动钉死) ---
    landing_names = [p["name"] for p in landing_proxies] or ["DIRECT"]
    landing_groups = []
    landing_region_selects = []
    if landing_proxies:
        for rname, r_nodes in _bucket_proxies_by_country(landing_names):
            sel_name = f"落地-{rname}"
            auto_name = f"落地-{rname}-{reg_auto_suffix}"
            landing_region_selects.append(sel_name)
            landing_groups.append({
                **group_base, "type": "select", "name": sel_name,
                "icon": f"{icon_base}Home.svg",
                "proxies": [auto_name] + r_nodes,
            })
            landing_groups.append({
                **landing_url_test_base, "name": auto_name, "proxies": r_nodes, "hidden": True,
            })
    landing_auto = {
        **landing_url_test_base, "name": landing_auto_name, "proxies": landing_names, "hidden": True,
    }
    landing_root = {
        **group_base, "type": "select", "name": "家宽落地",
        "icon": f"{icon_base}Home.svg",
        "proxies": [landing_auto_name] + landing_region_selects,
    }

    default_members = ["家宽落地"] + landing_region_selects + front_entry_groups
    svc_candidates = ["默认代理", "家宽落地"] + landing_region_selects + front_entry_groups
    ai_default = "落地-美国" if "落地-美国" in landing_region_selects else "家宽落地"
    functional_groups = [
        {**group_base, "type": "select", "name": "默认代理", "icon": f"{icon_base}Proxy.svg",
         "proxies": default_members},
        landing_root,
        landing_auto,
        front_root,
        {**group_base, "type": "select", "name": "Google", "icon": f"{icon_base}Google.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "AI", "icon": f"{icon_base}OpenAI.svg",
         "proxies": svc_candidates, "default-selected": ai_default},
        {**group_base, "type": "select", "name": "Telegram", "icon": f"{icon_base}Telegram.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "Steam", "icon": f"{icon_base}Steam.svg",
         "proxies": svc_candidates + ["直连"]},
        {**group_base, "type": "select", "name": "AdBlock", "icon": f"{icon_base}AdBlock.svg",
         "proxies": ["REJECT", "REJECT-DROP", "PASS"]},
        {**group_base, "type": "select", "name": "漏网之鱼", "icon": f"{icon_base}Stack.svg",
         "proxies": ["默认代理", "直连"] + landing_region_selects + front_entry_groups},
    ]
    direct_group = {
        **group_base, "type": "select", "name": "直连",
        "icon": f"{icon_base}China.svg", "proxies": direct_names,
    }
    all_groups = functional_groups + [direct_group] + landing_groups + front_groups
    global_group = {
        **group_base, "type": "select", "name": "GLOBAL", "icon": f"{icon_base}Global.svg",
        "proxies": [g["name"] for g in all_groups],
    }
    return _clash_assemble_config(
        proxies=landing_proxies + front_proxies + direct_proxies,
        proxy_groups=[global_group] + all_groups,
        dns_exit_group="家宽落地",
        concord=concord,
    )


def export_residential_mihomo_yaml(
    front_proxies: list, landing_proxies: list, filepath: str, udp_front_names: list | None = None, concord: bool = False
):
    config = build_residential_mihomo_config(front_proxies, landing_proxies, udp_front_names=udp_front_names, concord=concord)
    with open(filepath, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)


# ══════════════════════════════════════════════════════════════════
# README 生成
# ═══════════════════════════════════════════N═══════════════════════

def _xml_esc(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def generate_subscribe_svg(
    total_count: int,
    res_count: int,
    airport_count: int,
    pool_subs_cnt: int,
    country_cnt: int,
    updated_utc: str,
    out_path: str,
) -> None:
    """Generate a self-hosted full-width subscription summary card for README."""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    cards = [
        (24, "🚀 全量总池", total_count, f"双探针零失败 · ≥{MIN_SPEED_MBPS:g}Mbps 严筛（含家宽与机场）", "#38bdf8", "#06b6d4"),
        (386, "🏠 家宽专区", res_count, f"IPPure 主审 · ≥{RES_MIN_SPEED_MBPS:g}Mbps · ≤{RES_MAX_LATENCY_MS}ms · 宽评<{RES_MAX_FRAUD_SCORE}", "#34d399", "#10b981"),
        (748, "🛫 机场专线", airport_count, f"来自 {pool_subs_cnt} 条健康机场订阅", "#a78bfa", "#8b5cf6"),
    ]
    card_rows = []
    for x, label, value, note, stroke, accent in cards:
        card_rows.append(
            f'<rect x="{x}" y="22" width="328" height="134" rx="14" fill="#0f172a" fill-opacity="0.62" stroke="{stroke}" stroke-opacity="0.45"/>'
            f'<text x="{x + 164}" y="58" text-anchor="middle" fill="#f8fafc" font-size="16" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(label)}</text>'
            f'<text x="{x + 164}" y="108" text-anchor="middle" fill="{accent}" font-size="44" font-weight="800" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{value}</text>'
            f'<text x="{x + 164}" y="141" text-anchor="middle" fill="#a8b7cb" font-size="14" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(note)}</text>'
        )
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 210" width="1100" height="210" role="img" aria-label="FreeProxy-sub Subscription Summary">
  <defs>
    <linearGradient id="sumBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#060b16"/>
      <stop offset="100%" stop-color="#0b1224"/>
    </linearGradient>
  </defs>
  <rect x="0.5" y="0.5" width="1099" height="209" rx="18" fill="url(#sumBg)" stroke="#38bdf8" stroke-opacity="0.2"/>
  {"".join(card_rows)}
  <rect x="24" y="168" width="1052" height="30" rx="8" fill="#1e293b" fill-opacity="0.8"/>
  <text x="48" y="188" fill="#f1f5f9" font-size="15" font-weight="600" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">最近更新 {_xml_esc(updated_utc)}</text>
  <text x="1052" y="188" text-anchor="end" fill="#67e8f9" font-size="15" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">覆盖 {country_cnt} 个地区</text>
</svg>
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(svg)


def generate_stats_svg(
    normal_counts: dict,
    res_counts: dict,
    pool_active: int,
    pool_valid: int,
    pool_subs: int,
    pool_blocked: int,
    total_count: int,
    updated_utc: str,
    out_path: str,
) -> None:
    """Generate a self-hosted Obsidian telemetry SVG dashboard chart for README."""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    top_countries = sorted(normal_counts.items(), key=lambda x: -x[1])[:8]
    max_cty = max([c for _, c in top_countries] or [1])
    top_res = sorted(res_counts.items(), key=lambda x: -x[1])[:6]
    max_res = max([c for _, c in top_res] or [1])
    pool_max = max(pool_active, pool_valid, pool_subs, pool_blocked, 1)

    short_names = {
        "US": "US 美国", "DE": "DE 德国", "JP": "JP 日本", "NL": "NL 荷兰",
        "GB": "GB 英国", "FR": "FR 法国", "SG": "SG 新加坡", "CA": "CA 加拿大",
        "CH": "CH 瑞士", "BE": "BE 比利时", "IT": "IT 意大利", "SE": "SE 瑞典",
        "HK": "HK 香港", "TW": "TW 台湾", "KR": "KR 韩国", "VN": "VN 越南",
        "TR": "TR 土耳其", "ES": "ES 西班牙", "LK": "LK 斯里兰卡", "OTHER": "OTHER",
    }

    bar_rows = []
    for idx, (cc, cnt) in enumerate(top_countries):
        y = 74 + idx * 32
        w = max(8, int(cnt / max_cty * 370))
        lbl = _xml_esc(short_names.get(cc, cc))
        bar_rows.append(
            f'<text x="48" y="{y + 15}" fill="#dbe6f3" font-size="14.5" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{lbl}</text>'
            f'<rect x="150" y="{y + 2}" width="370" height="16" rx="8" fill="#1e293b" fill-opacity="0.72"/>'
            f'<rect x="150" y="{y + 2}" width="{w}" height="16" rx="8" fill="url(#barGrad)"/>'
            f'<text x="568" y="{y + 15}" text-anchor="end" fill="#f1f5f9" font-size="14" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{cnt}</text>'
        )

    res_rows = []
    for idx, (cc, cnt) in enumerate(top_res):
        y = 74 + idx * 24
        w = max(8, int(cnt / max_res * 260))
        lbl = _xml_esc(short_names.get(cc, cc))
        res_rows.append(
            f'<text x="646" y="{y + 12}" fill="#dbe6f3" font-size="14" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{lbl}</text>'
            f'<rect x="742" y="{y + 1}" width="260" height="12" rx="6" fill="#1e293b" fill-opacity="0.72"/>'
            f'<rect x="742" y="{y + 1}" width="{w}" height="12" rx="6" fill="url(#resGrad)"/>'
            f'<text x="1044" y="{y + 12}" text-anchor="end" fill="#6ee7b7" font-size="14" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{cnt}</text>'
        )

    funnel_items = [
        ("活跃待检池", pool_active, "#22d3ee"),
        ("有效机场站", pool_valid, "#60a5fa"),
        ("健康订阅数", pool_subs, "#34d399"),
        ("14天冷却池", pool_blocked, "#fbbf24"),
    ]
    funnel_rows = []
    for idx, (lbl, val, col) in enumerate(funnel_items):
        y = 258 + idx * 22
        w = max(10, int(val / pool_max * 260))
        funnel_rows.append(
            f'<text x="646" y="{y + 11}" fill="#dbe6f3" font-size="14" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{lbl}</text>'
            f'<rect x="742" y="{y}" width="260" height="12" rx="6" fill="#1e293b" fill-opacity="0.72"/>'
            f'<rect x="742" y="{y}" width="{w}" height="12" rx="6" fill="{col}" fill-opacity="0.88"/>'
            f'<text x="1044" y="{y + 11}" text-anchor="end" fill="{col}" font-size="14" font-weight="700" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{val}</text>'
        )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 370" width="1100" height="370" role="img" aria-label="FreeProxy-sub Live Stats">
  <defs>
    <linearGradient id="cardBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#060b16"/>
      <stop offset="100%" stop-color="#0b1224"/>
    </linearGradient>
    <linearGradient id="barGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#06b6d4"/>
      <stop offset="55%" stop-color="#3b82f6"/>
      <stop offset="100%" stop-color="#8b5cf6"/>
    </linearGradient>
    <linearGradient id="resGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#22d3ee"/>
    </linearGradient>
  </defs>
  <rect x="0.5" y="0.5" width="1099" height="369" rx="18" fill="url(#cardBg)" stroke="#38bdf8" stroke-opacity="0.2"/>
  <rect x="24" y="22" width="570" height="326" rx="14" fill="#0f172a" fill-opacity="0.58" stroke="#94a3b8" stroke-opacity="0.14"/>
  <rect x="620" y="22" width="456" height="196" rx="14" fill="#0f172a" fill-opacity="0.58" stroke="#94a3b8" stroke-opacity="0.14"/>
  <rect x="620" y="228" width="456" height="120" rx="14" fill="#0f172a" fill-opacity="0.58" stroke="#94a3b8" stroke-opacity="0.14"/>

  <text x="48" y="52" fill="#f8fafc" font-size="16.5" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">普通节点分布 Top 8</text>
  <text x="568" y="52" text-anchor="end" fill="#cbd5e1" font-size="14.5" font-weight="600" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">节点总数 {total_count}</text>
  {"".join(bar_rows)}

  <text x="646" y="52" fill="#f8fafc" font-size="16.5" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">住宅 IP 分布</text>
  <text x="1044" y="52" text-anchor="end" fill="#34d399" font-size="14.5" font-weight="600" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">IPPure 主审</text>
  {"".join(res_rows)}

  <text x="646" y="248" fill="#f8fafc" font-size="15.5" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">机场订阅池状态</text>
  <text x="1044" y="248" text-anchor="end" fill="#a8b7cb" font-size="14" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_xml_esc(updated_utc)}</text>
  {"".join(funnel_rows)}
</svg>
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(svg)


def update_readme(total_count, res_count, airport_count=0):
    repo_name = os.environ.get("GITHUB_REPOSITORY", "krisxu23/FreeProxy-sub").strip() or "krisxu23/FreeProxy-sub"
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_name):
        repo_name = "krisxu23/FreeProxy-sub"

    def count_file(path):
        if not os.path.exists(path):
            return 0
        try:
            with open(path, "r", encoding="utf-8") as f:
                c = f.read().strip()
                if not c:
                    return 0
                decoded = base64.b64decode(c).decode("utf-8", errors="ignore")
                return len([ln for ln in decoded.splitlines() if ln.strip()])
        except Exception:
            return 0

    res_counts, normal_counts, air_counts = {}, {}, {}
    for d, store in (
        (RESIDENTIAL_COUNTRY_DIR, res_counts),
        (COUNTRY_DIR, normal_counts),
        (AIRPORT_COUNTRY_DIR, air_counts),
    ):
        if os.path.exists(d):
            for fn in os.listdir(d):
                if fn.endswith(".txt"):
                    cnt = count_file(os.path.join(d, fn))
                    if cnt > 0:
                        store[fn[:-4]] = cnt

    POPULAR_COUNTRIES = ["HK", "TW", "JP", "SG", "KR", "US", "GB", "DE"]
    POPULAR_RANK = {cc: i for i, cc in enumerate(POPULAR_COUNTRIES)}

    ASIA_PACIFIC = {
        "HK", "TW", "JP", "SG", "KR", "MY", "TH", "VN", "PH", "ID",
        "IN", "AU", "NZ", "KZ", "UZ", "PK", "BD", "LK", "NP", "MM",
        "KH", "LA", "CN", "MN",
    }
    EUROPE = {
        "DE", "GB", "FR", "NL", "CH", "IT", "ES", "PT", "SE", "NO",
        "FI", "DK", "AT", "BE", "IE", "PL", "CZ", "RO", "HU", "GR",
        "EE", "LV", "LT", "BG", "RS", "HR", "SK", "SI", "IS", "LU",
        "MT", "CY", "UA", "MD", "BY", "RU", "GE", "AM", "AZ",
    }
    AMERICAS = {"US", "CA", "MX", "BR", "AR", "CL", "CO", "PE"}
    MEA = {"AE", "SA", "QA", "IL", "TR", "ZA", "EG", "KE", "NG", "SC"}

    def mini_bar(cnt, max_val):
        if max_val <= 0:
            return ""
        filled = max(1, min(8, round(cnt / max_val * 8)))
        return "▰" * filled + "▱" * (8 - filled)

    def row_for(cc, sub, max_val, show_bar=True):
        flag = get_country_flag(cc)
        name = COUNTRY_NAMES.get(cc, cc)
        if sub == "residential-by-country":
            cnt = res_counts[cc]
        elif sub == "airport-by-country":
            cnt = air_counts[cc]
        else:
            cnt = normal_counts[cc]
        bar = f" `{mini_bar(cnt, max_val)}`" if show_bar else ""
        v2 = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/{sub}/{cc}.txt) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/{sub}/{cc}.txt)"
        cl = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/{sub}/clash-{cc}.yaml) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/{sub}/clash-{cc}.yaml)"
        return f"| {flag} {name} | **{cnt}**{bar} | {v2} | {cl} |"

    def render_table(codes, sub, store, show_bar=True):
        if not codes:
            return "| 暂无可用节点 | 0 | - | - |"
        max_val = max(store[cc] for cc in codes)
        header = "| 地区 | 节点数 | Base64 (TXT) | Clash (YAML) |\n| :--- | :---: | :---: | :---: |"
        return header + "\n" + "\n".join(row_for(cc, sub, max_val, show_bar) for cc in codes)

    res_total = sum(res_counts.values())
    res_max = max(res_counts.values(), default=1)
    res_codes = sorted(res_counts.keys(), key=lambda cc: (POPULAR_RANK.get(cc, 999), -res_counts[cc]))
    res_rows = []
    if res_total > 0:
        res_v2 = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/residential.txt)"
        res_cl = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/residential-clash.yaml)"
        res_rows.append(f"| 🌍 **全部家宽合计** | **`{res_total}`** | {res_v2} | {res_cl} |")
    res_rows.extend(row_for(cc, "residential-by-country", res_max) for cc in res_codes)
    res_table = "\n".join(res_rows) if res_rows else "| 暂无可用节点 | 0 | - | - |"

    air_total = sum(air_counts.values())
    air_max = max(air_counts.values(), default=1)
    air_codes = sorted(air_counts.keys(), key=lambda cc: (POPULAR_RANK.get(cc, 999), -air_counts[cc]))
    air_rows = []
    if air_total > 0:
        air_v2 = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport.txt) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/airport.txt)"
        air_cl = f"[CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport-clash.yaml) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/airport-clash.yaml)"
        air_rows.append(f"| 🌍 **全部机场合计** | **`{air_total}`** | {air_v2} | {air_cl} |")
    air_rows.extend(row_for(cc, "airport-by-country", air_max) for cc in air_codes)
    air_table = "\n".join(air_rows) if air_rows else "| 暂无可用节点 | 0 | - | - |"

    popular_codes = [cc for cc in POPULAR_COUNTRIES if cc in normal_counts]
    ap_codes = sorted([cc for cc in normal_counts if cc in ASIA_PACIFIC], key=lambda x: -normal_counts[x])
    eu_codes = sorted([cc for cc in normal_counts if cc in EUROPE], key=lambda x: -normal_counts[x])
    am_codes = sorted([cc for cc in normal_counts if cc in AMERICAS], key=lambda x: -normal_counts[x])
    mea_codes = sorted([cc for cc in normal_counts if cc in MEA], key=lambda x: -normal_counts[x])
    known_all = ASIA_PACIFIC | EUROPE | AMERICAS | MEA
    other_codes = sorted([cc for cc in normal_counts if cc not in known_all], key=lambda x: (0 if x != "OTHER" else 1, -normal_counts[x]))

    sections = []
    if popular_codes:
        sections.append("### ⭐ 常用热门地区\n\n" + render_table(popular_codes, "by-country", normal_counts, show_bar=False))

    popular_set = set(popular_codes)

    def add_region_section(title, codes):
        remaining = [cc for cc in codes if cc not in popular_set]
        if remaining:
            sections.append(
                f"<details>\n<summary><b>{title} · 其余 {len(remaining)} 个地区</b></summary>\n\n"
                + render_table(remaining, "by-country", normal_counts)
                + "\n\n</details>"
            )

    add_region_section("🌏 亚洲与大洋洲", ap_codes)
    add_region_section("🇪🇺 欧洲地区", eu_codes)
    add_region_section("🌎 美洲地区", am_codes)
    add_region_section("🌍 中东与非洲", mea_codes)
    add_region_section("🌐 其他地区", other_codes)
    normal_sections = "\n\n".join(sections) if sections else render_table([], "by-country", normal_counts)

    airport_pool_dir = os.path.join(BASEDIR, "output", "airport-pool")
    def _count_plain_lines(fn):
        p = os.path.join(airport_pool_dir, fn)
        if not os.path.exists(p):
            return 0
        try:
            with open(p, "r", encoding="utf-8") as f:
                return sum(1 for ln in f if ln.strip() and not ln.strip().startswith("#"))
        except Exception:
            return 0

    pool_subs_cnt = _count_plain_lines("subscribes.txt")
    pool_valid_cnt = _count_plain_lines("valid-domains.txt")
    pool_active_cnt = _count_plain_lines("domains.txt")
    pool_blocked_cnt = _count_plain_lines("blocked-domains.txt")
    updated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    country_cnt = len(normal_counts)
    console_url = os.environ.get("SUBHUB_CONSOLE_URL", "https://freeproxy-sub.bursaonline.eu.org/").strip() or "https://freeproxy-sub.bursaonline.eu.org/"

    # Auto-generate self-hosted stats chart SVG
    generate_stats_svg(
        normal_counts=normal_counts,
        res_counts=res_counts,
        pool_active=pool_active_cnt,
        pool_valid=pool_valid_cnt,
        pool_subs=pool_subs_cnt,
        pool_blocked=pool_blocked_cnt,
        total_count=total_count,
        updated_utc=updated_utc,
        out_path=os.path.join(BASEDIR, "assets", "stats.svg"),
    )
    generate_subscribe_svg(
        total_count=total_count,
        res_count=res_total,
        airport_count=airport_count,
        pool_subs_cnt=pool_subs_cnt,
        country_cnt=country_cnt,
        updated_utc=updated_utc,
        out_path=os.path.join(BASEDIR, "assets", "subscribe.svg"),
    )

    vpngate_note = (
        f"**链式家宽**：额外提供 [VPN Gate 链式 YAML · CDN](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential-mihomo.yaml) · [Raw](https://raw.githubusercontent.com/{repo_name}/main/output/residential-mihomo.yaml)。\n"
        if FREESUB_ENABLE_VPNGATE
        else ""
    )

    cdn_base = f"https://cdn.jsdelivr.net/gh/{repo_name}@main/output"
    raw_base = f"https://raw.githubusercontent.com/{repo_name}/main/output"
    speed_budget_desc = (
        "默认不限时跑完为止"
        if SPEED_PROBE_BUDGET_SEC <= 0
        else f"{SPEED_PROBE_BUDGET_SEC // 60} 分钟预算防截断"
    )

    readme = f"""<div align="center">

<a href="{console_url}">
  <img src="./assets/banner.svg" alt="FreeProxy-sub — 一体化免费代理与机场订阅控制台" width="100%" />
</a>

<br />

[![SubHub 控制台](https://img.shields.io/badge/CONSOLE-SubHub-0ea5e9?style=flat-square&logo=cloudflarepages&logoColor=white)]({console_url})
[![节点总数](https://img.shields.io/badge/NODES-{total_count}-22c55e?style=flat-square&logo=githubactions&logoColor=white)](#-全部节点总订阅)
[![更新流水线](https://img.shields.io/github/actions/workflow/status/{repo_name}/update.yml?branch=main&label=UPDATE&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/{repo_name}/actions/workflows/update.yml)
[![机场订阅池](https://img.shields.io/github/actions/workflow/status/{repo_name}/airport.yml?branch=main&label=AIRPORT%20POOL&style=flat-square&logo=telegram&logoColor=white)](https://github.com/{repo_name}/actions/workflows/airport.yml)
[![Concord](https://img.shields.io/badge/KERNEL-Concord%20v0.1.1%2B3-3b82f6?style=flat-square)](https://github.com/concord-net/concord)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red?style=flat-square)](./LICENSE)

**连续双探针真测活 · ≥ {MIN_SPEED_MBPS:g} Mbps 全量实测速 · IPPure 原生家宽主审 · 机场订阅自动发现**

[在线控制台]({console_url}) · [全部订阅](#-全部节点总订阅) · [住宅 IP](#-住宅-ip-家宽订阅) · [机场专线](#-机场独立线路订阅) · [地区节点](#-国家与地区订阅)

</div>

---

## 📌 全部节点总订阅

<!-- summary-compat: Mihomo / Clash (YAML 格式)** | `{total_count}` -->

**怎么选**：日常优先使用全量总池；明确需要住宅 IP 时使用家宽专区；偏好机场线路时使用机场专线。Mihomo / Clash 系客户端选择 YAML，支持 Base64 订阅的客户端选择 TXT。所有导出节点已按真实吞吐降序、中位延迟升序排列。

<div align="center">
  <img src="./assets/subscribe.svg" alt="FreeProxy-sub 全量总池、家宽专区与机场专线节点数" width="100%" />
</div>

| 订阅池 | 适用场景 | Mihomo YAML (`url-test`) | Concord / FlClash YAML (`smart` 零告警) | Base64 TXT |
| :--- | :--- | :---: | :---: | :---: |
| **全量总池** | 汇总全部真测存活节点，默认推荐 | [CDN]({cdn_base}/clash.yaml) · [Raw]({raw_base}/clash.yaml) | [CDN]({cdn_base}/concord.yaml) · [Raw]({raw_base}/concord.yaml) | [CDN]({cdn_base}/v2ray.txt) · [Raw]({raw_base}/v2ray.txt) |
| **家宽专区** | 全部家宽落地自动挂 `dialer-proxy: 前置`（精选 Top 100 高质量普通节点，含 `DIRECT` 兜底） | [CDN]({cdn_base}/residential-clash.yaml) · [Raw]({raw_base}/residential-clash.yaml) | [CDN]({cdn_base}/residential-concord.yaml) · [Raw]({raw_base}/residential-concord.yaml) | [CDN]({cdn_base}/residential.txt) · [Raw]({raw_base}/residential.txt) |
| **机场专线** | 使用机场来源的独立提取结果 | [CDN]({cdn_base}/airport-clash.yaml) · [Raw]({raw_base}/airport-clash.yaml) | [CDN]({cdn_base}/airport-concord.yaml) · [Raw]({raw_base}/airport-concord.yaml) | [CDN]({cdn_base}/airport.txt) · [Raw]({raw_base}/airport.txt) |

> **手机链式家宽提醒**：Base64 `residential.txt` 不支持 `dialer-proxy` 链式语法，手机使用家宽请务必导入 **`residential-concord.yaml`**（新版 FlClash / Concord 内核，零配置警告）或 **`residential-clash.yaml`**（Mihomo 系客户端）。

> **上游配置同步**：DNS / `hosts` / `tun` / `ntp` / `rule-providers` / `rules` 及直连变体、测速参数已改为读取仓库内 `config/myclash/*Lite.yaml` 快照，由 `.github/workflows/sync-myclash.yml` 每日自动检查 `AIsouler/MyClash` 更新，通过单测与规则目标校验后自动刷新。

<details>
<summary><b>复制订阅地址</b></summary>

**全量总池**

```text
{cdn_base}/clash.yaml
{cdn_base}/concord.yaml
{raw_base}/clash.yaml
{raw_base}/concord.yaml
{cdn_base}/v2ray.txt
{raw_base}/v2ray.txt
```

**家宽专区（YAML 已内置 Top 100 自动前置链式代理）**

```text
{cdn_base}/residential-clash.yaml
{cdn_base}/residential-concord.yaml
{raw_base}/residential-clash.yaml
{raw_base}/residential-concord.yaml
{cdn_base}/residential.txt
{raw_base}/residential.txt
```

**机场专线**

```text
{cdn_base}/airport-clash.yaml
{cdn_base}/airport-concord.yaml
{raw_base}/airport-clash.yaml
{raw_base}/airport-concord.yaml
{cdn_base}/airport.txt
{raw_base}/airport.txt
```

</details>

{vpngate_note}
---

## 🏠 住宅 IP 家宽订阅

住宅节点会交叉核验 IP 类型、网络归属、ASN、rDNS 与风控信号，只保留通过复核的结果。筛选较严格，因此数量通常少于全量总池。

**判定基准（IPPure 唯一主力）**：以 `my.ippure.com/v1/info`（最多 {IPPURE_MAX_ATTEMPTS} 次自动重试）的 `countryCode`（出口国家）、`isResidential`（是否家宽）、`isBroadcast`（原生/广播）与 `fraudScore`（风险分）为唯一在线权威；离线预标与兜底结合本地 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset`（连续 {IPPURE_MAX_ATTEMPTS} 次失败时叠加 `Scamalytics` 风险分）。确认家宽宽松保留 `fraud < {RES_MAX_FRAUD_SCORE}`，独立门槛 ≥ {RES_MIN_SPEED_MBPS:g} Mbps、中位延迟 ≤ {RES_MAX_LATENCY_MS}ms。

| 家宽地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
{res_table}

---

## 🛫 机场独立线路订阅

机场订阅由自动发现、直发校验与 14 天冷却池维护。当前池状态：活跃待检 **`{pool_active_cnt}`** → 有效域名 **`{pool_valid_cnt}`** · 健康订阅 **`{pool_subs_cnt}`** · 14 天冷却 **`{pool_blocked_cnt}`**。机场节点同时包含在全量总池中。

| 机场地区 | 节点数 | Base64 (TXT) | Clash (YAML) |
| :--- | :---: | :---: | :---: |
{air_table}

---

## 🗺️ 国家与地区订阅

热门地区直接展示，其余地区按区域折叠。每个地区只出现一次，避免重复查找。

{normal_sections}

---

## 📊 节点分布看板

<div align="center">
  <img src="./assets/stats.svg" alt="FreeProxy-sub 实时节点分布与机场池状态" width="100%" />
</div>

---

## 🏗️ 自动化链路

| 模块 | 实现 |
| :--- | :--- |
| **真隧道测活** | GitHub Actions **14 分片并发 `matrix`**（`prepare → probe-shard[0..13] → merge-export`），由 **Concord {CONCORD_VERSION} (Rust)** 按 **{BATCH_PROBES_SIZE} 节点/批** 在分片内**并行完成**预标测活、**全量无盲区 `IPPure` 复核**与独占网卡 {SPEED_PROBE_BYTES // 1_000_000} MB / {SPEED_PROBE_TIMEOUT:.1f}s（家宽 {RES_SPEED_PROBE_TIMEOUT:.1f}s 多源重试）实测速（无 Top N 截断，{SPEED_PROBE_WORKERS} 并发 / {speed_budget_desc}），导出配置仍 100% 兼容 Mihomo/Clash。 |
| **严筛与排序** | 普通/机场要求真实吞吐 ≥ {MIN_SPEED_MBPS:g} Mbps、中位延迟 ≤ {MAX_LATENCY_MS}ms、`fraud < {MAX_FRAUD_SCORE}` 且信任 TLS；稀缺家宽独立门槛 ≥ {RES_MIN_SPEED_MBPS:g} Mbps、≤ {RES_MAX_LATENCY_MS}ms、`fraud < {RES_MAX_FRAUD_SCORE}`（已过端到端防 MITM 校验的自签证书节点保留并标 `⚠TLS` 排在可信 TLS 之后；同出口 IP 多入口测速后择优去重）；最终按可信 TLS、低风控、真实吞吐降序、中位延迟升序排列。 |
| **住宅 IP 识别** | 以两段式 `my.ippure.com/v1/info` 经代理复核为唯一在线权威（按唯一出口 IP 去重，最多 {IPPURE_MAX_ATTEMPTS} 次重试：`countryCode`/`isResidential`/`fraudScore`/`isBroadcast` 一步到位）；离线预标与兜底结合 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset`（仅对连续 {IPPURE_MAX_ATTEMPTS} 次失败的极少数节点回退并叠加 `Scamalytics`：普通/机场剔除 `fraud ≥ {MAX_FRAUD_SCORE}`，家宽仅剔除 `fraud ≥ {RES_MAX_FRAUD_SCORE}`）。 |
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

**支持协议**：`VLESS (Reality / Vision)`、`VMess`、`Trojan`、`Shadowsocks`、`Hysteria2`、`TUIC`、`AnyTLS`。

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
"""
    with open(os.path.join(BASEDIR, "README.md"), "w", encoding="utf-8") as f:
        f.write(readme)
    print(f"[+] README.md 与 assets/stats.svg 更新完毕: 总节点 {total_count}, 家宽 {res_count}, 机场 {airport_count}")



# ═══════════════════════════════════════════N═══════════════════════
# 主流程
# ═══════════════════════════════════════════N═══════════════════════

def cred_fingerprint(outbound: dict, proto: str) -> str:
    """生成节点完整指纹: 凭据 + 传输层 + TLS/Reality + 流控，避免不同参数误合并"""
    try:
        fp_obj = {
            "proto": proto,
            "uuid": outbound.get("uuid", "") or outbound.get("user_id", ""),
            "password": outbound.get("password", ""),
            "method": outbound.get("method", ""),
            "server_ports": outbound.get("server_ports", ""),
            "flow": outbound.get("flow", ""),
            "transport": outbound.get("transport", {}),
            "tls": outbound.get("tls", {}),
        }
        raw_json = json.dumps(fp_obj, sort_keys=True, ensure_ascii=False)
        return hashlib.sha1(raw_json.encode("utf-8")).hexdigest()[:16]
    except Exception:
        return hashlib.sha1(repr(outbound).encode("utf-8", errors="replace")).hexdigest()[:16]


def load_previous_export_count(output_dir: str = OUTPUT_DIR) -> int:
    """读取上一轮成功导出的存活节点数，用于反雪崩收缩保护"""
    report_path = os.path.join(output_dir, "e2e_test_report.json")
    if os.path.isfile(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("unique_exported"), int):
                return data["unique_exported"]
        except Exception:
            pass
    v2_path = os.path.join(output_dir, "v2ray.txt")
    if os.path.isfile(v2_path):
        try:
            with open(v2_path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            decoded = b64_decode(raw) if raw else ""
            return len([ln for ln in (decoded or "").splitlines() if "://" in ln])
        except Exception:
            pass
    return 0


def load_filter_policy(output_dir: str = OUTPUT_DIR) -> dict:
    """读取上次成功导出时记录的筛选策略版本（优先 output/filter_policy.json，兼容回退 e2e_test_report.json）"""
    for fn in ("filter_policy.json", "e2e_test_report.json"):
        p = os.path.join(output_dir, fn)
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict) and data.get("policy_version"):
                    return data
            except Exception:
                pass
    return {}


def save_filter_policy(output_dir: str = OUTPUT_DIR, exported_count: int = 0) -> None:
    """将当前筛选策略版本写入受 Git 追踪的 output/filter_policy.json，供下轮 CI 校验 shrink guard"""
    payload = {
        "policy_version": FILTER_POLICY_VERSION,
        "policy_min_speed_mbps": MIN_SPEED_MBPS,
        "policy_res_min_speed_mbps": RES_MIN_SPEED_MBPS,
        "policy_max_latency_ms": MAX_LATENCY_MS,
        "policy_res_max_latency_ms": RES_MAX_LATENCY_MS,
        "policy_max_fraud_score": MAX_FRAUD_SCORE,
        "policy_res_max_fraud_score": RES_MAX_FRAUD_SCORE,
        "unique_exported": int(exported_count),
        "updated_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        os.makedirs(output_dir, exist_ok=True)
        with open(os.path.join(output_dir, "filter_policy.json"), "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 filter_policy.json 失败: {e}")


def check_shrink_guard(new_count: int, prev_count: int, policy_changed: bool = False) -> tuple[bool, str]:
    """若本轮存活较上轮暴跌超过阈值 (默认 <40% 且上轮 >=30), 返回 (True, reason)；策略版本切换首轮放行一次"""
    if os.environ.get("FREESUB_ALLOW_SHRINK") == "1" or policy_changed:
        return False, ""
    if prev_count >= MIN_SHRINK_FLOOR and new_count < prev_count * MIN_SHRINK_RATIO:
        return True, (
            f"本轮存活 {new_count} < 上轮 {prev_count} × {int(MIN_SHRINK_RATIO * 100)}% "
            f"(最低阈值 {MIN_SHRINK_FLOOR})，拒绝覆盖以防雪崩"
        )
    return False, ""


def verify_output_artifacts(output_dir: str = OUTPUT_DIR) -> list[str]:
    """发布前产物一致性门禁 (借鉴 free-vpn-anti-rkn verify_configs.py)"""
    errs = []
    v2_path = os.path.join(output_dir, "v2ray.txt")
    if not os.path.isfile(v2_path):
        errs.append("missing output/v2ray.txt")
    else:
        with open(v2_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        dec = b64_decode(raw) if raw else ""
        lines = [ln.strip() for ln in (dec or "").splitlines() if "://" in ln]
        if not lines:
            errs.append("output/v2ray.txt decodes to 0 valid URIs")

    def _check_clash_file(path: str):
        if not os.path.isfile(path):
            errs.append(f"missing {path}")
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                cfg = yaml.safe_load(f)
        except Exception as e:
            errs.append(f"invalid YAML {path}: {e}")
            return
        if not isinstance(cfg, dict) or not cfg.get("proxies") or not cfg.get("proxy-groups"):
            errs.append(f"empty proxies or proxy-groups in {path}")
            return
        names = {p.get("name") for p in cfg["proxies"] if p.get("name")} | {
            g.get("name") for g in cfg["proxy-groups"] if g.get("name")
        } | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
        for g in cfg["proxy-groups"]:
            for ref in g.get("proxies", []):
                if ref not in names:
                    errs.append(f"dangling Clash group ref in {path}: {g.get('name')} -> {ref}")
        for p in cfg["proxies"]:
            dp = p.get("dialer-proxy")
            if dp and dp not in names:
                errs.append(f"dangling dialer-proxy ref in {path}: {p.get('name')} -> {dp}")
        for rule in (cfg.get("rules") or []):
            if not isinstance(rule, str):
                continue
            parts = [seg.strip() for seg in rule.split(",")]
            while len(parts) > 1 and parts[-1].lower() in ("no-resolve", "src"):
                parts.pop()
            if len(parts) >= 2:
                target = parts[-1]
                if target and target not in names:
                    errs.append(f"dangling rule target in {path}: {rule} -> {target}")

    _check_clash_file(os.path.join(output_dir, "clash.yaml"))
    for opt_name in ("concord.yaml", "residential-clash.yaml", "residential-mihomo.yaml", "residential-concord.yaml", "airport-clash.yaml", "airport-concord.yaml"):
        opt_path = os.path.join(output_dir, opt_name)
        if os.path.isfile(opt_path):
            _check_clash_file(opt_path)
            if opt_name.endswith("concord.yaml"):
                with open(opt_path, "r", encoding="utf-8") as cf:
                    ccfg = yaml.safe_load(cf)
                for bad_k in ("external-controller", "external-ui", "external-ui-url"):
                    if bad_k in ccfg:
                        errs.append(f"unsupported Concord key {bad_k} in {opt_path}")
                tun_d = ccfg.get("tun") or {}
                for bad_tk in ("auto-redirect", "stack"):
                    if bad_tk in tun_d:
                        errs.append(f"unsupported Concord tun.{bad_tk} in {opt_path}")
                for rp_name, rp_val in (ccfg.get("rule-providers") or {}).items():
                    if isinstance(rp_val, dict) and "path-in-bundle" in rp_val:
                        errs.append(f"unsupported Concord path-in-bundle in {opt_path}: {rp_name}")
    return errs


def load_residential_state(state_path: str, ttl_days: int = RESIDENTIAL_STATE_TTL_DAYS) -> dict:
    """读取跨轮真家宽记忆池 (仅用于优先复测与放宽超时，绝不绕过本轮活测直接导出)。"""
    if not state_path or not os.path.isfile(state_path):
        return {}
    cutoff = int(time.time()) - ttl_days * 86400
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return {}
        return {
            k: v for k, v in raw.items()
            if isinstance(v, dict) and int(v.get("last_seen") or 0) >= cutoff and int(v.get("fail_streak") or 0) < 6
        }
    except Exception:
        return {}


def update_residential_state(state_path: str, residential_nodes: list, ttl_days: int = RESIDENTIAL_STATE_TTL_DAYS) -> int:
    """原子更新跨轮真家宽记忆池: 本轮通过 IPPure 的家宽累加 alive_count 并清零 fail_streak，失联条目递增 fail_streak。"""
    now = int(time.time())
    cutoff = now - ttl_days * 86400
    state = load_residential_state(state_path, ttl_days=ttl_days)
    alive_keys = set()
    for n in residential_nodes:
        ob = n.get("outbound")
        if not isinstance(ob, dict):
            continue
        k = f"{(n.get('server') or '').lower()}|{n.get('port')}|{n.get('proto')}|{cred_fingerprint(ob, n.get('proto', ''))}"
        alive_keys.add(k)
        prev = state.get(k) or {}
        state[k] = {
            "exit_ip": n.get("exit_ip") or prev.get("exit_ip") or "",
            "country": n.get("country") or prev.get("country") or "",
            "is_native": n.get("is_native"),
            "alive_count": int(prev.get("alive_count") or 0) + 1,
            "fail_streak": 0,
            "last_seen": now,
        }
    cleaned = {}
    for k, v in state.items():
        if k not in alive_keys:
            fs = int(v.get("fail_streak") or 0) + 1
            if fs >= 6 or int(v.get("last_seen") or 0) < cutoff:
                continue
            v = dict(v)
            v["fail_streak"] = fs
        cleaned[k] = v
    try:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        tmp = f"{state_path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_path)
    except Exception as e:
        print(f"[!] 写入 residential_state.json 失败: {e}")
    return len(cleaned)


def _compute_source_yield(raw_nodes: list, test_results: list, exported_nodes: list, residential_nodes: list) -> list:
    """按脱敏来源统计 raw / alive / exported / residential 产出率，用于多源联邦优化。"""
    stats = {}

    def _bump(uri: str, field: str):
        src = RAW_SOURCE_MAP.get(uri)
        if not src:
            return
        rec = stats.setdefault(src, {"source": src, "raw": 0, "alive": 0, "exported": 0, "residential": 0})
        rec[field] += 1

    for u in raw_nodes:
        _bump(u, "raw")
    for r in test_results:
        if r.get("alive") and not r.get("is_stalled"):
            _bump(r.get("raw") or "", "alive")
    for n in exported_nodes:
        _bump(n.get("raw") or "", "exported")
    for n in residential_nodes:
        _bump(n.get("raw") or "", "residential")
    return sorted(stats.values(), key=lambda x: (-x["residential"], -x["exported"], -x["alive"]))


def _interleave_by_proto(items: list) -> list:
    if len(items) <= 2:
        return items
    buckets = {}
    for it in items:
        buckets.setdefault(it[4], []).append(it)
    out = []
    keys = list(buckets.keys())
    idx = 0
    while True:
        added = False
        for k in keys:
            b = buckets[k]
            if idx < len(b):
                out.append(b[idx])
                added = True
        if not added:
            break
        idx += 1
    return out


def _is_tg_fresh_source(src: str) -> bool:
    return bool(src) and (src == "collector://tg-fresh.txt.gz" or src.endswith("/collector-state/tg-fresh.txt.gz"))


def _build_tg_fresh_keys() -> set:
    keys = set()
    for u in TG_FRESH_RAW_URIS:
        p = parse_node_uri(u)
        if p:
            ob, srv, pt, pr = p
            keys.add(((srv or "").lower(), pt, pr, cred_fingerprint(ob, pr)))
    return keys


def _queue_summary_tiers(candidates: list, key_by_raw: dict, res_state_keys: set, prev_alive_keys: set, seen_map: dict):
    global TG_FRESH_KEYS
    tg_expand = os.environ.get("FREESUB_TG_EXPAND", "1" if FREESUB_TG_EXPAND else "0") != "0"
    TG_FRESH_KEYS = _build_tg_fresh_keys() if tg_expand and TG_FRESH_RAW_URIS else set()

    tier_res_prev, tier_live, tier_airport, tier_vpngate, tier_hot, tier_tg_fresh, tier_rest = [], [], [], [], [], [], []
    for it in candidates:
        k = key_by_raw.get(it[0])
        if k in res_state_keys:
            RES_HINT_RAWS.add(it[0])
            tier_res_prev.append(it)
        elif k in prev_alive_keys:
            tier_live.append(it)
        elif k in AIRPORT_KEYS or it[0] in AIRPORT_RAW_URIS:
            tier_airport.append(it)
        elif it[4] == "openvpn":
            tier_vpngate.append(it)
        elif len(seen_map.get(k, ())) >= 2:
            tier_hot.append(it)
        elif tg_expand and (it[0] in TG_FRESH_RAW_URIS or (k and k in TG_FRESH_KEYS)):
            tier_tg_fresh.append(it)
        else:
            tier_rest.append(it)
    tier_hot.sort(key=lambda it: len(seen_map.get(key_by_raw.get(it[0]), ())), reverse=True)
    tier_tg_fresh = _interleave_by_proto(tier_tg_fresh)
    if len(tier_rest) > 1:
        shift = (datetime.now(timezone.utc).hour * 5000) % len(tier_rest)
        tier_rest = tier_rest[shift:] + tier_rest[:shift]
    priority_raws = {it[0] for it in (tier_res_prev + tier_live + tier_airport + tier_vpngate + tier_hot + tier_tg_fresh)}
    ordered = tier_res_prev + tier_live + tier_airport + tier_vpngate + tier_hot + tier_tg_fresh + tier_rest
    print(f"[*] 探测队列编排: 历史家宽 {len(tier_res_prev)} → 上轮活池 {len(tier_live)} → 机场专线 {len(tier_airport)} → VPN Gate {len(tier_vpngate)} → 多源热门 {len(tier_hot)} → TG新鲜 {len(tier_tg_fresh)} → 轮转增量 {len(tier_rest)}")
    return ordered, priority_raws


def main():
    global RES_HINT_RAWS, FUNNEL_STATS
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    t_start = time.time()
    print(f"==== 免费节点测活订阅池 v2 · 启动于 {datetime.now(timezone.utc).isoformat()} ====")
    ensure_directories()
    setup_environment()

    # 1. 抓取
    raw_nodes = fetch_raw_nodes()

    # 2. 解析
    candidates = []
    parse_fail = 0
    for uri in raw_nodes:
        parsed = parse_node_uri(uri)
        if not parsed:
            parse_fail += 1
            continue
        outbound, server, port, proto = parsed
        # 屏蔽占位/广告节点
        if BLACKLIST_NAME_HINTS.search(urllib.parse.unquote(uri.split("#", 1)[-1] if "#" in uri else "")):
            continue
        candidates.append((uri, outbound, server, port, proto))

    # 2.5 ★ 测前强去重 (完整指纹: 凭据 + 传输层 + TLS/Reality + 流控，避免不同参数误合并)
    seen_keys, deduped, key_by_raw, dup_count = {}, [], {}, 0
    for item in candidates:
        uri, outbound, server, port, proto = item
        key = (server.lower() if server else "", port, proto, cred_fingerprint(outbound, proto))
        if key in seen_keys:
            seen_keys[key].append(uri)  # 记录重复 URI, 测活后回填
            dup_count += 1
        else:
            seen_keys[key] = [uri]
            key_by_raw[uri] = key
            deduped.append(item)
    if dup_count:
        print(f"[*] 测前去重(完整指纹): {len(candidates)} → {len(deduped)} (剔除重复 {dup_count} — 结果将回填)")
    global AIRPORT_KEYS
    AIRPORT_KEYS = {k for k, uris in seen_keys.items() if any(u in AIRPORT_RAW_URIS for u in uris)}
    if AIRPORT_KEYS:
        print(f"[*] 机场来源标记(去重后): {len(AIRPORT_KEYS)} 个唯一节点 (总合计仍包含全部节点)")
    DEDUP_MAP = seen_keys  # 供测活后回填
    candidates = deduped

    proto_stat = {}
    for _, _, _, _, p in candidates:
        proto_stat[p] = proto_stat.get(p, 0) + 1
    print(f"[*] 解析成功(去重后): {len(candidates)} | 失败 {parse_fail} | 协议分布 {proto_stat}")

    if not candidates:
        print("[!] 无可测节点 (订阅源全部失效?) — 保留上次 output, 不覆盖订阅文件")
        return

    # 2.6 ★ 跨轮家宽记忆池 + 上一轮活池 + 机场专线 + 多源热度 + 其余轮转切片
    res_state = load_residential_state(RESIDENTIAL_STATE_PATH)
    res_state_keys = set()
    for sk in res_state.keys():
        parts = sk.split("|", 3)
        if len(parts) == 4:
            res_state_keys.add((parts[0], int(parts[1]) if parts[1].isdigit() else 0, parts[2], parts[3]))

    prev_alive_keys = set()
    prev_v2 = os.path.join(OUTPUT_DIR, "v2ray.txt")
    if os.path.exists(prev_v2):
        try:
            with open(prev_v2, "r", encoding="utf-8") as f:
                for u in extract_nodes_from_text(f.read()):
                    p = parse_node_uri(u)
                    if p:
                        ob, srv, pt, pr = p
                        prev_alive_keys.add(((srv or "").lower(), pt, pr, cred_fingerprint(ob, pr)))
        except Exception:
            pass

    candidates, priority_raws = _queue_summary_tiers(candidates, key_by_raw, res_state_keys, prev_alive_keys, DEDUP_MAP)

    # 3. 端口预检 + 离线 ASN 家宽预标 (反转漏斗)
    candidates = prefilter_candidates(candidates, priority_raws=priority_raws)

    # 4. 真实测活 (只测去重后的代表节点，受软时间预算保护，全部节点执行连续双 HTTPS 探测)
    deadline_ts = _budget_deadline(TOTAL_TIME_BUDGET_SEC, t_start)
    test_results = run_liveness_test(candidates, deadline_ts=deadline_ts, priority_raws=priority_raws)

    # 4.5 ★ 重复节点结果回填: 严格按完整 4 元组 key (含凭据+传输+TLS 指纹) 精确回填
    if DEDUP_MAP:
        result_by_key = {}
        for r in test_results:
            full_key = key_by_raw.get(r.get("raw"))
            if full_key:
                result_by_key[full_key] = r
        expanded = list(test_results)
        backfilled = 0
        for key, uris in DEDUP_MAP.items():
            if len(uris) <= 1:
                continue
            r = result_by_key.get(key)
            if not r or not r.get("alive"):
                continue
            for extra_uri in uris[1:]:
                clone = dict(r)
                clone["raw"] = extra_uri
                expanded.append(clone)
                backfilled += 1
        if backfilled:
            print(f"[+] 重复节点回填: +{backfilled} (精确指纹继承)")
        test_results = expanded

    # 5. ★ 家宽链式复测: 用最快存活节点做前置双跳复测家宽候选
    #    (模拟用户 v2rayN 链式场景, 双跳失败的家宽降级普通区 — 提高链式可用率)
    test_results = chain_retest(test_results)

    # 6. 分类 + 导出 (无真活节点或触发反雪崩收缩保护时保留上次 output, 不覆盖线上数据)
    if not test_results:
        print("[!] 全部节点测活失败 — 保留上次 output, 不覆盖订阅文件")
        return
    prev_export_count = load_previous_export_count(OUTPUT_DIR)
    prev_policy = load_filter_policy(OUTPUT_DIR)
    policy_changed = prev_policy.get("policy_version") != FILTER_POLICY_VERSION
    unique_nodes, residential, non_residential = classify_and_export(test_results)
    if not unique_nodes:
        print("[!] 分类后无存活节点 — 保留上次 output")
        return
    if policy_changed and prev_export_count >= MIN_SHRINK_FLOOR and len(unique_nodes) < prev_export_count * MIN_SHRINK_RATIO:
        print(f"[*] 筛选策略版本变更 ({prev_policy.get('policy_version') or 'legacy'} → {FILTER_POLICY_VERSION})，首轮放行收缩保护 ({prev_export_count} → {len(unique_nodes)})")
    shrink_hit, shrink_msg = check_shrink_guard(len(unique_nodes), prev_export_count, policy_changed=policy_changed)
    if shrink_hit:
        print(f"[!] 反雪崩保护触发: {shrink_msg}")
        return
    total, res, airport_cnt = export_all(unique_nodes, residential, non_residential)
    save_filter_policy(OUTPUT_DIR, exported_count=total)
    res_pool_size = update_residential_state(RESIDENTIAL_STATE_PATH, residential)
    source_yield = _compute_source_yield(raw_nodes, test_results, unique_nodes, residential)
    FUNNEL_STATS["res_state_pool_size"] = res_pool_size
    verify_errs = verify_output_artifacts(OUTPUT_DIR)
    if verify_errs:
        raise RuntimeError(f"产物一致性门禁失败 ({len(verify_errs)} 项): {verify_errs[:3]}")
    print("[+] 产物一致性门禁通过 ✅")
    update_readme(total, res, airport_cnt)


    # 统计报告与 e2e_test_report.json
    elapsed = time.time() - t_start
    by_type = {}
    for n in unique_nodes:
        by_type[n["net_type"]] = by_type.get(n["net_type"], 0) + 1
    by_proto = {}
    for n in unique_nodes:
        by_proto[n["proto"]] = by_proto.get(n["proto"], 0) + 1
    by_country = {}
    for n in unique_nodes:
        by_country[n["country"]] = by_country.get(n["country"], 0) + 1

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "policy_version": FILTER_POLICY_VERSION,
        "policy_min_speed_mbps": MIN_SPEED_MBPS,
        "policy_res_min_speed_mbps": RES_MIN_SPEED_MBPS,
        "policy_max_latency_ms": MAX_LATENCY_MS,
        "policy_max_fraud_score": MAX_FRAUD_SCORE,
        "policy_res_max_fraud_score": RES_MAX_FRAUD_SCORE,
        "elapsed_sec": round(elapsed, 2),
        "raw_fetched": len(raw_nodes),
        "deduped_candidates": len(candidates),
        "parse_fail": parse_fail,
        "liveness_passed": len(test_results),
        "unique_exported": len(unique_nodes),
        "residential_exported": len(residential),
        "airport_exported": airport_cnt,
        "mitm_dropped": sum(1 for r in test_results if r.get("mitm_risk")),
        "stalled_dropped": sum(1 for r in test_results if r.get("is_stalled")),
        "udp_ok_count": sum(1 for r in test_results if r.get("udp_ok")),
        "dns_ok_count": sum(1 for r in test_results if r.get("dns_ok")),
        "by_type": by_type,
        "by_proto": by_proto,
        "by_country": by_country,
        "funnel_stats": FUNNEL_STATS,
        "source_yield": source_yield[:40],
    }
    try:
        with open(os.path.join(OUTPUT_DIR, "e2e_test_report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 e2e_test_report.json 失败: {e}")

    print("\n===== 运行报告 =====")
    print(f"总耗时: {elapsed:.0f}s | 抓取 {len(raw_nodes)} → 解析成功 {len(candidates)} → 真活 {len(test_results)} → 去重后 {len(unique_nodes)} → 家宽 {len(residential)}")
    print(f"家宽漏斗埋点: {FUNNEL_STATS}")
    if source_yield:
        top_sy = [f"{s['source'].split('/')[-1]}(res={s['residential']},exp={s['exported']},raw={s['raw']})" for s in source_yield[:6] if s["residential"] > 0 or s["exported"] > 0]
        if top_sy:
            print("高产出源 Top6: " + ", ".join(top_sy))
    print(f"节点类型分布: {by_type}")
    print(f"协议分布(出库): {by_proto}")
    top_c = sorted(by_country.items(), key=lambda x: -x[1])[:10]
    print(f"国家 Top10: {top_c}")


def _prepare_candidates_pipeline():
    """共享的抓取 → 解析 → 完整指纹去重 → 分层队列编排逻辑 (单机与分片 prepare 共用)。"""
    global AIRPORT_KEYS, RES_HINT_RAWS
    raw_nodes = fetch_raw_nodes()
    candidates = []
    parse_fail = 0
    for uri in raw_nodes:
        parsed = parse_node_uri(uri)
        if not parsed:
            parse_fail += 1
            continue
        outbound, server, port, proto = parsed
        if BLACKLIST_NAME_HINTS.search(urllib.parse.unquote(uri.split("#", 1)[-1] if "#" in uri else "")):
            continue
        candidates.append((uri, outbound, server, port, proto))

    seen_keys, deduped, key_by_raw, dup_count = {}, [], {}, 0
    for item in candidates:
        uri, outbound, server, port, proto = item
        key = (server.lower() if server else "", port, proto, cred_fingerprint(outbound, proto))
        if key in seen_keys:
            seen_keys[key].append(uri)
            dup_count += 1
        else:
            seen_keys[key] = [uri]
            key_by_raw[uri] = key
            deduped.append(item)
    if dup_count:
        print(f"[*] 测前去重(完整指纹): {len(candidates)} → {len(deduped)} (剔除重复 {dup_count} — 结果将回填)")
    AIRPORT_KEYS = {k for k, uris in seen_keys.items() if any(u in AIRPORT_RAW_URIS for u in uris)}
    if AIRPORT_KEYS:
        print(f"[*] 机场来源标记(去重后): {len(AIRPORT_KEYS)} 个唯一节点 (总合计仍包含全部节点)")
    candidates = deduped

    proto_stat = {}
    for _, _, _, _, p in candidates:
        proto_stat[p] = proto_stat.get(p, 0) + 1
    print(f"[*] 解析成功(去重后): {len(candidates)} | 失败 {parse_fail} | 协议分布 {proto_stat}")

    res_state = load_residential_state(RESIDENTIAL_STATE_PATH)
    res_state_keys = set()
    for sk in res_state.keys():
        parts = sk.split("|", 3)
        if len(parts) == 4:
            res_state_keys.add((parts[0], int(parts[1]) if parts[1].isdigit() else 0, parts[2], parts[3]))

    prev_alive_keys = set()
    prev_v2 = os.path.join(OUTPUT_DIR, "v2ray.txt")
    if os.path.exists(prev_v2):
        try:
            with open(prev_v2, "r", encoding="utf-8") as f:
                for u in extract_nodes_from_text(f.read()):
                    p = parse_node_uri(u)
                    if p:
                        ob, srv, pt, pr = p
                        prev_alive_keys.add(((srv or "").lower(), pt, pr, cred_fingerprint(ob, pr)))
        except Exception:
            pass

    ordered, priority_raws = _queue_summary_tiers(candidates, key_by_raw, res_state_keys, prev_alive_keys, seen_keys)
    return raw_nodes, ordered, seen_keys, key_by_raw, priority_raws, parse_fail


def _key_to_str(key_tuple) -> str:
    srv, pt, pr, fp = key_tuple
    return f"{srv}|{pt}|{pr}|{fp}"


def _write_json_gz(path: str, payload) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def _read_json_gz(path: str):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def run_stage_prepare(shard_count: int, shard_dir: str) -> None:
    """阶段1 (CI prepare): 统一抓取、严格去重、分层编排并轮询切分为 N 片 gzip 分片。"""
    global RES_HINT_RAWS, FUNNEL_STATS
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    t_start = time.time()
    shard_count = max(1, int(shard_count))
    print(f"==== 分片准备阶段 prepare · {shard_count} 片 · {datetime.now(timezone.utc).isoformat()} ====")
    ensure_directories()
    os.makedirs(shard_dir, exist_ok=True)

    raw_nodes, candidates, seen_keys, key_by_raw, priority_raws, parse_fail = _prepare_candidates_pipeline()
    if not candidates:
        raise RuntimeError("无可测节点 (订阅源全部失效?) — 终止分片任务以保护线上 output")

    src_list = []
    src_idx_map = {}
    def _src_id(uri: str) -> int:
        s = RAW_SOURCE_MAP.get(uri) or ""
        if not s:
            return -1
        idx = src_idx_map.get(s)
        if idx is None:
            idx = len(src_list)
            src_idx_map[s] = idx
            src_list.append(s)
        return idx

    shards = [[] for _ in range(shard_count)]
    for i, (uri, ob, srv, pt, pr) in enumerate(candidates):
        k = key_by_raw.get(uri)
        is_air = bool(uri in AIRPORT_RAW_URIS or (k and k in AIRPORT_KEYS))
        shards[i % shard_count].append([
            uri, ob, srv, pt, pr,
            1 if uri in RES_HINT_RAWS else 0,
            1 if uri in priority_raws else 0,
            1 if is_air else 0,
            _src_id(uri),
        ])

    for si, items in enumerate(shards):
        _write_json_gz(os.path.join(shard_dir, f"shard-{si}.json.gz"), items)

    # 仅存储有重复的 extra URI，供 merge 阶段精确回填 (避免冗余体积)
    dedup_extra = {}
    for k, uris in seen_keys.items():
        if len(uris) > 1:
            dedup_extra[_key_to_str(k)] = uris[1:]

    raw_source_counts = {}
    for u in raw_nodes:
        s = RAW_SOURCE_MAP.get(u)
        if s:
            raw_source_counts[s] = raw_source_counts.get(s, 0) + 1

    meta = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "shard_count": shard_count,
        "raw_count": len(raw_nodes),
        "parse_fail": parse_fail,
        "deduped_count": len(candidates),
        "sources": src_list,
        "raw_source_counts": raw_source_counts,
        "dedup_extra": dedup_extra,
        "prepare_elapsed_sec": round(time.time() - t_start, 2),
    }
    _write_json_gz(os.path.join(shard_dir, "meta.json.gz"), meta)
    print(f"[+] prepare 完成 ({meta['prepare_elapsed_sec']}s): {len(candidates)} 唯一节点已均分至 {shard_count} 片 ({len(shards[0])} 条/片)")


def _enrich_shard_alive(alive_out: list, shard_index: int) -> dict:
    """在 probe-shard 内就地完成全量 IPPure 复核（零漏检）+ 独占网卡 30MB 实测速，
    让 merge-export 从 40m 压缩至 ~1.5-2m。"""
    if not alive_out:
        return {"shard_ippure_targets": 0, "shard_speed_targets": 0, "shard_speed_ok": 0}
    if not os.path.exists(_mihomo_exe()):
        raise RuntimeError(f"测活内核缺失，拒绝静默跳过 IPPure 与测速复核: {_mihomo_exe()}")

    country_reader = asn_reader = None
    openasn_reader = _open_openasn_db()
    try:
        country_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "Country.mmdb"))
        asn_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "ASN.mmdb"))
    except Exception:
        pass

    try:
        all_res_asns = _get_all_residential_asns()
        for r in alive_out:
            eip = r.get("exit_ip")
            cc = r.get("exit_country_online")
            asn = r.get("exit_asn_online")
            org = r.get("exit_asn_org_online")
            if isinstance(asn, str):
                m = re.match(r"AS(\d+)", asn)
                asn = int(m.group(1)) if m else None
            if country_reader and eip and (not cc or not asn):
                off_c, off_asn, off_org = offline_ip_lookup(eip, country_reader, asn_reader)
                cc = cc or off_c
                asn = asn or off_asn
                org = org or off_org
            r["country"] = (cc or "OTHER").upper()
            r["asn"] = asn
            r["org"] = org or ""
            r["fraud_score"] = -1
            # 仅做 O(1) CDN 段、OpenASN 与 ASN 黑白名单初标 (不跑慢速 rDNS，真实类型由随后 IPPure 唯一权威裁决)
            net_t, conf = "unknown", 30
            if eip:
                try:
                    ip_obj = ipaddress.ip_address(str(eip))
                    if any(ip_obj in net for net in CLOUDFLARE_IP_NETWORKS):
                        net_t, conf = "cdn", 100
                    elif any(ip_obj in net for net in CDN_IP_NETWORKS_EXTRA):
                        net_t, conf = "cdn", 95
                    elif isinstance(asn, int) and asn in DATACENTER_ASNS:
                        net_t, conf = "datacenter", 80
                    else:
                        ov = openasn_lookup_verdict(str(eip), openasn_reader)
                        if ov in ("hosting", "vpn", "enterprise_gateway"):
                            net_t, conf = "datacenter", 82
                        elif ov == "mobile":
                            net_t, conf = "mobile", 78
                        elif ov == "residential_isp" or (isinstance(asn, int) and asn in all_res_asns):
                            net_t, conf = "residential", 82
                except ValueError:
                    pass
            r["net_type"] = net_t
            r["confidence"] = conf
    finally:
        if country_reader:
            country_reader.close()
        if asn_reader:
            asn_reader.close()
        if openasn_reader:
            openasn_reader.close()

    # 1) 过滤明显不可用节点 (MITM / 弱加密 / >2000ms)，其余全部进入本分片 IPPure 全量复核
    ippure_targets = []
    for r in alive_out:
        if r.get("mitm_risk"):
            continue
        ob = r.get("outbound")
        if isinstance(ob, dict):
            sec_ok, insecure_tls, sec_reason = assess_node_security(ob, r.get("proto", ""))
            if not sec_ok:
                r["speed_probe_failed"] = True
                continue
            r["insecure_tls"] = insecure_tls
            if sec_reason:
                r["security_note"] = sec_reason
        lat = int(r.get("latency_ms") if r.get("latency_ms") is not None else 99999)
        if not (0 <= lat <= RES_MAX_LATENCY_MS):
            continue
        ippure_targets.append(r)

    if ippure_targets:
        probe_nodes_ippure(
            ippure_targets,
            label=f"shard-{shard_index} IPPure(全量无盲区)",
            deadline_ts=_budget_deadline(IPPURE_BUDGET_SEC),
        )
        for _ir in ippure_targets:
            _ir["ippure_attempted"] = True

    # 2) 按 IPPure 最新结论划分家宽/普通，剔除明显不达标节点后在本分片独占带宽实测速
    res_cands, non_res_cands = [], []
    for r in ippure_targets:
        is_res = (r.get("net_type") in ("residential", "mobile") and int(r.get("confidence") or 0) >= 60)
        lat = int(r.get("latency_ms") if r.get("latency_ms") is not None else 99999)
        fs = int(r.get("fraud_score") if r.get("fraud_score") is not None else -1)
        if is_res:
            if not (0 <= lat <= RES_MAX_LATENCY_MS) or (0 <= fs >= RES_MAX_FRAUD_SCORE):
                continue
            res_cands.append(r)
        else:
            if r.get("insecure_tls"):
                continue
            if not (0 <= lat <= MAX_LATENCY_MS) or (0 <= fs >= MAX_FRAUD_SCORE):
                continue
            non_res_cands.append(r)

    if res_cands or non_res_cands:
        probe_top_nodes_speed(
            res_cands,
            non_res_cands,
            deadline_ts=_budget_deadline(SPEED_PROBE_BUDGET_SEC),
        )

    spd_ok = sum(1 for r in (res_cands + non_res_cands) if r.get("speed_probed") and not r.get("speed_probe_failed"))
    return {
        "shard_ippure_targets": len(ippure_targets),
        "shard_speed_targets": len(res_cands) + len(non_res_cands),
        "shard_speed_ok": spd_ok,
    }


def run_stage_probe(shard_index: int, shard_dir: str, out_path: str) -> None:
    """阶段2 (CI probe-shard): 单台 Runner 并发预检与测活指定分片，仅输出存活结果。"""
    global RES_HINT_RAWS, FUNNEL_STATS
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    t_start = time.time()
    shard_path = os.path.join(shard_dir, f"shard-{shard_index}.json.gz")
    if not os.path.isfile(shard_path):
        raise FileNotFoundError(f"分片文件不存在: {shard_path}")
    print(f"==== 分片测活阶段 probe · shard {shard_index} · {datetime.now(timezone.utc).isoformat()} ====")
    ensure_directories()
    setup_environment()

    raw_items = _read_json_gz(shard_path)
    candidates = []
    priority_raws = set()
    meta_by_raw = {}
    for row in raw_items:
        uri, ob, srv, pt, pr, is_rh, is_pri, is_air, src_id = row
        candidates.append((uri, ob, srv, int(pt), pr))
        if is_rh:
            RES_HINT_RAWS.add(uri)
        if is_pri:
            priority_raws.add(uri)
        meta_by_raw[uri] = (bool(is_air), int(src_id))

    candidates = prefilter_candidates(candidates, priority_raws=priority_raws)
    shard_budget_sec = int(os.environ.get("FREESUB_SHARD_BUDGET_SEC", str(25 * 60)))
    deadline_ts = _budget_deadline(shard_budget_sec, t_start)
    results = run_liveness_test(candidates, deadline_ts=deadline_ts, priority_raws=priority_raws)

    alive_out = []
    for r in results:
        if not (r.get("alive") and not r.get("is_stalled")):
            continue
        uri = r.get("raw") or ""
        is_air, src_id = meta_by_raw.get(uri, (False, -1))
        rec = dict(r)
        rec["is_airport"] = is_air
        rec["src_id"] = src_id
        rec["is_res_hint"] = (uri in RES_HINT_RAWS)
        alive_out.append(rec)

    enrich_stats = _enrich_shard_alive(alive_out, shard_index)
    FUNNEL_STATS.update(enrich_stats)

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    _write_json_gz(out_path, alive_out)
    meta_out = out_path + ".meta.json"
    shard_meta = {
        "shard_index": shard_index,
        "input_count": len(raw_items),
        "prefilter_passed": len(candidates),
        "liveness_total": len(results),
        "alive_count": len(alive_out),
        "mitm_dropped": sum(1 for r in results if r.get("mitm_risk")),
        "stalled_dropped": sum(1 for r in results if r.get("is_stalled")),
        "elapsed_sec": round(time.time() - t_start, 2),
        "funnel_stats": FUNNEL_STATS,
    }
    with open(meta_out, "w", encoding="utf-8") as f:
        json.dump(shard_meta, f, ensure_ascii=False, indent=2)
    print(f"[+] shard {shard_index} 完成 ({shard_meta['elapsed_sec']}s): 输入 {len(raw_items)} → 预检 {len(candidates)} → 真活 {len(alive_out)} (bisect={FUNNEL_STATS.get('batch_bisect_fallbacks', 0)})")


def run_stage_merge(shard_dir: str, results_dir: str) -> None:
    """阶段3 (CI merge-export): 合并全部分片真活节点，执行回填/链式复测/IPPure/全量测速/导出。"""
    global AIRPORT_RAW_URIS, AIRPORT_KEYS, RAW_SOURCE_MAP, RES_HINT_RAWS, FUNNEL_STATS
    AIRPORT_RAW_URIS = set()
    AIRPORT_KEYS = set()
    RAW_SOURCE_MAP = {}
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    t_start = time.time()
    print(f"==== 分片汇总导出阶段 merge · {datetime.now(timezone.utc).isoformat()} ====")
    ensure_directories()
    setup_environment()

    partial_shards = False
    corrupt_shards = 0

    def _write_run_status(status: str, reason: str = "", exported: int = 0, residential: int = 0):
        try:
            os.makedirs(OUTPUT_DIR, exist_ok=True)
            with open(os.path.join(OUTPUT_DIR, "last_run_status.json"), "w", encoding="utf-8") as sf:
                json.dump({
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "status": status,
                    "reason": reason,
                    "exported": exported,
                    "residential": residential,
                    "partial_shards": partial_shards,
                    "corrupt_shards": corrupt_shards,
                }, sf, ensure_ascii=False, indent=2)
        except OSError:
            pass

    _write_run_status("running", "merge started")

    meta_path = os.path.join(shard_dir, "meta.json.gz")
    if not os.path.isfile(meta_path):
        _write_run_status("aborted_missing_meta", f"缺少 prepare 元数据: {meta_path}")
        raise FileNotFoundError(f"缺少 prepare 元数据: {meta_path}")
    meta = _read_json_gz(meta_path)
    src_list = meta.get("sources") or []
    dedup_extra = meta.get("dedup_extra") or {}
    raw_source_counts = meta.get("raw_source_counts") or {}
    raw_count = int(meta.get("raw_count") or 0)
    parse_fail = int(meta.get("parse_fail") or 0)
    deduped_count = int(meta.get("deduped_count") or 0)

    import glob as _glob
    res_files = sorted(_glob.glob(os.path.join(results_dir, "**", "result-*.json.gz"), recursive=True))
    meta_files = sorted(_glob.glob(os.path.join(results_dir, "**", "result-*.json.gz.meta.json"), recursive=True))
    expected_shards = int(meta.get("shard_count") or 0)
    print(f"[*] 发现 {len(res_files)} 个分片结果文件 (期望 {expected_shards})")
    if not res_files:
        _write_run_status("aborted_no_shards", "未发现任何分片结果文件")
        raise RuntimeError("未发现任何分片结果文件 — 中止合并并保留上次 output")
    partial_shards = expected_shards > 0 and len(res_files) < expected_shards
    if partial_shards and len(res_files) < max(1, int(expected_shards * MIN_SHARD_SUCCESS_RATIO)):
        _write_run_status("aborted_missing_shards", f"分片严重残缺 ({len(res_files)}/{expected_shards})")
        raise RuntimeError(f"分片严重残缺 ({len(res_files)}/{expected_shards} < {MIN_SHARD_SUCCESS_RATIO:.0%}) — 中止合并并保留上次 output")
    if partial_shards:
        print(f"[!] 告警: 部分分片缺失 ({len(res_files)}/{expected_shards})，继续汇总并在报告中标注 partial_shards=true")

    test_results = []
    agg_prefilter = {"prefilter_total": 0, "prefilter_passed": 0, "prefilter_dropped": 0,
                     "prefilter_res_hint_total": 0, "prefilter_res_hint_passed": 0, "prefilter_res_hint_dropped": 0,
                     "batch_bisect_fallbacks": 0, "concord_skipped_ports": 0,
                     "shard_ippure_targets": 0, "shard_speed_targets": 0, "shard_speed_ok": 0}
    shard_mitm = 0
    shard_stalled = 0
    for mp in meta_files:
        try:
            sm = json.load(open(mp, "r", encoding="utf-8"))
            shard_mitm += int(sm.get("mitm_dropped") or 0)
            shard_stalled += int(sm.get("stalled_dropped") or 0)
            fs = sm.get("funnel_stats") or {}
            for k in agg_prefilter:
                agg_prefilter[k] += int(fs.get(k) or 0)
        except Exception:
            pass
    FUNNEL_STATS.update(agg_prefilter)
    FUNNEL_STATS["shards_merged"] = len(res_files)
    FUNNEL_STATS["shards_expected"] = int(meta.get("shard_count") or 0)

    corrupt_shards = 0
    for rf in res_files:
        try:
            items = _read_json_gz(rf)
        except Exception as e:
            corrupt_shards += 1
            print(f"[!] 读取分片失败 {rf}: {e}")
            continue
        for r in items:
            uri = r.get("raw") or ""
            sid = int(r.get("src_id", -1))
            if 0 <= sid < len(src_list):
                RAW_SOURCE_MAP.setdefault(uri, src_list[sid])
            if r.get("is_airport"):
                AIRPORT_RAW_URIS.add(uri)
                ob = r.get("outbound")
                if isinstance(ob, dict):
                    AIRPORT_KEYS.add(((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(ob, r.get("proto", ""))))
            if r.get("is_res_hint"):
                RES_HINT_RAWS.add(uri)
            test_results.append(r)
    valid_shards = len(res_files) - corrupt_shards
    partial_shards = partial_shards or corrupt_shards > 0
    FUNNEL_STATS["shards_merged"] = valid_shards
    FUNNEL_STATS["corrupt_shards"] = corrupt_shards
    if corrupt_shards and expected_shards > 0 and valid_shards < max(1, int(expected_shards * MIN_SHARD_SUCCESS_RATIO)):
        _write_run_status("aborted_corrupt_shards", f"有效分片不足 ({valid_shards}/{expected_shards}, 损坏 {corrupt_shards})")
        raise RuntimeError(f"有效分片不足 ({valid_shards}/{expected_shards}, 损坏 {corrupt_shards}) — 中止合并并保留上次 output")

    print(f"[+] 分片汇总真活节点: {len(test_results)} (机场标记 {len(AIRPORT_RAW_URIS)} | 历史/ASN家宽预标 {len(RES_HINT_RAWS)} | 断流淘汰 {shard_stalled} | MITM {shard_mitm} | 二分回退 {agg_prefilter['batch_bisect_fallbacks']})")

    # 精确指纹回填
    if dedup_extra:
        result_by_k = {}
        for r in test_results:
            ob = r.get("outbound")
            if isinstance(ob, dict):
                ks = _key_to_str(((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(ob, r.get("proto", ""))))
                result_by_k[ks] = r
        expanded = list(test_results)
        backfilled = 0
        for ks, extra_uris in dedup_extra.items():
            r = result_by_k.get(ks)
            if not r or not r.get("alive"):
                continue
            for eu in extra_uris:
                clone = dict(r)
                clone["raw"] = eu
                expanded.append(clone)
                backfilled += 1
        if backfilled:
            print(f"[+] 重复节点回填: +{backfilled} (精确指纹继承)")
        test_results = expanded

    if not test_results:
        _write_run_status("aborted_all_failed", "全部节点测活失败")
        raise RuntimeError("全部节点测活失败 — 保留上次 output")

    test_results = chain_retest(test_results)
    prev_export_count = load_previous_export_count(OUTPUT_DIR)
    prev_policy = load_filter_policy(OUTPUT_DIR)
    policy_changed = prev_policy.get("policy_version") != FILTER_POLICY_VERSION
    unique_nodes, residential, non_residential = classify_and_export(test_results)
    if not unique_nodes:
        _write_run_status("aborted_no_alive", "分类后无存活节点")
        raise RuntimeError("分类后无存活节点 — 保留上次 output")
    if policy_changed and prev_export_count >= MIN_SHRINK_FLOOR and len(unique_nodes) < prev_export_count * MIN_SHRINK_RATIO:
        print(f"[*] 筛选策略版本变更 ({prev_policy.get('policy_version') or 'legacy'} → {FILTER_POLICY_VERSION})，首轮放行收缩保护 ({prev_export_count} → {len(unique_nodes)})")
    shrink_ratio = round(len(unique_nodes) / prev_export_count, 3) if prev_export_count > 0 else 1.0
    FUNNEL_STATS["shrink_ratio"] = shrink_ratio
    FUNNEL_STATS["partial_shards"] = partial_shards
    shrink_hit, shrink_msg = check_shrink_guard(len(unique_nodes), prev_export_count, policy_changed=policy_changed)
    if shrink_hit:
        _write_run_status("aborted_shrink_guard", shrink_msg, len(unique_nodes), len(residential))
        raise RuntimeError(f"反雪崩保护触发: {shrink_msg}")
    total, res, airport_cnt = export_all(unique_nodes, residential, non_residential)
    save_filter_policy(OUTPUT_DIR, exported_count=total)
    FUNNEL_STATS["res_state_pool_size"] = update_residential_state(RESIDENTIAL_STATE_PATH, residential)

    # 基于 meta.raw_source_counts 汇总 source_yield
    sy_map = {src: {"source": src, "raw": cnt, "alive": 0, "exported": 0, "residential": 0} for src, cnt in raw_source_counts.items()}
    for r in test_results:
        s = RAW_SOURCE_MAP.get(r.get("raw") or "")
        if s and r.get("alive") and not r.get("is_stalled"):
            sy_map.setdefault(s, {"source": s, "raw": 0, "alive": 0, "exported": 0, "residential": 0})["alive"] += 1
    for n in unique_nodes:
        s = RAW_SOURCE_MAP.get(n.get("raw") or "")
        if s:
            sy_map.setdefault(s, {"source": s, "raw": 0, "alive": 0, "exported": 0, "residential": 0})["exported"] += 1
    for n in residential:
        s = RAW_SOURCE_MAP.get(n.get("raw") or "")
        if s:
            sy_map.setdefault(s, {"source": s, "raw": 0, "alive": 0, "exported": 0, "residential": 0})["residential"] += 1
    source_yield = sorted(sy_map.values(), key=lambda x: (-x["residential"], -x["exported"], -x["alive"]))
    tg_fresh_stats = {"raw": 0, "alive": 0, "exported": 0, "residential": 0}
    for s_row in source_yield:
        if _is_tg_fresh_source(s_row["source"]):
            for fld in ("raw", "alive", "exported", "residential"):
                tg_fresh_stats[fld] += int(s_row.get(fld) or 0)

    verify_errs = verify_output_artifacts(OUTPUT_DIR)
    if verify_errs:
        _write_run_status("aborted_verify_failed", "; ".join(verify_errs[:3]), total, res)
        raise RuntimeError(f"产物一致性门禁失败 ({len(verify_errs)} 项): {verify_errs[:3]}")
    print("[+] 产物一致性门禁通过 ✅")
    update_readme(total, res, airport_cnt)
    _write_run_status("ok", "", total, res)

    elapsed = time.time() - t_start
    by_type, by_proto, by_country = {}, {}, {}
    for n in unique_nodes:
        by_type[n["net_type"]] = by_type.get(n["net_type"], 0) + 1
        by_proto[n["proto"]] = by_proto.get(n["proto"], 0) + 1
        by_country[n["country"]] = by_country.get(n["country"], 0) + 1

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "sharded",
        "policy_version": FILTER_POLICY_VERSION,
        "policy_min_speed_mbps": MIN_SPEED_MBPS,
        "policy_res_min_speed_mbps": RES_MIN_SPEED_MBPS,
        "policy_max_latency_ms": MAX_LATENCY_MS,
        "policy_max_fraud_score": MAX_FRAUD_SCORE,
        "policy_res_max_fraud_score": RES_MAX_FRAUD_SCORE,
        "elapsed_sec": round(elapsed, 2),
        "raw_fetched": raw_count,
        "deduped_candidates": deduped_count,
        "parse_fail": parse_fail,
        "liveness_passed": len(test_results),
        "unique_exported": len(unique_nodes),
        "residential_exported": len(residential),
        "airport_exported": airport_cnt,
        "mitm_dropped": shard_mitm,
        "stalled_dropped": shard_stalled,
        "udp_ok_count": sum(1 for r in test_results if r.get("udp_ok")),
        "dns_ok_count": sum(1 for r in test_results if r.get("dns_ok")),
        "by_type": by_type,
        "by_proto": by_proto,
        "by_country": by_country,
        "funnel_stats": FUNNEL_STATS,
        "tg_fresh_stats": tg_fresh_stats,
        "source_yield": source_yield[:40],
    }
    try:
        with open(os.path.join(OUTPUT_DIR, "e2e_test_report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 e2e_test_report.json 失败: {e}")

    print("\n===== 运行报告 (分片合并) =====")
    print(f"merge耗时: {elapsed:.0f}s | 抓取 {raw_count} → 解析成功 {deduped_count} → 真活 {len(test_results)} → 去重后 {len(unique_nodes)} → 家宽 {len(residential)}")
    print(f"家宽漏斗埋点: {FUNNEL_STATS}")
    if tg_fresh_stats["raw"] or tg_fresh_stats["alive"] or tg_fresh_stats["exported"]:
        print(f"TG新鲜来源转化: raw={tg_fresh_stats['raw']} → alive={tg_fresh_stats['alive']} → exported={tg_fresh_stats['exported']} → residential={tg_fresh_stats['residential']}")
    top_sy = [f"{s['source'].split('/')[-1]}(res={s['residential']},exp={s['exported']},raw={s['raw']})" for s in source_yield[:6] if s["residential"] > 0 or s["exported"] > 0]
    if top_sy:
        print("高产出源 Top6: " + ", ".join(top_sy))
    print(f"节点类型分布: {by_type}")
    print(f"协议分布(出库): {by_proto}")
    print(f"国家 Top10: {sorted(by_country.items(), key=lambda x: -x[1])[:10]}")


if __name__ == "__main__":
    if "--verify-output" in sys.argv:
        v_errs = verify_output_artifacts(OUTPUT_DIR)
        if v_errs:
            for e in v_errs:
                print(f"[!] {e}")
            sys.exit(1)
        print("[+] output 产物一致性校验通过 ✅")
        sys.exit(0)
    if "--stage" in sys.argv:
        import argparse as _ap
        p = _ap.ArgumentParser()
        p.add_argument("--stage", required=True, choices=["prepare", "probe", "merge"])
        p.add_argument("--shards", type=int, default=10)
        p.add_argument("--shard-index", type=int, default=0)
        p.add_argument("--shard-dir", default=os.path.join(RUNTIME_DIR, "shards"))
        p.add_argument("--results-dir", default=os.path.join(RUNTIME_DIR, "results"))
        p.add_argument("--out", default="")
        args = p.parse_args()
        if args.stage == "prepare":
            run_stage_prepare(args.shards, args.shard_dir)
        elif args.stage == "probe":
            out_file = args.out or os.path.join(args.results_dir, f"result-{args.shard_index}.json.gz")
            run_stage_probe(args.shard_index, args.shard_dir, out_file)
        elif args.stage == "merge":
            run_stage_merge(args.shard_dir, args.results_dir)
        sys.exit(0)
    main()
