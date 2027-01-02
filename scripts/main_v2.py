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
import math
import atexit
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
import zlib
import tempfile
import inspect
import threading
import subprocess
import ipaddress
import urllib.parse
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED

try:
    import requests
    import urllib3
    import yaml
    import maxminddb
except ImportError as e:
    print(f"[!] 缺少依赖: {e} — 请先 pip install -r requirements.txt")
    sys.exit(1)

import vpngate_source as vgs


def _env_int(name: str, default: int, min_value: int = None) -> int:
    """容错解析整数环境变量: 非法/空值/低于下限时回退默认值, 避免模块导入阶段崩溃。"""
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError, OverflowError):
        print(f"[!] 环境变量 {name}={raw!r} 非法，回退默认 {default}")
        return default
    if min_value is not None and val < min_value:
        print(f"[!] 环境变量 {name}={val} 小于下限 {min_value}，回退默认 {default}")
        return default
    return val


def _env_float(name: str, default: float, min_value: float = None) -> float:
    """容错解析浮点环境变量: 非法/非有限/低于下限时回退默认值。"""
    raw = os.environ.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError, OverflowError):
        print(f"[!] 环境变量 {name}={raw!r} 非法，回退默认 {default}")
        return default
    if not math.isfinite(val):
        print(f"[!] 环境变量 {name}={raw!r} 非有限值，回退默认 {default}")
        return default
    if min_value is not None and val < min_value:
        print(f"[!] 环境变量 {name}={val} 小于下限 {min_value}，回退默认 {default}")
        return default
    return val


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
    # ===== 2026-12-29 实测增量源 (仅拉取订阅 URL; 不信任上游 isp 标签, 家宽仍以 IPPure 为准) =====
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/network/isp/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/protocol/hysteria2/v2ray-base64-0001.txt",
    "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/v2ray/all.txt",
    "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clash/cn.yaml",
    "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt",
    "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt",
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_BASE64.txt",
]
# ===== 经真实 TLS 握手实测的 HTTPS 代理专项列表 (仅解析 IP:PORT 或 https://IP:PORT; 不放开自由文本正则) =====
HTTPS_PROXY_LIST_URLS = [
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt",
    "https://raw.githubusercontent.com/databay-labs/free-proxy-list/master/https.txt",
    "https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/https.txt",
    # 2027-01-02 实测可用增量源 (均逐行 IP:PORT 且维护活跃, 已用 _extract_https_proxy_list_nodes 校验)
    "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/https.txt",
    "https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt",
    "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/HTTPS_RAW.txt",
    "https://cdn.jsdelivr.net/gh/ErcinDedeoglu/proxies@main/proxies/https.txt",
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
_FUNNEL_LOCK = threading.Lock()


def _funnel_set(key: str, val) -> None:
    with _FUNNEL_LOCK:
        FUNNEL_STATS[key] = val


def _funnel_inc(key: str, delta: int = 1) -> None:
    with _FUNNEL_LOCK:
        FUNNEL_STATS[key] = FUNNEL_STATS.get(key, 0) + delta


def _funnel_update(mapping: dict) -> None:
    with _FUNNEL_LOCK:
        FUNNEL_STATS.update(mapping)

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
    "https://ipwho.is/",                               # HTTPS: ip/country_code/connection.asn/org/isp
]
DEFAULT_LIVENESS_URLS = [            # 活性探测目标池默认值 (全部强制 HTTPS，覆盖多家独立 CDN/厂商, 防单目标被封整池误杀)
    "https://www.gstatic.com/generate_204",                  # Google gstatic: 204 空体
    "https://cp.cloudflare.com/generate_204",                # Cloudflare: 204 空体
    "https://connectivitycheck.gstatic.com/generate_204",    # Google 备用接入点: 204 空体
    "https://captive.apple.com/hotspot-detect.html",         # Apple: 200 极小成功页
    "https://www.apple.com/library/test/success.html",       # Apple: 200 极小成功页
    "https://detectportal.firefox.com/success.txt",          # Mozilla: 200 8 字节
    "https://connectivity-check.ubuntu.com/",                # Canonical: 204 空体
]


def _load_liveness_urls() -> list:
    """读取环境变量 FREESUB_LIVENESS_URLS (逗号分隔) 覆盖目标池; 只接受 https:// 并去重, 非法时回退默认池。"""
    raw = os.environ.get("FREESUB_LIVENESS_URLS", "")
    urls = []
    for part in str(raw or "").split(","):
        u = part.strip()
        if u.startswith("https://") and u not in urls:
            urls.append(u)
    return urls or list(DEFAULT_LIVENESS_URLS)


LIVENESS_URLS = _load_liveness_urls()
# A1 单节点活性探测总时长上限 (秒): 首击宽超时 + 3 次窄重试的预算, 防止死节点在 7 目标池上逐目标累加超时拖慢整池; 0=不限
LIVENESS_MAX_TOTAL_SEC = _env_float("FREESUB_LIVENESS_MAX_TOTAL_SEC", 13.0, min_value=0.0)
# 中国大陆目标二段延迟复测 URL (独立于 LIVENESS_URLS，不改变主活性探测全 HTTPS 门禁)
CN_LIVENESS_URLS = [
    "https://connectivitycheck.platform.hicloud.com/generate_204",
    "http://connect.rom.miui.com/generate_204",
    "http://wifi.vivo.com.cn/generate_204",
]
CN_RETEST_TIMEOUT = _env_float("FREESUB_CN_RETEST_TIMEOUT", 4.0, min_value=0.0)
CN_RETEST_MAX_NODES = _env_int("FREESUB_CN_RETEST_MAX_NODES", 512, min_value=0)
CN_RETEST_BUDGET_SEC = _env_int("FREESUB_CN_RETEST_BUDGET_SEC", 180, min_value=0)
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
TOTAL_TIME_BUDGET_SEC = _env_int("FREESUB_TIME_BUDGET_SEC", 85 * 60, min_value=0)  # 测活阶段 85 分钟软预算 (适配 2h 调度，留 ~35m 给后半程，0=不限时)

# 反雪崩/防收缩保护与严格质量/全量实测速阈值
MIN_SHRINK_RATIO      = 0.4         # 本轮存活 < 上轮 40% 且上轮 >= 30 时拒绝覆盖
MIN_SHRINK_FLOOR      = 30
MIN_SPEED_MBPS        = _env_float("FREESUB_MIN_SPEED_MBPS", 20.0, min_value=0.0)      # 普通/机场硬门槛 (>=20 Mbps = 2.5 MB/s)
RES_MIN_SPEED_MBPS    = _env_float("FREESUB_RES_MIN_SPEED_MBPS", 0.5, min_value=0.0)   # 稀缺家宽独立门槛 (默认 >=0.5 Mbps)
MAX_LATENCY_MS        = _env_int("FREESUB_MAX_LATENCY_MS", 800, min_value=1)         # 普通/机场最大中位延迟 (ms)
RES_MAX_LATENCY_MS    = _env_int("FREESUB_RES_MAX_LATENCY_MS", 2000, min_value=1)    # 稀缺家宽最大中位延迟 (ms)
MAX_FRAUD_SCORE       = _env_int("FREESUB_MAX_FRAUD_SCORE", 70, min_value=0)         # 普通/机场风控剔除阈值 (fraud >= 70 丢弃)
RES_MAX_FRAUD_SCORE   = _env_int("FREESUB_RES_MAX_FRAUD_SCORE", 90, min_value=0)     # 稀缺家宽宽松风控阈值 (仅剔除 fraud >= 90，确认真家宽优先)
# A3 抖动评分参数 (单位 ms): 仅当 jitter_ms > JITTER_FREE_MS 才按每 ms 线性扣分并封顶。
# 默认温和: 20ms 内免罚、0.5 分/ms、最多扣 60 分 (延迟+速度合计约 600 分, 占比 <10%), 避免大面积误伤正常跨境节点;
# 无 jitter_ms 数据的节点不奖不罚 (中性)。
JITTER_FREE_MS        = _env_float("FREESUB_JITTER_FREE_MS", 20.0, min_value=0.0)
JITTER_PENALTY_PER_MS = _env_float("FREESUB_JITTER_PENALTY_PER_MS", 0.5, min_value=0.0)
JITTER_MAX_PENALTY    = _env_float("FREESUB_JITTER_MAX_PENALTY", 60.0, min_value=0.0)
SPEED_PROBE_TOP_N     = 0           # 0 = 不截断，对全部通过硬过滤的候选做统一实测速
SPEED_PROBE_BYTES     = 30_000_000  # 30MB 高上限 (3.5s 内不限速，可实测 60-100+ Mbps)
SPEED_PROBE_TIMEOUT   = 3.5         # 单节点实测速窗口 (秒)
RES_SPEED_PROBE_TIMEOUT = 6.0       # 稀缺家宽候选实测速窗口 (秒，多源重试降低误杀)
SPEED_PROBE_WORKERS   = 16          # 并发测速上限 (兼顾吞吐与 Runner 网卡稳定)
SPEED_PROBE_BUDGET_SEC = _env_int("FREESUB_SPEED_PROBE_BUDGET_SEC", 0, min_value=0)  # 0 = 不限时，跑完为止
IPPURE_INFO_URL       = "https://my.ippure.com/v1/info"
IPPURE_TIMEOUT        = 5.0
IPPURE_MAX_ATTEMPTS   = 3
IPPURE_WORKERS        = 16
IPPURE_BUDGET_SEC     = _env_int("FREESUB_IPPURE_BUDGET_SEC", 0, min_value=0)  # 0 = 不限时，但受 job 级总预算约束
SHARD_JOB_BUDGET_SEC  = _env_int("FREESUB_SHARD_JOB_BUDGET_SEC", 32 * 60, min_value=0)  # probe-shard job 总上限 (job timeout 35m)
MERGE_JOB_BUDGET_SEC  = _env_int("FREESUB_MERGE_JOB_BUDGET_SEC", 26 * 60, min_value=0)  # merge-export job 总上限 (job timeout 30m)
SHARD_POST_RESERVE_SEC = _env_int("FREESUB_SHARD_POST_RESERVE_SEC", 3 * 60, min_value=0)  # probe 后处理 (写结果/上传 artifact) 预留
MERGE_POST_RESERVE_SEC = _env_int("FREESUB_MERGE_POST_RESERVE_SEC", 4 * 60, min_value=0)  # merge 后处理 (导出/README/校验/提交) 预留
DEFAULT_SHARD_COUNT = 14
PROBE_MAX_THREADS     = 128         # 单批并发探测线程上限 (防 2 批 × 256 线程叠加)
# A2 探测并发槽位: 排队超时未真正探测时记为 semaphore_timeout (0=不限制排队超时)
PROBE_SEMAPHORE_TIMEOUT = _env_float("FREESUB_PROBE_SEMAPHORE_TIMEOUT", 30.0, min_value=0.0)
_PROBE_SLOT_SEM = threading.BoundedSemaphore(max(1, MAX_WORKERS_TEST))
BISECT_SPLIT_THRESHOLD = 4          # 二分回退: 超过该数量继续对半拆分, 否则单节点并行
FREESUB_ENABLE_IPPURE = os.environ.get("FREESUB_ENABLE_IPPURE", "1") != "0"
FILTER_POLICY_VERSION = f"v2-spd{MIN_SPEED_MBPS:g}-res{RES_MIN_SPEED_MBPS:g}-lat{MAX_LATENCY_MS}-frd{MAX_FRAUD_SCORE}-rfrd{RES_MAX_FRAUD_SCORE}-ippure3"


def _budget_deadline(budget_sec: int, base_ts: float = None):
    """将预算秒数转为截止时间戳；<= 0 表示不限时 (None)。"""
    if budget_sec <= 0:
        return None
    return (time.time() if base_ts is None else base_ts) + budget_sec


def _cap_deadline(deadline_ts, overall_deadline_ts, share: float = 1.0):
    """把一个阶段截止时间同时约束在 job 级总截止时间以内 (share = 最多可用的剩余时间比例)。"""
    if overall_deadline_ts is None:
        return deadline_ts
    rem = max(0.0, overall_deadline_ts - time.time())
    cap_ts = time.time() + rem * share
    if deadline_ts is None:
        return cap_ts
    return min(deadline_ts, cap_ts)


def _safe_latency_ms(node) -> int:
    v = node.get("latency_ms") if isinstance(node, dict) else None
    if isinstance(v, bool):
        return 99999
    if isinstance(v, str):
        s = v.strip()
        if not s or len(s) > 20:
            return 99999
        try:
            v = float(s)
        except (TypeError, ValueError, OverflowError):
            return 99999
    if not isinstance(v, (int, float)):
        return 99999
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return 99999
    if not math.isfinite(f) or f < 0 or f > 10_000_000:
        return 99999
    return int(f)


def _jitter_from_timestamps(ts_list) -> float:
    """A3: 由 chunk 到达时间戳序列计算抖动 (相邻间隔标准差, 单位 ms); 样本不足返回 None。"""
    try:
        if not ts_list or len(ts_list) < 3:
            return None
        intervals = []
        for i in range(1, len(ts_list)):
            dt_ms = (ts_list[i] - ts_list[i - 1]) * 1000.0
            if dt_ms >= 0 and math.isfinite(dt_ms):
                intervals.append(dt_ms)
        if len(intervals) < 2:
            return None
        mean = sum(intervals) / len(intervals)
        var = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        return round(math.sqrt(var), 2)
    except Exception:
        return None


def _normalize_country_code(cc) -> str:
    s = str(cc or "").strip().upper()
    return s if re.fullmatch(r"[A-Z]{2}", s) else "OTHER"


def _write_atomic_json(path: str, payload, indent: int = 2) -> None:
    """原子写 JSON (同目录临时文件 + os.replace), 避免中途被杀留下半截文件。"""
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=indent)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

# ══════════════════════════════════════════════════════════════════
# 出口 IP 情报 (本地离线兜底)
# ══════════════════════════════════════════════════════════════════

# Cloudflare 官方 Anycast 全网段 (命中即 CDN 任播, 绝非家宽)
CLOUDFLARE_IP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
    "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
    "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/12",
    "172.64.0.0/13","131.0.72.0/22",
    # IPv6
    "2606:4700::/32","2803:f800::/32","2400:cb00::/32","2405:b500::/32",
    "2405:8100::/32","2a06:98c0::/29","2c0f:f248::/32",
)]

# Google / Fastly / Akamai 等常见 CDN 与云入口段 (命中即标 CDN/机房)
CDN_IP_NETWORKS_EXTRA = [ipaddress.ip_network(n) for n in (
    # Google
    "8.8.4.0/24","8.8.8.0/24","8.34.208.0/20","8.35.192.0/20","34.64.0.0/10","35.184.0.0/13",
    "35.192.0.0/14","35.196.0.0/15","35.200.0.0/13","35.216.0.0/15","35.220.0.0/14",
    "64.15.112.0/20","64.233.160.0/19","66.102.0.0/20","66.249.64.0/19","72.14.192.0/18",
    "74.125.0.0/16","108.177.0.0/17","142.250.0.0/15","172.217.0.0/16","173.194.0.0/16",
    "209.85.128.0/17","216.58.192.0/19","216.239.32.0/19",
    "2001:4860::/32","2607:f8b0::/32",
    # Fastly
    "23.235.32.0/20","43.249.72.0/22","103.244.50.0/24","103.245.222.0/23",
    "104.156.80.0/20","140.248.64.0/18","146.75.0.0/16","151.101.0.0/16",
    "157.52.64.0/18","167.82.0.0/17","199.232.0.0/16","204.129.196.0/22",
    "2a04:4e40::/32","2a04:4e42::/32",
    # Akamai (核心段)
    "23.32.0.0/13","23.64.0.0/14","23.192.0.0/11","23.197.0.0/16",
    "95.100.0.0/15","104.64.0.0/10","184.24.0.0/13","184.84.0.0/14",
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
    "zenlayer", "zencom", "g-core", "gcore", "netcup", "colocrossing",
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
    "anytls": "AnyTLS", "http": "HTTPS", "socks5": "SOCKS5",
}


# 方案 A 预算保护: HTTPS 与 SOCKS5 独立配额 (防止海量开放 SOCKS5 稀释稀缺 HTTPS / 认证 SOCKS5; 0=不限)
# 2027-01-02 扩池: 新增 4 个实测可用 HTTPS 列表源后单轮原始 HTTPS 候选约 8600 条, 默认配额提升至 40000 (留 ~4.6x 增长余量;
# 40k 节点按 256/批 × 2 并发批估算最坏探测耗时约 10 分钟, 仍在 85 分钟总预算内)。SOCKS5 同步 150000 → 200000。
MAX_HTTPS_CANDIDATES = _env_int("FREESUB_MAX_HTTPS_CANDIDATES", 40000, min_value=0)
MAX_SOCKS5_CANDIDATES = _env_int("FREESUB_MAX_SOCKS5_CANDIDATES", 200000, min_value=0)
# 独立 HTTPS/SOCKS5 专区策略 (不放宽全量主池标准; 仅对已完成双 HTTPS 防 MITM 校验且通过的自签代理标 ⚠TLS 后排)
SOCKS_HTTPS_ALLOW_INSECURE_TLS = os.environ.get("FREESUB_SOCKS_HTTPS_ALLOW_INSECURE_TLS", "1") != "0"
SOCKS_HTTPS_MIN_SPEED_MBPS = _env_float("FREESUB_SOCKS_HTTPS_MIN_SPEED_MBPS", 5.0, min_value=0.0)
# 专区候选独立测速配额与预算切片 (避免海量开放 HTTPS/SOCKS5 挤占主池/家宽测速名额)
# 随 HTTPS 检测池扩大同步放宽: 2000 → 6000 节点, 180s → 360s (不改动主池 MIN_SPEED_MBPS 门槛)
SOCKS_HTTPS_SPEED_MAX_NODES = _env_int("FREESUB_SOCKS_HTTPS_SPEED_MAX_NODES", 6000, min_value=0)
SOCKS_HTTPS_SPEED_BUDGET_SEC = _env_int("FREESUB_SOCKS_HTTPS_SPEED_BUDGET_SEC", 360, min_value=0)
# A4 批内入池闸门 (纯本轮零状态, 0=关闭/不限): 仅约束新增/普通层, 高优先层豁免
PROBE_ENDPOINT_MAX_PER_ROUND = _env_int("FREESUB_ENDPOINT_MAX_PER_ROUND", 3, min_value=0)
PROBE_LOW_YIELD_PROTO_QUOTA = _env_int("FREESUB_LOW_YIELD_PROTO_QUOTA", 2000, min_value=0)
LOW_YIELD_PROTOCOLS = {"ss", "shadowsocks", "ssr", "socks5", "tuic", "anytls", "hysteria2"}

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
    "TJ": "塔吉克斯坦 (Tajikistan)", "TM": "土库曼斯坦 (Turkmenistan)", "AL": "阿尔巴尼亚 (Albania)",
    "MK": "北马其顿 (North Macedonia)", "UY": "乌拉圭 (Uruguay)",
    "OTHER": "其他地区 (Other)",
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
    data = data.lstrip("\ufeff").strip()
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
_PEER_RECORD = threading.local()


def _socks_proxy_peer_host(conn, sock=None) -> str:
    """SOCKS 代理对端地址: PySocks getpeername() 返回目标地址, 必须从连接选项/代理套接字取代理地址。"""
    opts = getattr(conn, "_socks_options", None)
    if isinstance(opts, dict):
        host = opts.get("proxy_host")
        if host:
            return str(host)
    pc = getattr(sock, "_proxyconn", None) if sock is not None else None
    if pc is not None:
        try:
            peer = pc.getpeername()
            if peer:
                return str(peer[0])
        except Exception:
            pass
    return ""


def _record_connection_peer(conn, sock, via_proxy=None) -> None:
    try:
        peer = sock.getpeername()
        peer_ip = str(peer[0]) if peer else ""
    except Exception:
        peer_ip = ""
    proxy_ip = _socks_proxy_peer_host(conn, sock) if via_proxy else ""
    if via_proxy:
        target_ip = peer_ip
        ip = proxy_ip or peer_ip
    else:
        target_ip = ""
        ip = peer_ip
    if not ip:
        return
    try:
        host = str(getattr(conn, "host", "") or "").lower()
        port = int(getattr(conn, "port", 0) or 0)
        is_proxy = bool(getattr(conn, "proxy", None)) if via_proxy is None else bool(via_proxy)
        rec = {"ip": ip, "proxy": is_proxy, "host": host, "port": port}
        if target_ip:
            rec["target_ip"] = target_ip
        _PEER_RECORD.last = rec
        by_host = getattr(_PEER_RECORD, "by_host", None)
        if by_host is None:
            by_host = {}
            _PEER_RECORD.by_host = by_host
        if host:
            by_host[(host, port)] = rec
        req = getattr(_PEER_RECORD, "request", None)
        if req:
            by_host[(req[0], req[1])] = rec
        while len(by_host) > 256:
            by_host.pop(next(iter(by_host)))
    except Exception:
        pass


def _clear_peer_request() -> None:
    try:
        _PEER_RECORD.request = None
    except Exception:
        pass


def _set_peer_request(url: str) -> None:
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if port is None:
            port = 443 if (parsed.scheme or "").lower() == "https" else 80
        _PEER_RECORD.request = (host, int(port))
    except Exception:
        _PEER_RECORD.request = None


def _get_peer_record(url: str):
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if port is None:
            port = 443 if (parsed.scheme or "").lower() == "https" else 80
        by_host = getattr(_PEER_RECORD, "by_host", None)
        if by_host:
            rec = by_host.get((host, int(port)))
            if rec:
                return rec
        last = getattr(_PEER_RECORD, "last", None)
        if last and last.get("host") == host and int(last.get("port") or 0) == int(port):
            return last
    except Exception:
        pass
    return None


class _PeerRecordingHTTPConnection(urllib3.connection.HTTPConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _record_connection_peer(self, sock)
        return sock


class _PeerRecordingHTTPSConnection(urllib3.connection.HTTPSConnection):
    def _new_conn(self):
        sock = super()._new_conn()
        _record_connection_peer(self, sock)
        return sock


class _PeerRecordingHTTPConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    ConnectionCls = _PeerRecordingHTTPConnection


class _PeerRecordingHTTPSConnectionPool(urllib3.connectionpool.HTTPSConnectionPool):
    ConnectionCls = _PeerRecordingHTTPSConnection


_PEER_POOL_CLASSES = {
    "http": _PeerRecordingHTTPConnectionPool,
    "https": _PeerRecordingHTTPSConnectionPool,
}


class _PeerRecordingPoolManager(urllib3.PoolManager):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = dict(_PEER_POOL_CLASSES)


class _PeerRecordingProxyManager(urllib3.ProxyManager):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = dict(_PEER_POOL_CLASSES)


_SOCKS_PEER_MANAGER_CLS = None


def _socks_peer_manager_cls():
    global _SOCKS_PEER_MANAGER_CLS
    if _SOCKS_PEER_MANAGER_CLS is None:
        from urllib3.contrib import socks as _u3socks

        class _PeerSOCKSConnection(_u3socks.SOCKSConnection):
            def _new_conn(self):
                sock = super()._new_conn()
                _record_connection_peer(self, sock, via_proxy=True)
                return sock

        class _PeerSOCKSHTTPSConnection(_u3socks.SOCKSHTTPSConnection):
            def _new_conn(self):
                sock = super()._new_conn()
                _record_connection_peer(self, sock, via_proxy=True)
                return sock

        class _PeerSOCKSHTTPConnectionPool(_u3socks.SOCKSHTTPConnectionPool):
            ConnectionCls = _PeerSOCKSConnection

        class _PeerSOCKSHTTPSConnectionPool(_u3socks.SOCKSHTTPSConnectionPool):
            ConnectionCls = _PeerSOCKSHTTPSConnection

        class _PeerSOCKSProxyManager(_u3socks.SOCKSProxyManager):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.pool_classes_by_scheme = {
                    "http": _PeerSOCKSHTTPConnectionPool,
                    "https": _PeerSOCKSHTTPSConnectionPool,
                }

        _SOCKS_PEER_MANAGER_CLS = _PeerSOCKSProxyManager
    return _SOCKS_PEER_MANAGER_CLS


class _PeerRecordingHTTPAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = _PeerRecordingPoolManager(
            num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs
        )

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        if proxy in self.proxy_manager:
            return self.proxy_manager[proxy]
        if proxy.lower().startswith("socks"):
            try:
                manager_cls = _socks_peer_manager_cls()
            except Exception:
                return super().proxy_manager_for(proxy, **proxy_kwargs)
            username, password = requests.utils.get_auth_from_url(proxy)
            manager = self.proxy_manager[proxy] = manager_cls(
                proxy,
                username=username,
                password=password,
                num_pools=self._pool_connections,
                maxsize=self._pool_maxsize,
                block=self._pool_block,
                **proxy_kwargs,
            )
            return manager
        proxy_headers = self.proxy_headers(proxy)
        manager = self.proxy_manager[proxy] = _PeerRecordingProxyManager(
            proxy_url=proxy,
            proxy_headers=proxy_headers,
            num_pools=self._pool_connections,
            maxsize=self._pool_maxsize,
            block=self._pool_block,
            **proxy_kwargs,
        )
        return manager


def get_direct_session() -> requests.Session:
    """线程隔离的直连 Session (抓订阅源/下载数据库/IP情报/Scamalytics)"""
    sess = getattr(_THREAD_LOCAL, "direct_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = True
        sess.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        sess.mount("http://", _PeerRecordingHTTPAdapter())
        sess.mount("https://", _PeerRecordingHTTPAdapter())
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


_META_PROBE_EXECUTOR = None
_META_PROBE_LOCK = threading.Lock()


def _get_meta_probe_executor() -> ThreadPoolExecutor:
    """R4-15: 模块级共享元信息探测执行器, 避免每节点反复创建/销毁线程池。"""
    global _META_PROBE_EXECUTOR
    if _META_PROBE_EXECUTOR is None:
        with _META_PROBE_LOCK:
            if _META_PROBE_EXECUTOR is None:
                _META_PROBE_EXECUTOR = ThreadPoolExecutor(
                    max_workers=min(PROBE_MAX_THREADS * 4, 128), thread_name_prefix="meta-probe")
    return _META_PROBE_EXECUTOR


def _shutdown_meta_probe_executor() -> None:
    global _META_PROBE_EXECUTOR
    with _META_PROBE_LOCK:
        ex = _META_PROBE_EXECUTOR
        _META_PROBE_EXECUTOR = None
    if ex is not None:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            ex.shutdown(wait=False)
        except Exception:
            pass


atexit.register(_shutdown_meta_probe_executor)

# 兼容单线程调用保留的别名
DIRECT_SESSION = requests.Session()
DIRECT_SESSION.trust_env = True
DIRECT_SESSION.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
DIRECT_SESSION.mount("http://", _PeerRecordingHTTPAdapter())
DIRECT_SESSION.mount("https://", _PeerRecordingHTTPAdapter())

PROBE_SESSION = requests.Session()
PROBE_SESSION.trust_env = False
PROBE_SESSION.headers.update({"User-Agent": USER_AGENT})


MAX_FETCH_RESPONSE_BYTES = 32 * 1024 * 1024  # 32 MiB 单订阅响应硬上限
MAX_DOWNLOAD_FILE_BYTES = 200 * 1024 * 1024  # 200 MiB 外部数据库/内核硬上限
MAX_SECONDARY_AIRPORT_SUBS = 200
PREPARE_FETCH_BUDGET_SEC = _env_int("FREESUB_PREPARE_BUDGET_SEC", 10 * 60, min_value=0)
MIN_SHARD_SUCCESS_RATIO = 0.7
ALLOWED_FETCH_PORTS = {80, 443, 8080, 8443, 2052, 2082, 2086, 2095, 2053, 2083, 2087, 2096, 3000, 8000, 8880, 9000}


def _allowed_fetch_ports() -> set:
    raw = os.environ.get("FREESUB_ALLOWED_FETCH_PORTS", "")
    if raw:
        ports = set()
        for part in raw.split(","):
            part = part.strip()
            if part.isdigit() and 1 <= int(part) <= 65535:
                ports.add(int(part))
        if ports:
            return ports
    return ALLOWED_FETCH_PORTS


_BENCHMARK_NET_V4 = ipaddress.ip_network("198.18.0.0/15")  # RFC 2544 / fake-ip
_CGNAT_NET_V4 = ipaddress.ip_network("100.64.0.0/10")      # RFC 6598 CGNAT
_MULTICAST_NET_V4 = ipaddress.ip_network("224.0.0.0/4")
_MULTICAST_NET_V6 = ipaddress.ip_network("ff00::/8")


def _is_public_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in _BENCHMARK_NET_V4 or ip_obj in _CGNAT_NET_V4 or ip_obj in _MULTICAST_NET_V4
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _MULTICAST_NET_V6:
        return False
    return bool(ip_obj.is_global) and not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_safe_public_url(url: str, require_https: bool = False, reasons: list = None) -> bool:
    def _fail(reason: str) -> bool:
        if reasons is not None:
            reasons.append(reason)
        return False
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        scheme = (parsed.scheme or "").lower()
        port = parsed.port
        if port is None:
            port = 443 if scheme == "https" else 80
    except Exception:
        return _fail("invalid_url")
    if scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return _fail("scheme_or_credentials")
    if require_https and (scheme != "https" or port != 443):
        return _fail("https_required")
    if not (1 <= port <= 65535):
        return _fail("invalid_port")
    if port not in _allowed_fetch_ports():
        return _fail("port_not_allowed")
    host = parsed.hostname.lower().strip(".")
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return _fail("private_host")
    if is_ip_literal(host):
        return _is_public_ip(ipaddress.ip_address(host)) or _fail("private_ip")
    infos = []
    try:
        infos = _getaddrinfo_timeout(host, timeout=3.0, sem=_URL_VALIDATE_DNS_SEM)
        if not infos:
            # 首次解析可能被系统解析器冷启动/抖动拖超时: 重试一次并放宽超时,
            # 避免把合法公开源误判为 SSRF 不安全 URL 而整源跳过
            infos = _getaddrinfo_timeout(host, timeout=5.0, sem=_URL_VALIDATE_DNS_SEM)
    except Exception:
        infos = []
    if not infos:
        return _fail("dns_unresolved")
    for info in infos:
        addr_str = info[4][0]
        try:
            if not _is_public_ip(ipaddress.ip_address(addr_str)):
                return _fail("private_ip")
        except ValueError:
            return _fail("invalid_ip")
    return True


_ACTIVE_HTTP_RESPONSES = set()
_ACTIVE_HTTP_LOCK = threading.Lock()


def _response_socket(r):
    try:
        raw = getattr(r, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = getattr(conn, "sock", None) if conn is not None else None
        if sock is None:
            fp = getattr(raw, "_fp", None)
            inner = getattr(fp, "fp", None)
            raw_sock = getattr(inner, "raw", None)
            sock = getattr(raw_sock, "_sock", None)
        return sock
    except Exception:
        return None


def _response_via_proxy(r) -> bool:
    try:
        raw = getattr(r, "raw", None)
        conn = getattr(raw, "_connection", None)
        if conn is not None and (getattr(conn, "proxy", None) or getattr(conn, "_socks_options", None)):
            return True
    except Exception:
        pass
    return False


def _response_peer_ip(r, peer_record=None) -> str:
    try:
        raw = getattr(r, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = _response_socket(r)
        if conn is not None and getattr(conn, "_socks_options", None):
            proxy_ip = _socks_proxy_peer_host(conn, sock)
            if proxy_ip:
                return proxy_ip
        if sock is not None:
            peer = sock.getpeername()
            if peer:
                return str(peer[0])
    except Exception:
        pass
    if isinstance(peer_record, dict):
        ip = peer_record.get("ip")
        if ip:
            return str(ip)
    return ""


def _proxy_peer_allowed(peer: str) -> bool:
    if os.environ.get("FREESUB_ALLOW_REMOTE_PROXY", "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        ip_obj = ipaddress.ip_address(peer)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(ip_obj.is_loopback)
    except ValueError:
        return str(peer).lower() == "localhost"


def _assert_public_peer(r, url: str, peer_record=None, url_validated: bool = False) -> None:
    peer = _response_peer_ip(r, peer_record)
    close_resp = True
    try:
        if not peer:
            raise ValueError(f"SSRF blocked: unable to determine peer IP for {url[:80]}")
        via_proxy = _response_via_proxy(r) or bool(isinstance(peer_record, dict) and peer_record.get("proxy"))
        if via_proxy:
            # 代理场景校验的是"代理对端"策略; 目标地址安全由 URL 校验(DNS/字面量)承担
            if _proxy_peer_allowed(peer) and (url_validated or _is_safe_public_url(url)):
                close_resp = False
                return
            if _proxy_peer_allowed("127.0.0.1") and not _proxy_peer_allowed(peer):
                raise ValueError(
                    f"SSRF blocked non-loopback proxy {peer}; 设置 FREESUB_ALLOW_REMOTE_PROXY=1 可允许局域网/远程代理: {url[:80]}"
                )
            raise ValueError(f"SSRF blocked private peer {peer}: {url[:80]}")
        try:
            ok = _is_public_ip(ipaddress.ip_address(peer))
        except ValueError:
            ok = False
        if ok:
            close_resp = False
            return
        raise ValueError(f"SSRF blocked private peer {peer}: {url[:80]}")
    finally:
        if close_resp:
            try:
                r.close()
            except Exception:
                pass


def _set_response_timeout(r, timeout: float) -> None:
    try:
        sock = _response_socket(r)
        if sock is not None:
            sock.settimeout(max(0.05, float(timeout)))
    except Exception:
        pass


def _close_active_http_responses() -> None:
    with _ACTIVE_HTTP_LOCK:
        rs = list(_ACTIVE_HTTP_RESPONSES)
    for r in rs:
        try:
            r._freesub_aborted = True
        except Exception:
            pass
        try:
            r.close()
        except Exception:
            pass


MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
# 内置 collector 池 (本仓自有 Release `collector-state` 产物, 可信来源):
# 下载与解压上限单独放宽至 256 MiB, 防止 clean-high-signal.txt.gz (~123 MiB 解压) 被防弹上限误杀导致主池缺席
MAX_COLLECTOR_POOL_BYTES = 256 * 1024 * 1024


_COLLECTOR_STATE_PATH_PREFIX = "/krisxu23/FreeProxy-sub/releases/download/collector-state/"
_COLLECTOR_STATE_FILES = {"tg-fresh.txt.gz", "hot.txt.gz", "delta-added.txt.gz", "clean-high-signal.txt.gz"}


def _is_collector_state_url(url: str) -> bool:
    """是否为本仓 collector-state Release 池文件 URL (可信来源, 使用放宽上限)。"""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
    except Exception:
        return False
    if (parsed.scheme or "").lower() != "https" or (parsed.hostname or "").lower() != "github.com":
        return False
    if parsed.username or parsed.password:
        return False
    try:
        if parsed.port not in (None, 443):
            return False
    except ValueError:
        return False
    path = parsed.path or ""
    if not path.startswith(_COLLECTOR_STATE_PATH_PREFIX):
        return False
    return path[len(_COLLECTOR_STATE_PATH_PREFIX):] in _COLLECTOR_STATE_FILES


def _gunzip_limited(raw_bytes: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """限长 gzip 解压，防止压缩炸弹 OOM；支持多 member 串联 gzip，拒绝非 gzip 与截断流。"""
    if not raw_bytes or raw_bytes[:2] != b"\x1f\x8b":
        raise ValueError("not gzip data")
    out = bytearray()
    data = raw_bytes
    while data and data[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = data
        while chunk:
            part = d.decompress(chunk, max_bytes - len(out) + 1)
            out.extend(part)
            if len(out) > max_bytes:
                raise ValueError(f"gzip 解压输出超过上限 {max_bytes} bytes")
            chunk = d.unconsumed_tail
            if not chunk:
                break
        tail = d.flush()
        out.extend(tail)
        if len(out) > max_bytes:
            raise ValueError(f"gzip 解压输出超过上限 {max_bytes} bytes")
        if not d.eof:
            raise ValueError("truncated gzip stream")
        data = d.unused_data
    if data and any(data):
        raise ValueError("trailing garbage after gzip stream")
    del data
    res = bytes(out)
    out.clear()
    return res


def _response_body_text(r, url: str = "") -> str:
    """统一响应体解码: 仅按 gzip magic 解压，.gz 后缀但已被 Content-Encoding 解码时回退明文。"""
    max_bytes = MAX_COLLECTOR_POOL_BYTES if _is_collector_state_url(url) else MAX_DECOMPRESSED_BYTES
    raw = r.content or b""
    if raw[:2] == b"\x1f\x8b":
        decomp = _gunzip_limited(raw, max_bytes=max_bytes)
        del raw
        text = decomp.decode("utf-8", errors="ignore")
        del decomp
        return text
    del raw
    return r.text


def http_get(url: str, timeout: int = 15, headers: dict = None, max_bytes: int = MAX_FETCH_RESPONSE_BYTES,
             deadline: float = None, require_https: bool = False) -> requests.Response:
    h = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        h.update(headers)
    sess = get_direct_session()
    cur_url = url
    for _ in range(4):
        reasons = []
        if not _is_safe_public_url(cur_url, require_https=require_https, reasons=reasons):
            raise ValueError(f"SSRF blocked unsafe URL ({reasons[0] if reasons else 'unknown'}): {cur_url[:80]}")
        req_timeout = timeout
        if deadline is not None:
            rem = deadline - time.time()
            if rem <= 0:
                raise TimeoutError(f"http_get deadline exceeded: {cur_url[:80]}")
            req_timeout = max(0.1, min(float(timeout), rem))
        _set_peer_request(cur_url)
        try:
            r = sess.get(cur_url, timeout=req_timeout, headers=h, stream=True, allow_redirects=False)
        except Exception:
            _clear_peer_request()
            raise
        with _ACTIVE_HTTP_LOCK:
            _ACTIVE_HTTP_RESPONSES.add(r)
        try:
            _assert_public_peer(r, cur_url, _get_peer_record(cur_url), url_validated=True)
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
            raw = getattr(r, "raw", None)
            read1 = getattr(raw, "read1", None) if raw is not None else None
            use_iter = not callable(read1) and not (raw is not None and hasattr(raw, "read"))
            content_iter = r.iter_content(chunk_size=8192) if use_iter else None
            try:
                while True:
                    if deadline is not None:
                        rem = deadline - time.time()
                        if rem <= 0:
                            raise TimeoutError(f"http_get deadline exceeded while reading: {cur_url[:80]}")
                        _set_response_timeout(r, max(0.1, min(float(timeout), rem)))
                    try:
                        if callable(read1):
                            chunk = read1(8192, decode_content=True)
                        elif raw is not None and hasattr(raw, "read"):
                            chunk = raw.read(8192, decode_content=True)
                        else:
                            chunk = next(content_iter, b"")
                    except Exception as e:
                        if deadline is not None and time.time() >= deadline:
                            raise TimeoutError(f"http_get deadline exceeded while reading: {cur_url[:80]}") from e
                        raise
                    if not chunk:
                        if getattr(r, "_freesub_aborted", False):
                            raise TimeoutError(f"http_get aborted while reading: {cur_url[:80]}")
                        break
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise ValueError(f"Response exceeded {max_bytes} bytes")
            finally:
                r.close()
            r._content = bytes(buf)
            buf.clear()
            del buf
            return r
        finally:
            with _ACTIVE_HTTP_LOCK:
                _ACTIVE_HTTP_RESPONSES.discard(r)
            try:
                r.close()
            except Exception:
                pass
            _clear_peer_request()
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
                  max_bytes: int = MAX_DOWNLOAD_FILE_BYTES, expected_sha256: str = "",
                  max_age_sec: int = 0, deadline: float | None = None,
                  require_https: bool = False):
    """下载文件到本地; 分块流式 + 大小硬上限 + 可选 SHA256 + 原子替换 + 重试 + 镜像切换"""
    if os.path.isdir(dest):
        raise ValueError(f"下载目标为目录: {dest}")
    if os.path.isfile(dest) and os.path.getsize(dest) > 1024:
        fresh = True
        if max_age_sec > 0 and (time.time() - os.path.getmtime(dest)) > max_age_sec:
            fresh = False
        if fresh and (not expected_sha256 or _sha256_file(dest) == expected_sha256.lower()):
            return
        if not fresh:
            print(f"[*] 本地文件已过期，重新下载: {dest}")
        else:
            print(f"[!] 本地文件 SHA256 不匹配，重新下载: {dest}")
    # 镜像: github.com/OWNER/REPO/raw/... → cdn.jsdelivr.net/gh/OWNER/REPO@...
    mirrors = [url]
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/raw/(.+)$", url)
    if m:
        owner, repo, path = m.groups()
        mirrors.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo.replace('.git','')}@{path}")
    else:
        m_raw = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
        if m_raw:
            owner, repo, _branch, path = m_raw.groups()
            mirrors.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{_branch}/{path}")
    print(f"[*] 下载: {url}")
    tmp = f"{dest}.{os.getpid()}.{threading.get_ident()}.part"
    last_err = None
    for mirror in mirrors:
        for attempt in range(retries):
            try:
                cur_dl = mirror
                for _hop in range(4):
                    if deadline is not None:
                        rem = deadline - time.time()
                        if rem <= 0:
                            raise TimeoutError(f"下载超时: {mirror[:80]}")
                        eff_timeout = max(0.05, min(float(timeout), rem))
                    else:
                        eff_timeout = float(timeout)
                    if not _is_safe_public_url(cur_dl, require_https=require_https):
                        raise ValueError(f"SSRF blocked download URL: {cur_dl[:80]}")
                    _set_peer_request(cur_dl)
                    try:
                        r = get_direct_session().get(cur_dl, timeout=eff_timeout, stream=True,
                                                     allow_redirects=False, headers={"Accept": "*/*"})
                    except Exception:
                        _clear_peer_request()
                        raise
                    try:
                        _assert_public_peer(r, cur_dl, _get_peer_record(cur_dl), url_validated=True)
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
                                    if deadline is not None:
                                        rem = deadline - time.time()
                                        if rem <= 0:
                                            raise TimeoutError(f"下载超时: {mirror[:80]}")
                                        _set_response_timeout(r, max(0.05, min(float(timeout), rem)))
                                    if not chunk:
                                        continue
                                    written += len(chunk)
                                    if written > max_bytes:
                                        raise RuntimeError(f"下载体积超限: >{max_bytes} bytes")
                                    f.write(chunk)
                        break
                    finally:
                        _clear_peer_request()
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
                    # R4-20: 重试等待前检查 deadline, 预算不足则不再 sleep 直接退出
                    if deadline is not None and time.time() + wait >= deadline:
                        print(f"[!] 下载剩余预算不足，放弃重试: {str(e)[:70]}")
                        break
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


def _install_concord_exe(exe: str) -> None:
    system = "windows" if os.name == "nt" else "linux"
    if system == "windows":
        asset = f"concord-{CONCORD_ASSET_VERSION}-x86_64-pc-windows-msvc.zip"
    else:
        asset = f"concord-{CONCORD_ASSET_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
    tag_enc = urllib.parse.quote(CONCORD_VERSION, safe="")
    url = f"https://github.com/concord-net/concord/releases/download/{tag_enc}/{asset}"
    archive = os.path.join(RUNTIME_DIR, asset)
    expected_sha = CONCORD_SHA256[system]
    last_err = None
    dl_deadline = time.time() + 600
    for attempt in range(2):
        try:
            download_file(url, archive, expected_sha256=expected_sha, deadline=dl_deadline, require_https=True)
            actual_sha = _sha256_file(archive)
            if actual_sha != expected_sha:
                raise RuntimeError(f"Concord 压缩包 SHA256 校验失败: got={actual_sha}, expected={expected_sha}")
            last_err = None
            break
        except Exception as e:
            last_err = e
            try:
                if os.path.exists(archive):
                    os.remove(archive)
            except OSError:
                pass
            if attempt == 0:
                print(f"[!] Concord 压缩包下载/校验失败，清理后重试: {str(e)[:80]}")
    if last_err is not None:
        raise last_err
    tmp_exe = f"{exe}.part.{os.getpid()}"
    try:
        if system == "windows":
            with zipfile.ZipFile(archive) as z:
                target = next((n for n in z.namelist() if os.path.basename(n).lower() == "concord.exe"), None)
                if not target:
                    raise RuntimeError("Concord zip 中未找到 concord.exe")
                with z.open(target) as src, open(tmp_exe, "wb") as dst:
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
                with src, open(tmp_exe, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        os.chmod(tmp_exe, 0o755)
        os.replace(tmp_exe, exe)
    finally:
        if os.path.exists(tmp_exe):
            try:
                os.remove(tmp_exe)
            except OSError:
                pass
        try:
            os.remove(archive)
        except OSError:
            pass


def _concord_version_core(text: str) -> str:
    """提取版本号主体: 去掉前导 v 与 + 构建元数据, 仅匹配完整版本号边界。"""
    m = re.search(r"(?<![0-9A-Za-z.])v?(\d+(?:\.\d+)+)(?:\+[0-9A-Za-z.-]+)?(?![0-9A-Za-z.-])", str(text or ""))
    return m.group(1) if m else ""


def _verify_concord_exe(exe: str) -> str:
    ver = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
    if ver.returncode != 0:
        raise RuntimeError(f"concord --version 退出码异常: {ver.returncode}")
    lines = [ln.strip() for ln in ((ver.stdout or "") + "\n" + (ver.stderr or "")).splitlines() if ln.strip()]
    expected_core = _concord_version_core(CONCORD_VERSION)
    actual_line = ""
    actual_core = ""
    fallback_line = ""
    fallback_core = ""
    fallback_expected_line = ""
    fallback_expected_core = ""
    concord_line = ""
    concord_core = ""
    for idx, ln in enumerate(lines):
        stripped_parens = re.sub(r"\([^)]*\)", " ", ln)
        core = _concord_version_core(stripped_parens)
        m = re.match(r"(?i)^concord(?:\.exe)?(?:$|\s|v\d)", ln)
        is_concord = bool(m)
        if is_concord:
            rest = ln[m.end():].strip() if m else ""
            if not core and not rest and idx + 1 < len(lines):
                nxt = lines[idx + 1]
                nxt_core = _concord_version_core(re.sub(r"\([^)]*\)", " ", nxt))
                if nxt_core:
                    ln, core = nxt, nxt_core
            if not concord_line:
                concord_line, concord_core = ln, core
            if core and expected_core and core == expected_core:
                actual_line, actual_core = ln, core
                break
        elif core:
            if not fallback_line:
                fallback_line, fallback_core = ln, core
            if expected_core and core == expected_core and not fallback_expected_line:
                fallback_expected_line, fallback_expected_core = ln, core
    if not actual_line:
        if concord_line:
            actual_line, actual_core = concord_line, concord_core
        elif fallback_expected_line:
            actual_line, actual_core = fallback_expected_line, fallback_expected_core
        elif fallback_line:
            actual_line, actual_core = fallback_line, fallback_core
    if not actual_line:
        actual_line = lines[0] if lines else "?"
    if expected_core and actual_core != expected_core:
        raise RuntimeError(f"concord 版本不匹配: 期望 {CONCORD_VERSION}, 实际 {actual_line}")
    return actual_line or "?"


def _validate_mmdb(path: str) -> bool:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < 1024:
            return False
        reader = maxminddb.open_database(path)
        try:
            reader.close()
        except Exception:
            pass
        return True
    except Exception:
        return False


def setup_environment():
    print("[*] 准备 Concord 测活内核 (Rust) 与 GeoLite2 离线数据库 ...")
    os.makedirs(RUNTIME_DIR, exist_ok=True)

    # --- Concord (Rust, 单节点异常仅警告跳过不炸整批；导出 YAML 仍 100% 兼容 Mihomo/Clash) ---
    exe = CONCORD_BIN + (".exe" if os.name == "nt" else "")
    if not os.path.isfile(exe) or os.path.getsize(exe) < 1024:
        _install_concord_exe(exe)
    try:
        first = _verify_concord_exe(exe)
        print(f"[+] Concord 内核就绪: {first}")
    except Exception as e:
        print(f"[!] Concord 内核校验失败，删除后重新下载: {e}")
        try:
            if os.path.exists(exe):
                os.remove(exe)
        except OSError:
            pass
        _install_concord_exe(exe)
        first = _verify_concord_exe(exe)
        print(f"[+] Concord 内核就绪: {first}")

    # --- GeoLite2 数据库 (24h TTL 自动刷新) ---
    country_db = os.path.join(RUNTIME_DIR, "Country.mmdb")
    asn_db = os.path.join(RUNTIME_DIR, "ASN.mmdb")
    dl_deadline = time.time() + 900
    for _geo_url, _geo_db, _geo_label in (
        ("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb", country_db, "Country"),
        ("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb", asn_db, "ASN"),
    ):
        download_file(_geo_url, _geo_db, max_age_sec=86400, deadline=dl_deadline, require_https=True)
        if not _validate_mmdb(_geo_db):
            print(f"[!] GeoLite2 {_geo_label} 数据库损坏，删除后重新下载")
            try:
                os.remove(_geo_db)
            except OSError:
                pass
            download_file(_geo_url, _geo_db, max_age_sec=0, deadline=dl_deadline, require_https=True)
            if not _validate_mmdb(_geo_db):
                raise RuntimeError(f"GeoLite2 {_geo_label} 数据库校验失败")
    print(f"[+] GeoLite 数据库就绪: Country={os.path.getsize(country_db)//1024}KB, ASN={os.path.getsize(asn_db)//1024}KB")

    # --- OpenASN (openasn.mmdb) + residential-asn-dataset (1,368 家宽 ASN) 离线预标增强 (失败降级不中断流水线) ---
    openasn_db = os.path.join(RUNTIME_DIR, "openasn.mmdb")
    res_asn_json = os.path.join(RUNTIME_DIR, "residential-asns.json")
    try:
        download_file(OPENASN_MMDB_URL, openasn_db, max_age_sec=86400, deadline=dl_deadline, require_https=True)
        _test_r = _open_openasn_db(openasn_db)
        if _test_r is not None:
            _test_r.close()
            print(f"[+] OpenASN 离线库就绪: openasn.mmdb={os.path.getsize(openasn_db)//1024}KB")
        else:
            print("[!] openasn.mmdb 类型校验未通过 (非 OpenASN-Core-v1)，删除后降级使用 GeoLite2")
            try:
                os.remove(openasn_db)
            except OSError:
                pass
    except Exception as e:
        print(f"[!] OpenASN 下载失败 (降级使用 GeoLite2): {str(e)[:80]}")
    try:
        download_file(RESIDENTIAL_ASN_DATASET_URL, res_asn_json, max_age_sec=86400, deadline=dl_deadline, require_https=True)
        extra_asns = _load_extra_residential_asns(res_asn_json, force_reload=True, strict=True)
        if not extra_asns:
            raise ValueError("residential-asns.json 未解析出有效 ASN")
        print(f"[+] residential-asn-dataset 就绪: 新增唯一家宽 ASN {len(extra_asns - RESIDENTIAL_ASNS)} 个 (总计 {len(RESIDENTIAL_ASNS | extra_asns)} 个，已剔除机房黑名单重叠)")
    except Exception as e:
        print(f"[!] residential-asn-dataset 下载失败 (降级使用内置白名单): {str(e)[:80]}")
        try:
            if os.path.exists(res_asn_json):
                os.remove(res_asn_json)
        except OSError:
            pass


# ═══════════════════════════════════════════N═══════════════════════
# 节点 URI 解析 (全协议 → sing-box outbound JSON)
# ═══════════════════════════════════════════N═══════════════════════

def _query_dict(query: str) -> dict:
    """parse_qs 已做一次 percent 解码（含 '+' → 空格）；调用方不要再 unquote 第二次。"""
    query = str(query or "")
    if "?" in query:
        head, _, tail = query.partition("?")
        if "=" not in head:
            query = tail
    query = query.lstrip("?")
    return {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}


def _norm_host(host: str) -> str:
    """去掉 IPv6 字面量两侧方括号 (URI 中保留, outbound/Clash 中不带)。"""
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


_UNSUPPORTED_TRANSPORT = object()


def _pick_enum(value, allowed: tuple[str, ...], default: str) -> str:
    v = str(value or "").strip().lower()
    return v if v in allowed else default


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
            "server_name": params.get("sni") or params.get("peer") or host,
            "utls": {"enabled": True, "fingerprint": params.get("fp") or "chrome"},
            "reality": {"enabled": True, "public_key": pbk, "short_id": params.get("sid", "")},
        }
    elif security in ("tls", "xtls"):
        tls = {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": str(params.get("allowInsecure", "0")).strip().lower() in ("1", "true"),
            "alpn": [a for a in str(params.get("alpn", "")).split(",") if a] or None,
        }
        if params.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": params["fp"]}
        if tls.get("alpn") is None:
            del tls["alpn"]
    return tls or None


def _apply_ws_early_data(transport: dict, path: str, ed_param=None) -> None:
    path = str(path or "")
    ed = ed_param
    if path and "?ed=" in path:
        base, _, ed_tail = path.partition("?ed=")
        ed_num = ed_tail.split("&", 1)[0].strip()
        path = base
        if not ed and ed_num.isdigit() and int(ed_num) > 0:
            ed = ed_num
    if path:
        transport["path"] = path
    if ed:
        ed_raw = str(ed).strip()
        ed_val = 2560
        if ed_raw.isdigit() and len(ed_raw) <= 5:
            try:
                parsed_ed = int(ed_raw)
            except (TypeError, ValueError, OverflowError):
                parsed_ed = 0
            if 1 <= parsed_ed <= 65535:
                ed_val = parsed_ed
        transport["max_early_data"] = ed_val
        transport["early_data_header_name"] = "Sec-WebSocket-Protocol"


def _parse_transport(params: dict) -> dict:
    """从 URI query 提取传输层 → sing-box transport 格式"""
    network = (params.get("type") or "tcp").lower()
    if network in ("tcp", "none", "raw"):
        return None
    if network == "ws":
        t = {"type": "ws"}
        _apply_ws_early_data(t, params.get("path"), params.get("ed"))
        if params.get("host"):
            t["headers"] = {"Host": params["host"]}
        return t
    if network in ("grpc", "gun"):
        t = {"type": "grpc"}
        if params.get("serviceName") or params.get("service_name"):
            t["service_name"] = params.get("serviceName") or params.get("service_name")
        return t
    if network in ("h2", "http"):   # v2ray 生态两种写法都有: type=h2 / type=http (导出用 http, 兼容两者)
        t = {"type": "http"}
        host = params.get("host", "")
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if params.get("path"):
            t["path"] = params["path"]
        return t
    if network == "httpupgrade":
        t = {"type": "httpupgrade"}
        if params.get("path"):
            t["path"] = params["path"]
        if params.get("host"):
            t["host"] = params["host"]
        return t
    # 未知/内核不支持的传输层 (xhttp/splithttp/kcp/quic 等): 不可静默当 tcp 构造, 交给调用方丢弃
    return _UNSUPPORTED_TRANSPORT


def _is_fake_cred(val) -> bool:
    """拦截空凭据及字面量 'null' 假凭据 (常见于低质量免费源模板渲染漏洞)。"""
    if val is None:
        return True
    s = str(val).strip()
    return not s or s.lower() == "null"


def parse_vless(uri: str):
    """vless://uuid@host:port?params#name"""
    m = re.match(r"^vless://([^@#]+)@(\[[^\]]+\]|[^:@/]+):(\d+)(?:[/?]([^#]*))?(?:#(.*))?$", uri)
    if not m:
        return None
    user, host, port, query, _name = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    user_unq = urllib.parse.unquote(user)
    if _is_fake_cred(user_unq):
        return None
    host = _norm_host(host)  # A3: IPv6 字面量去方括号 (URI 写法保留在 raw 中)
    params = _query_dict(query or "")
    tls = _parse_tls_params(params, host)
    if params.get("security", "").lower() == "reality" and tls is None:
        return None  # reality 缺 pbk 无法测
    transport = _parse_transport(params)
    if transport is _UNSUPPORTED_TRANSPORT:
        return None  # 不支持的传输层 (xhttp 等)
    outbound = {
        "type": "vless",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "uuid": user_unq,
    }
    flow = params.get("flow", "")
    if flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443", "xtls-rprx-direct", "xtls-rprx-origin"):
        outbound["flow"] = flow
    if tls:
        outbound["tls"] = tls
    if transport:
        outbound["transport"] = transport
    return outbound


def _safe_int_field(val, default: int = 0) -> int:
    try:
        f = float(str(val).strip())
        if not math.isfinite(f):
            return default
        return int(f)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float_field(val, default: float = 0.0) -> float:
    try:
        f = float(val)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_port_field(val):
    p = _safe_int_field(val, 0)
    return p if 1 <= p <= 65535 else None


def _normalize_node_fields(r: dict) -> dict:
    r["raw"] = str(r.get("raw") or "")
    r["server"] = str(r.get("server") or "")
    r["proto"] = str(r.get("proto") or "")
    r["port"] = _safe_port_field(r.get("port"))
    if "exit_ip" in r:
        r["exit_ip"] = str(r.get("exit_ip") or "")
    if "org" in r:
        r["org"] = str(r.get("org") or "")
    if "exit_asn_org_online" in r:
        r["exit_asn_org_online"] = str(r.get("exit_asn_org_online") or "")
    if "exit_country_online" in r:
        r["exit_country_online"] = str(r.get("exit_country_online") or "")
    if "exit_isp_online" in r:
        r["exit_isp_online"] = str(r.get("exit_isp_online") or "")
    if "exit_asn_online" in r:
        asn_v = r.get("exit_asn_online")
        if isinstance(asn_v, bool):
            asn_v = None
        elif isinstance(asn_v, int):
            asn_v = asn_v if asn_v > 0 else None
        elif isinstance(asn_v, str):
            m_asn = re.match(r"^AS(\d+)$", asn_v.strip(), re.I)
            if m_asn:
                try:
                    asn_v = int(m_asn.group(1))
                except (ValueError, OverflowError):
                    asn_v = None
            elif asn_v.strip().isdigit():
                try:
                    asn_v = int(asn_v.strip())
                except (ValueError, OverflowError):
                    asn_v = None
            else:
                asn_v = None
        else:
            asn_v = None
        r["exit_asn_online"] = asn_v
    if "net_type" in r:
        nt = str(r.get("net_type") or "").strip().lower()
        r["net_type"] = nt if nt in ("datacenter", "residential", "mobile", "cdn", "unknown") else "unknown"
    if "confidence" in r:
        r["confidence"] = _safe_int_field(r.get("confidence"), 0)
    if "speed_bps" in r:
        r["speed_bps"] = _safe_float_field(r.get("speed_bps"), 0.0)
    if "speed_mbps" in r:
        r["speed_mbps"] = _safe_float_field(r.get("speed_mbps"), 0.0)
    if "latency_ms" in r and r.get("latency_ms") is not None:
        r["latency_ms"] = _safe_latency_ms(r)
    return r


_VMESS_SECURITY_ALLOWLIST = ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305")


def parse_vmess(uri: str):
    """vmess://base64({v,ps,add,port,id,aid,net,tls,sni,path,host,type})[#name]"""
    try:
        data = json.loads(b64_decode(uri[8:].split("#", 1)[0]))
    except Exception:
        return None
    if not isinstance(data, dict) or not data:
        return None
    server = _norm_host(str(data.get("add") or ""))
    port = _safe_int_field(data.get("port", 0), 0)
    uuid_val = str(data.get("id") or "").strip()
    if not server or port <= 0 or port > 65535 or _is_fake_cred(uuid_val):
        return None
    scy_raw = str(data.get("scy") or "auto").strip().lower()
    scy_val = scy_raw if scy_raw in _VMESS_SECURITY_ALLOWLIST else "auto"
    outbound = {
        "type": "vmess",
        "tag": "node",
        "server": server,
        "server_port": port,
        "uuid": uuid_val,
        "security": scy_val,
    }
    aid = _safe_int_field(data.get("aid", 0), 0)
    if aid > 0:
        outbound["alter_id"] = aid
    net = str(data.get("net", "tcp") or "tcp").lower()
    if net not in ("tcp", "none", "raw", "ws", "grpc", "gun", "h2", "http", "httpupgrade"):
        return None  # 未知传输层不按 tcp 误测
    tls_val = str(data.get("tls") or "").strip().lower()
    if tls_val in ("tls", "1", "true"):
        vc = data.get("verify_cert")
        if vc is not None and str(vc).strip() != "":
            insecure = str(vc).strip().lower() not in ("true", "1")
        else:
            insecure = str(data.get("allowInsecure", data.get("insecure", "0"))).strip().lower() in ("1", "true")
        sni_val = str(data.get("sni") or "").strip()
        host_val = str(data.get("host") or "").strip()
        outbound["tls"] = {
            "enabled": True,
            "server_name": sni_val or host_val or server,
            "insecure": insecure,
        }
        _alpn = [a.strip() for a in str(data.get("alpn") or "").split(",") if a.strip()]
        if _alpn:
            outbound["tls"]["alpn"] = _alpn
        if data.get("fp"):
            outbound["tls"]["utls"] = {"enabled": True, "fingerprint": str(data["fp"]).strip()}
    transport = None
    if net in ("ws",):
        transport = {"type": "ws"}
        _apply_ws_early_data(transport, data.get("path"), data.get("ed"))
        if data.get("host"):
            transport["headers"] = {"Host": str(data["host"])}
    elif net in ("grpc", "gun"):
        transport = {"type": "grpc"}
        if data.get("path"):
            transport["service_name"] = str(data["path"])
    elif net in ("h2", "http"):
        transport = {"type": "http"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = [h.strip() for h in str(data["host"]).split(",") if h.strip()]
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
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    pw_unq = urllib.parse.unquote(password)
    if _is_fake_cred(pw_unq):
        return None
    host = _norm_host(host)
    params = _query_dict(query or "")
    transport = _parse_transport(params)
    if transport is _UNSUPPORTED_TRANSPORT:
        return None
    outbound = {
        "type": "trojan",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "password": pw_unq,
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": str(params.get("allowInsecure", "0")).strip().lower() in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = [a for a in params["alpn"].split(",") if a]
    if params.get("fp"):
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": params["fp"]}
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_ss(uri: str):
    """ss://base64(method:password)@host:port#name  或  ss://method:password@... (SIP002)"""
    body = uri[5:].split("#", 1)[0]
    # 按 RFC 3986 先剥离 query，防止 ?path=/...@tag 误切
    authority, _, query = body.partition("?")
    # SIP002: method:password@host:port
    if "@" in authority:
        userinfo, _, hostinfo = authority.rpartition("@")
        host, port = parse_host_port(hostinfo.split("/")[0])
        method, password = "", ""
        plain_userinfo = urllib.parse.unquote(userinfo)
        if ":" in plain_userinfo:
            method, _, password = plain_userinfo.partition(":")
        else:
            dec = b64_decode(plain_userinfo)
            if ":" in dec:
                method, _, password = dec.partition(":")
        if not (host and port > 0 and not _is_fake_cred(method) and not _is_fake_cred(password)):
            return None
        return _attach_ss_plugin(_ss_outbound(host, port, method, password), query)
    # legacy: base64(method:password@host:port)
    dec = b64_decode(authority)
    if "@" in dec:
        userinfo, _, hostinfo = dec.rpartition("@")
        host, port = parse_host_port(hostinfo.strip())
        method, _, password = userinfo.partition(":")
        if host and port > 0 and not _is_fake_cred(method) and not _is_fake_cred(password):
            return _attach_ss_plugin(_ss_outbound(host, port, method, password), query)
    return None


def _attach_ss_plugin(ob: dict, query: str) -> dict:
    params = _query_dict(query or "")
    plugin = params.get("plugin", "").strip()
    if plugin:
        parts = [p.strip() for p in plugin.split(";") if p.strip()]
        if parts:
            ob["plugin"] = parts[0]
            if len(parts) > 1:
                ob["plugin_opts"] = ";".join(parts[1:])
    return ob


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
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    pw_unq = urllib.parse.unquote(auth)
    if _is_fake_cred(pw_unq):
        return None
    host = _norm_host(host)
    params = _query_dict(query or "")
    outbound = {
        "type": "hysteria2",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "password": pw_unq,
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": str(params.get("allowInsecure", "0")).strip().lower() in ("1", "true") or str(params.get("insecure", "0")).strip().lower() in ("1", "true"),
        },
    }
    if params.get("alpn"):
        _alpn = [a.strip() for a in params["alpn"].split(",") if a.strip()]
        if _alpn:
            outbound["tls"]["alpn"] = _alpn
    obfs = str(params.get("obfs", "")).strip().lower()
    if obfs in ("salamander",):
        outbound["obfs"] = {"type": obfs, "password": params.get("obfs-password", "")}
    mport = params.get("mport") or params.get("ports")
    if mport:
        ports = _parse_port_range(mport)
        if ports:
            outbound["server_ports"] = ports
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
            a, b = a.strip(), b.strip()
            if a.isdigit() and b.isdigit():
                ai, bi = int(a), int(b)
                if 1 <= ai <= bi <= 65535:
                    result.append(f"{ai}:{bi}")
        elif part.isdigit():
            pi = int(part)
            if 1 <= pi <= 65535:
                result.append(f"{pi}:{pi}")
    return result


def parse_tuic(uri: str):
    """tuic://uuid:password@host:port?congestion_control=bbr&alpn=h3&sni=..&udp_relay_mode=native#name"""
    body = uri[len("tuic://"):].split("#", 1)[0]
    auth_part, q_sep, q_part = body.partition("?")
    at = auth_part.rfind("@")
    if at <= 0:
        return None
    userinfo, rest = auth_part[:at], auth_part[at + 1:] + q_sep + q_part
    m = re.match(r"^(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", rest)
    if not m:
        return None
    host, port, query = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    if ":" not in userinfo:
        return None
    uuid_, _, password = userinfo.partition(":")
    uuid_unq = urllib.parse.unquote(uuid_)
    pw_unq = urllib.parse.unquote(password)
    if _is_fake_cred(uuid_unq) or _is_fake_cred(pw_unq):
        return None
    host = _norm_host(host)
    params = _query_dict(query or "")
    _alpn = [a.strip() for a in params.get("alpn", "h3").split(",") if a.strip()] or ["h3"]
    outbound = {
        "type": "tuic",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "uuid": uuid_unq,
        "password": pw_unq,
        "congestion_control": _pick_enum(params.get("congestion_control"), ("bbr", "cubic", "new_reno", "reno"), "bbr"),
        "udp_relay_mode": _pick_enum(params.get("udp_relay_mode"), ("native", "quic"), "native"),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or host,
            "insecure": str(params.get("allow_insecure", params.get("allowInsecure", "0"))).strip().lower() in ("1", "true"),
            "alpn": _alpn,
        },
    }
    return outbound


def parse_anytls(uri: str):
    """anytls://password@host:port?sni=..&insecure=1#name"""
    m = re.match(r"^anytls://([^@#]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", uri.split("#")[0])
    if not m:
        return None
    password, host, port, query = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    pw_unq = urllib.parse.unquote(password)
    if _is_fake_cred(pw_unq):
        return None
    host = _norm_host(host)
    params = _query_dict(query or "")
    outbound = {
        "type": "anytls",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "password": pw_unq,
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or host,
            "insecure": str(params.get("insecure", "0")).strip().lower() in ("1", "true") or str(params.get("allowInsecure", "0")).strip().lower() in ("1", "true"),
        },
    }
    if params.get("alpn"):
        _alpn = [a.strip() for a in params["alpn"].split(",") if a.strip()]
        if _alpn:
            outbound["tls"]["alpn"] = _alpn
    if params.get("fp"):
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": params["fp"]}
    return outbound


def parse_ssh(uri: str):
    """ssh://user:pass@host:port#name (少见于免费池, 顺手支持)"""
    m = re.match(r"^ssh://([^@#]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?][^#]*)?$", uri.split("#")[0])
    if not m:
        return None
    userinfo, host, port = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    raw_user, sep, raw_pw = userinfo.partition(":")
    user_unq = urllib.parse.unquote(raw_user)
    if _is_fake_cred(user_unq):
        return None
    pw_unq = urllib.parse.unquote(raw_pw) if sep else None
    if sep and _is_fake_cred(pw_unq):
        return None
    host = _norm_host(host)
    outbound = {
        "type": "ssh",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "user": user_unq,
    }
    if sep:
        outbound["password"] = pw_unq
    return outbound


def _parse_optional_userpass(userinfo):
    """解析可选的 user:password；若提供则两侧均不得为空或字面量 'null'。返回 (user, pw, ok)。"""
    if userinfo is None or userinfo == "":
        return None, None, True
    if ":" not in userinfo:
        return None, None, False
    raw_u, _, raw_p = userinfo.partition(":")
    u_unq = urllib.parse.unquote(raw_u)
    p_unq = urllib.parse.unquote(raw_p)
    if _is_fake_cred(u_unq) or _is_fake_cred(p_unq):
        return None, None, False
    return u_unq, p_unq, True


def parse_https(uri: str):
    """https://[user:pass@]host:port[?sni=..&insecure=1][#name] (拒绝带路径的普通网页/订阅 URL)"""
    m = re.match(r"^https://(?:([^@/?#]+)@)?(\[[^\]]+\]|[^:/?#]+):(\d+)(?:/)?(?:\?([^#]*))?(?:#.*)?$", uri, re.I)
    if not m:
        return None
    userinfo, host, port, query = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    user_v, pw_v, ok = _parse_optional_userpass(userinfo)
    if not ok:
        return None
    host = _norm_host(host)
    if not host:
        return None
    params = _query_dict(query or "")
    insecure = str(params.get("insecure", params.get("allowInsecure", "0"))).strip().lower() in ("1", "true")
    outbound = {
        "type": "http",
        "tag": "node",
        "server": host,
        "server_port": port_i,
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": insecure,
        },
    }
    if user_v is not None and pw_v is not None:
        outbound["username"] = user_v
        outbound["password"] = pw_v
    return outbound


def parse_socks5(uri: str):
    """socks5[h]://[user:pass@]host:port[?tls=1&sni=..&insecure=1][#name]"""
    m = re.match(r"^socks5h?://(?:([^@/?#]+)@)?(\[[^\]]+\]|[^:/?#]+):(\d+)(?:/)?(?:\?([^#]*))?(?:#.*)?$", uri, re.I)
    if not m:
        return None
    userinfo, host, port, query = m.groups()
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        return None
    user_v, pw_v, ok = _parse_optional_userpass(userinfo)
    if not ok:
        return None
    host = _norm_host(host)
    if not host:
        return None
    params = _query_dict(query or "")
    outbound = {
        "type": "socks5",
        "tag": "node",
        "server": host,
        "server_port": port_i,
    }
    if user_v is not None and pw_v is not None:
        outbound["username"] = user_v
        outbound["password"] = pw_v
    tls_flag = str(params.get("tls", "")).strip().lower() in ("1", "true") or str(params.get("security", "")).strip().lower() == "tls"
    if tls_flag:
        insecure = str(params.get("insecure", params.get("allowInsecure", "0"))).strip().lower() in ("1", "true")
        outbound["tls"] = {
            "enabled": True,
            "server_name": params.get("sni") or params.get("peer") or host,
            "insecure": insecure,
        }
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
    "https://": parse_https,
    "socks5://": parse_socks5,
    "socks5h://": parse_socks5,
    "ssh://": parse_ssh,
    "vpngate://": vgs.parse_vpngate_uri,
}

# 排除明显加密残缺/占位节点
BLACKLIST_NAME_HINTS = re.compile(r"(剩余流量|流量重置|expire|expired|官网|套餐|telegram\.me|t\.me/|获取订阅)", re.I)


def _extract_node_name(uri: str) -> str:
    """提取节点显示名: 优先 URI fragment, vmess 回退解析 JSON 的 ps 字段。"""
    if "#" in uri:
        return urllib.parse.unquote(uri.split("#", 1)[1])
    if uri.startswith("vmess://"):
        try:
            data = json.loads(b64_decode(uri[8:].split("#", 1)[0]))
            if isinstance(data, dict):
                return str(data.get("ps") or "")
        except Exception:
            pass
    return ""


def parse_node_uri(uri: str):
    """解析节点 URI → (outbound, server, port, protocol) ; 失败返回 None"""
    for prefix, parser in PARSERS.items():
        if uri.startswith(prefix):
            try:
                out = parser(uri)
                if not out:
                    return None
                proto = out["type"]
                port = out.get("server_port")
                if port is None:  # 端口跳跃节点: 无固定端口, 取区间首个起点用于预检
                    ports = out.get("server_ports") or []
                    first = str(ports[0]).split(":")[0] if ports else "0"
                    port = int(first)
                port = int(port)
                if port <= 0 or port > 65535:
                    return None
                return out, out["server"], port, proto
            except Exception:
                return None
    return None


def _as_bool(val) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _clash_transport_to_query(q: dict, net: str, p: dict) -> bool:
    """将 Clash proxy 的 network/transport 选项写入 URI query；
    返回 False 表示 kernel 不支持的传输层 (xhttp/splithttp/kcp/quic 等)，调用方应丢弃该节点而非静默降级为 tcp。"""
    ws = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
    grpc = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
    h2 = p.get("h2-opts") if isinstance(p.get("h2-opts"), dict) else {}
    http_opts = p.get("http-opts") if isinstance(p.get("http-opts"), dict) else {}
    hu = p.get("httpupgrade-opts") if isinstance(p.get("httpupgrade-opts"), dict) else {}
    if net in ("", "tcp", "none", "raw"):
        return True
    if net == "ws":
        q["type"] = "ws"
        path_v = ws.get("path") if ws.get("path") is not None else p.get("ws-path")
        if path_v:
            q["path"] = str(path_v)
        headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        host_v = None
        for hk, hv in headers.items():
            if str(hk).lower() == "host" and hv:
                host_v = hv
                break
        if not host_v and isinstance(p.get("ws-headers"), dict):
            for hk, hv in p["ws-headers"].items():
                if str(hk).lower() == "host" and hv:
                    host_v = hv
                    break
        if host_v:
            q["host"] = str(host_v)
    elif net in ("grpc", "gun"):
        q["type"] = "grpc"
        if grpc.get("grpc-service-name"):
            q["serviceName"] = str(grpc["grpc-service-name"])
    elif net in ("h2", "http"):
        opts = h2 if net == "h2" else (http_opts or h2)
        q["type"] = "h2"
        headers = opts.get("headers") if isinstance(opts.get("headers"), dict) else {}
        host_v = opts.get("host") or opts.get("Host") or headers.get("Host") or headers.get("host")
        if isinstance(host_v, list):
            host_v = ",".join(str(x) for x in host_v if x)
        if host_v:
            q["host"] = str(host_v)
        path_v = opts.get("path")
        if isinstance(path_v, list):
            path_v = path_v[0] if path_v else ""
        if path_v:
            q["path"] = str(path_v)
    elif net == "httpupgrade":
        q["type"] = "httpupgrade"
        if hu.get("path"):
            q["path"] = str(hu["path"])
        headers = hu.get("headers") if isinstance(hu.get("headers"), dict) else {}
        host_v = headers.get("Host") or hu.get("host")
        if host_v:
            q["host"] = str(host_v)
    else:
        return False
    return True


_YAML_ALIAS_MAX_NODES = 200_000  # R4-05: YAML 展开节点上限, 阻断锚点别名指数放大 (billion-laughs) 导致内存耗尽
_YAML_ALIAS_MAX_RATIO = 8  # R4-05 补充: 展开/唯一节点比上限, 避免正常大订阅因绝对节点数被误杀
_YAML_ANCHOR_HINT_RE = re.compile(r"(?:^|[\s\[{,:])(?:&|[*])[^\s,\[\]{}]+", re.MULTILINE)


def _yaml_alias_expansion_ok(node, limit: int = _YAML_ALIAS_MAX_NODES,
                             max_ratio: int = _YAML_ALIAS_MAX_RATIO) -> bool:
    """按 DAG 记忆化计算 YAML 展开节点总数与唯一节点数 (复杂度 O(唯一节点数))。
    展开数 <= limit 直接放行; 超过 limit 时仅当 展开数 <= 唯一节点数 * max_ratio 放行,
    正常的大订阅文档 (节点多但无别名复用) 不会被绝对节点数误判为别名膨胀。"""
    if node is None:
        return True
    hard_cap = max(limit * 1024, limit)
    memo = {}
    in_progress = set()
    unique = 0
    overflow = False

    def count(n) -> int:
        nonlocal unique, overflow
        nid = id(n)
        if nid in memo:
            return memo[nid]
        if nid in in_progress:
            return 1  # 循环引用防御
        in_progress.add(nid)
        unique += 1
        total = 1
        if isinstance(n, yaml.SequenceNode):
            for child in n.value:
                total += count(child)
                if total > hard_cap:
                    overflow = True
                    total = hard_cap
                    break
        elif isinstance(n, yaml.MappingNode):
            for k, v in n.value:
                total += count(k) + count(v)
                if total > hard_cap:
                    overflow = True
                    total = hard_cap
                    break
        in_progress.discard(nid)
        memo[nid] = total
        return total

    expanded = count(node)
    if overflow:
        return False
    if expanded <= limit:
        return True
    return expanded <= unique * max_ratio


def _clash_yaml_to_uris(text: str) -> set:
    results = set()
    if "proxies:" not in text:
        return results
    # S6: 仅当文本含锚点/别名标记时才做 compose 预检, 普通文档只解析一次
    if _YAML_ANCHOR_HINT_RE.search(text):
        try:
            root_node = yaml.compose(text)
        except Exception:
            return results
        if not _yaml_alias_expansion_ok(root_node):
            print("[!] Clash YAML 别名展开超过安全上限 (疑似别名膨胀)，已跳过解析")
            return results
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return results
    proxies = doc.get("proxies") if isinstance(doc, dict) else None
    if not isinstance(proxies, list):
        return results
    skipped_types = {}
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
        insecure = _as_bool(p.get("skip-cert-verify"))
        net = str(p.get("network") or "").lower()
        ws = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        alpn = p.get("alpn") if isinstance(p.get("alpn"), list) else []
        host = f"[{server}]" if ":" in server and not server.startswith("[") else server
        frag = urllib.parse.quote(name)
        if t == "ss" and not _is_fake_cred(p.get("cipher")) and not _is_fake_cred(p.get("password")):
            ui = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode()).decode()
            ss_q = {}
            plugin = str(p.get("plugin") or "").strip()
            if plugin:
                parts = [plugin]
                opts = p.get("plugin-opts") if isinstance(p.get("plugin-opts"), dict) else {}
                for k, v in opts.items():
                    if isinstance(v, bool):
                        if v:
                            parts.append(str(k))
                    elif v is not None and str(v) != "":
                        parts.append(f"{k}={v}")
                ss_q["plugin"] = ";".join(parts)
            ss_query = f"?{urllib.parse.urlencode(ss_q)}" if ss_q else ""
            results.add(f"ss://{ui}@{host}:{port}{ss_query}#{frag}")
        elif t == "trojan" and not _is_fake_cred(p.get("password")):
            q = {"security": "tls"}
            if sni:
                q["sni"] = sni
            if insecure:
                q["allowInsecure"] = "1"
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            if not _clash_transport_to_query(q, net, p):
                skipped_types[f"{t}/{net}"] = skipped_types.get(f"{t}/{net}", 0) + 1
                continue
            results.add(f"trojan://{urllib.parse.quote(str(p['password']), safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vless" and not _is_fake_cred(p.get("uuid")):
            q = {"security": "tls" if _as_bool(p.get("tls")) else "none"}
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
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if insecure:
                q["allowInsecure"] = "1"
            if not _clash_transport_to_query(q, net, p):
                skipped_types[f"{t}/{net}"] = skipped_types.get(f"{t}/{net}", 0) + 1
                continue
            results.add(f"vless://{urllib.parse.quote(str(p['uuid']), safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vmess" and not _is_fake_cred(p.get("uuid")):
            vmess_net = net or "tcp"
            if vmess_net not in ("tcp", "none", "raw", "ws", "grpc", "gun", "h2", "http", "httpupgrade"):
                skipped_types[f"{t}/{vmess_net}"] = skipped_types.get(f"{t}/{vmess_net}", 0) + 1
                continue
            obj = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": str(p["uuid"]),
                "aid": str(p.get("alterId") or 0),
                "scy": str(p.get("cipher") or "auto"),
                "net": vmess_net,
                "type": "none",
                "tls": "tls" if _as_bool(p.get("tls")) else "",
                "sni": sni,
            }
            if insecure:
                obj["allowInsecure"] = "1"
            if alpn:
                obj["alpn"] = ",".join(str(x) for x in alpn)
            if p.get("client-fingerprint"):
                obj["fp"] = str(p["client-fingerprint"])
            if vmess_net == "ws":
                ws_headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else (
                    p.get("ws-headers") if isinstance(p.get("ws-headers"), dict) else {}
                )
                obj["path"] = str(ws.get("path") or p.get("ws-path") or "")
                obj["host"] = str(ws_headers.get("Host") or ws_headers.get("host") or ws.get("host") or "")
            elif vmess_net == "grpc":
                obj["path"] = str(grpc.get("grpc-service-name") or "")
            elif net in ("h2", "http"):
                h2_opts = p.get("h2-opts") if isinstance(p.get("h2-opts"), dict) else {}
                http_opts = p.get("http-opts") if isinstance(p.get("http-opts"), dict) else {}
                opts = h2_opts if net == "h2" else (http_opts or h2_opts)
                obj["net"] = "h2"
                headers = opts.get("headers") if isinstance(opts.get("headers"), dict) else {}
                host_v = opts.get("host") or opts.get("Host") or headers.get("Host") or headers.get("host")
                if isinstance(host_v, list):
                    host_v = ",".join(str(x) for x in host_v if x)
                obj["host"] = str(host_v or "")
                path_v = opts.get("path")
                if isinstance(path_v, list):
                    path_v = path_v[0] if path_v else ""
                obj["path"] = str(path_v or "")
            elif net == "httpupgrade":
                hu = p.get("httpupgrade-opts") if isinstance(p.get("httpupgrade-opts"), dict) else {}
                obj["net"] = "httpupgrade"
                obj["path"] = str(hu.get("path") or "")
                headers = hu.get("headers") if isinstance(hu.get("headers"), dict) else {}
                obj["host"] = str(headers.get("Host") or hu.get("host") or "")
            results.add("vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode())
        elif t == "hysteria2" and not _is_fake_cred(p.get("password") or p.get("auth")):
            pw = str(p.get("password") or p.get("auth"))
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if p.get("obfs"):
                q["obfs"] = str(p["obfs"])
            if p.get("obfs-password"):
                q["obfs-password"] = str(p["obfs-password"])
            if p.get("ports"):
                q["mport"] = str(p["ports"])
            results.add(f"hysteria2://{urllib.parse.quote(pw, safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "tuic" and not _is_fake_cred(p.get("uuid")) and not _is_fake_cred(p.get("password")):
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
            results.add(f"tuic://{urllib.parse.quote(str(p['uuid']), safe='')}:{urllib.parse.quote(str(p['password']), safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "anytls" and not _is_fake_cred(p.get("password")):
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            results.add(f"anytls://{urllib.parse.quote(str(p['password']), safe='')}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "http" and _as_bool(p.get("tls")):
            u_raw = p.get("username")
            pw_raw = p.get("password")
            if (u_raw is not None and _is_fake_cred(u_raw)) or (pw_raw is not None and _is_fake_cred(pw_raw)):
                continue
            has_u = u_raw is not None and str(u_raw).strip() != ""
            has_pw = pw_raw is not None and str(pw_raw).strip() != ""
            if has_u != has_pw:
                continue
            auth = f"{urllib.parse.quote(str(u_raw), safe='')}:{urllib.parse.quote(str(pw_raw), safe='')}@" if has_u else ""
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            q_str = f"?{urllib.parse.urlencode(q)}" if q else ""
            results.add(f"https://{auth}{host}:{port}{q_str}#{frag}")
        elif t == "socks5":
            u_raw = p.get("username")
            pw_raw = p.get("password")
            if (u_raw is not None and _is_fake_cred(u_raw)) or (pw_raw is not None and _is_fake_cred(pw_raw)):
                continue
            has_u = u_raw is not None and str(u_raw).strip() != ""
            has_pw = pw_raw is not None and str(pw_raw).strip() != ""
            if has_u != has_pw:
                continue
            auth = f"{urllib.parse.quote(str(u_raw), safe='')}:{urllib.parse.quote(str(pw_raw), safe='')}@" if has_u else ""
            q = {}
            if _as_bool(p.get("tls")):
                q["tls"] = "1"
                if sni:
                    q["sni"] = sni
                if insecure:
                    q["insecure"] = "1"
            q_str = f"?{urllib.parse.urlencode(q)}" if q else ""
            results.add(f"socks5://{auth}{host}:{port}{q_str}#{frag}")
        else:
            skipped_types[t or "unknown"] = skipped_types.get(t or "unknown", 0) + 1
    if skipped_types:
        print(f"[*] Clash YAML 跳过不支持的协议: {skipped_types}")
    return results


_HTTPS_PROXY_URI_RE = re.compile(
    r'(?<![A-Za-z0-9+.-])(https://[^/\s:@"\'<>\\]+:[^/\s@"\'<>\\]+@(?:\[[^\]]+\]|[^:/?#\s"\'<>\\]+):\d{1,5}(?:/)?(?:\?[^\s"\'<>\\#]*)?(?:#[^\s"\'<>\\]*)?)(?=$|[\s"\'<>\\,;\])\}])',
    re.I,
)

_NON_PROXY_HOST_PREFIXES = (
    "github.", "gitlab.", "bitbucket.", "codeberg.", "git.", "raw.githubusercontent.", "api.",
)
_NON_PROXY_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan")


def _is_plausible_https_proxy_uri(uri: str) -> bool:
    """过滤通用源文本中形如 https://user:tok@github.example.com:443 的非代理凭据 URL (FREE-R3-02)。"""
    parsed = parse_https(uri)
    if not parsed:
        return False
    host = _norm_host(parsed.get("server", ""))
    if not host:
        return False
    if is_ip_literal(host):
        try:
            return _is_public_ip(ipaddress.ip_address(host))
        except ValueError:
            return False
    h = host.lower().rstrip(".")
    if "." not in h or h.endswith(_NON_PROXY_HOST_SUFFIXES) or h.startswith(_NON_PROXY_HOST_PREFIXES):
        return False
    return True


def extract_nodes_from_text(text: str) -> set:
    results = set()
    if not text:
        return results
    text = text.lstrip("\ufeff")
    probe = text.strip()
    # 最多三层 base64 解包 (订阅常见整体 base64); Clash YAML 直接跳过解包
    # 注: 不在启发式里检查 "https://"，防止普通网页/订阅 URL 阻止 base64 解包
    for _ in range(3):
        if "proxies:" in probe or any(p in probe for p in ("vmess://", "vless://", "ss://", "trojan://",
                                                             "hy2://", "hysteria2://", "tuic://", "anytls://",
                                                             "socks5://", "socks5h://")):
            break
        decoded = b64_decode(probe)
        if not decoded or decoded == probe:
            break
        # 仅当解码结果确为节点文本时才替换 probe: 非严格 base64 会把纯 https/ssh 明文列表解成乱码
        if not ("proxies:" in decoded or any(p in decoded for p in ("vmess://", "vless://", "ss://", "trojan://",
                                                                     "hy2://", "hysteria2://", "tuic://", "anytls://",
                                                                     "socks5://", "socks5h://", "https://", "ssh://"))):
            break
        probe = decoded
    # 直接文本也可能混杂 base64 行 (https 代理仅匹配带 user:pass@ 且无路径的显式 URI)
    lines_blob = probe
    pattern = (r'((?:vmess|vless|trojan|ss|hy2|hysteria2|tuic|anytls|socks5h?|ssh)://'
               r'[^\s"\'<>\\]+)')
    for m in re.findall(pattern, lines_blob):
        clean = m.strip().rstrip(".,;'\" )]}>")
        if len(clean) > 12:
            results.add(clean)
    for m in _HTTPS_PROXY_URI_RE.findall(lines_blob):
        clean = m.strip().rstrip(".,;'\" )]}>")
        if len(clean) > 12 and _is_plausible_https_proxy_uri(clean):
            results.add(clean)
    for candidate_text in (probe, text):
        if "proxies:" in candidate_text:
            yaml_nodes = _clash_yaml_to_uris(candidate_text)
            if yaml_nodes:
                results.update(yaml_nodes)
                break
    return results


def _extract_collector_nodes(text: str) -> set:
    """读取内置 collector 产出的逐行 URI 池: 额外保留已通过 NodeParser 校验的无认证 https://host:port 节点。"""
    results = extract_nodes_from_text(text)
    if not text:
        return results
    for ln in text.lstrip("\ufeff").splitlines():
        s = ln.strip()
        if len(s) > 12 and s[:8].lower() == "https://" and parse_https(s) is not None:
            results.add(s)
    return results


_HTTPS_LIST_LINE_RE = re.compile(
    r"^(?:https://)?(\[[^\]]+\]|[^:/?#\s]+):(\d{1,5})(?:/)?(?:\?([^#\s]*))?(?:#\S*)?$",
    re.I,
)


def _extract_https_proxy_list_nodes(text: str) -> set:
    """严格解析专项 HTTPS 代理列表 (仅接受公网 IP 字面量 + 合法端口, 拒绝域名/路径/私网/多播/假凭据)。"""
    results = set()
    if not text:
        return results
    for ln in text.lstrip("\ufeff").splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "<" in s or " " in s or "\t" in s:
            continue
        m = _HTTPS_LIST_LINE_RE.match(s)
        if not m:
            continue
        raw_host, port_s, query = m.groups()
        host = _norm_host(raw_host)
        if not host or not is_ip_literal(host):
            continue
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            continue
        if not _is_public_ip(ip_obj):
            continue
        port = int(port_s)
        if not (1 <= port <= 65535):
            continue
        hp = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if query:
            if re.search(r"(?:^|&)(?:insecure|allowInsecure)=", query, re.I):
                uri = f"https://{hp}?{query}"
            else:
                uri = f"https://{hp}?{query}&insecure=1"
        else:
            uri = f"https://{hp}?insecure=1"
        if parse_https(uri) is not None:
            results.add(uri)
    return results


def _fetch_https_proxy_list_source(h_url: str, fetch_deadline: float = None):
    """拉取单个 HTTPS 专项列表: 强制 https/443, 重试不越过预算, 返回 (nodes, status_code, error, elapsed_ms)。"""
    t0 = time.time()
    last_err, last_status, got = None, None, set()
    for attempt in range(2):
        if fetch_deadline and time.time() >= fetch_deadline:
            last_err = last_err or "prepare fetch budget exceeded"
            break
        try:
            hr = http_get(
                h_url, timeout=20, deadline=fetch_deadline,
                max_bytes=MAX_FETCH_RESPONSE_BYTES, require_https=True,
            )
            last_status = hr.status_code
            if hr.status_code == 200:
                got = _extract_https_proxy_list_nodes(_response_body_text(hr, h_url))
                last_err = None
                break
            last_err = f"HTTP {hr.status_code}"
            if hr.status_code in (404, 410):
                break
        except Exception as e:
            last_err = _sanitize_error_msg(e, is_airport=False)
        if attempt < 1:
            if fetch_deadline and time.time() + 2 >= fetch_deadline:
                break
            time.sleep(2)
    return got, last_status, last_err, round((time.time() - t0) * 1000)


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


def _discover_directory_source_urls(existing_urls: set, deadline: float = None) -> list[str]:
    """从动态公开源目录 JSON (如 altare.global /api/status) 提取活跃 GitHub Raw/jsDelivr 订阅 URL。"""
    extra = []
    seen = set(existing_urls)
    for dir_url in SOURCE_DIRECTORY_URLS:
        if deadline is not None and time.time() >= deadline:
            print("[!] 动态源目录发现达到时间预算，停止剩余目录")
            break
        try:
            r = http_get(dir_url, timeout=12, deadline=deadline)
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
            if len(extra) >= 25:
                break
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
    fetch_deadline = time.time() + PREPARE_FETCH_BUDGET_SEC if PREPARE_FETCH_BUDGET_SEC > 0 else None

    collector_dir = (os.environ.get("FREESUB_COLLECTOR_DIR") or "").strip()
    local_collector_used = set()
    if collector_dir and os.path.isdir(collector_dir):
        for fname in ("tg-fresh.txt.gz", "hot.txt.gz", "delta-added.txt.gz", "clean-high-signal.txt.gz"):
            fpath = os.path.join(collector_dir, fname)
            if not os.path.isfile(fpath):
                continue
            t0 = time.time()
            try:
                with gzip.open(fpath, "rb") as gf:
                    raw_bytes = gf.read(MAX_COLLECTOR_POOL_BYTES + 1)
                if len(raw_bytes) > MAX_COLLECTOR_POOL_BYTES:
                    raise ValueError(f"collector/{fname} 解压输出超过上限 {MAX_COLLECTOR_POOL_BYTES} bytes")
                raw_text = raw_bytes.decode("utf-8", errors="ignore")
                got = _extract_collector_nodes(raw_text)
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
    dynamic_urls = _discover_directory_source_urls(set(SOURCE_URLS) | airport_url_set, deadline=fetch_deadline)
    all_public_urls = remote_base_urls + dynamic_urls
    fetch_jobs = [(u, False, 0) for u in all_public_urls] + [
        (u, True, idx) for idx, u in enumerate(airport_urls, start=1)
    ]

    def _extract_sub_url_list(text: str, strict: bool = True) -> list[str]:
        urls, seen = [], set()
        for ln in (text or "").lstrip("\ufeff").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if not s.startswith(("http://", "https://")) or " " in s or "\t" in s:
                # 单行不可解析时跳过该行, 不再让一行噪音把整张订阅解析表清空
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
                r = http_get(sub_url, timeout=25, deadline=fetch_deadline)
                last_status = r.status_code
                if r.status_code == 200:
                    got = extract_nodes_from_text(_response_body_text(r, sub_url))
                    return label, got, None, last_status, round((time.time() - t0) * 1000)
                last_err = f"HTTP {r.status_code}"
                if r.status_code in (404, 410):
                    break
            except Exception as e:
                last_err = _sanitize_error_msg(e, is_airport=True)
            if attempt < 1:
                if fetch_deadline and time.time() >= fetch_deadline:
                    break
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
                if fetch_deadline and time.time() >= fetch_deadline:
                    last_err = last_err or "prepare fetch budget exceeded"
                    break
                try:
                    r = http_get(cand_url, timeout=45 if cand_url.endswith(".gz") else 30, deadline=fetch_deadline,
                                 max_bytes=MAX_COLLECTOR_POOL_BYTES if _is_collector_state_url(cand_url) else MAX_FETCH_RESPONSE_BYTES)
                    last_status = r.status_code
                    if r.status_code == 200:
                        body_text = _response_body_text(r, cand_url)
                        got = _extract_collector_nodes(body_text) if _is_collector_state_url(cand_url) else extract_nodes_from_text(body_text)
                        sub_urls = _extract_sub_url_list(body_text, strict=True) if (is_airport and not got) else []
                        return url, cand_url, got, None, last_status, round((time.time() - t0) * 1000), is_airport, idx, sub_urls
                    last_err = f"HTTP {r.status_code}"
                    if r.status_code in (404, 410):
                        break
                except Exception as e:
                    last_err = _sanitize_error_msg(e, is_airport=is_airport)
                if attempt < 2:
                    if fetch_deadline and time.time() >= fetch_deadline:
                        break
                    time.sleep(3)
        return url, candidates[-1], set(), last_err, last_status, round((time.time() - t0) * 1000), is_airport, idx, []

    secondary_jobs = []
    secondary_seen = set()

    def _add_secondary(s_url: str, parent_idx: int, sub_idx: int):
        if s_url in secondary_seen:
            return
        if len(secondary_jobs) >= MAX_SECONDARY_AIRPORT_SUBS:
            print_once("_SECONDARY_LIMIT", f"[!] 二级机场订阅超过上限 {MAX_SECONDARY_AIRPORT_SUBS}，其余已截断")
            return
        secondary_seen.add(s_url)
        secondary_jobs.append((s_url, parent_idx, sub_idx))

    local_pool_path = os.path.join(BASEDIR, "output", "airport-pool", "subscribes.txt")
    local_subs = []
    if os.environ.get("FREESUB_AIRPORT_POOL_RELEASE", "1") != "0":
        pool_rel_url = "https://github.com/krisxu23/FreeProxy-sub/releases/download/airport-pool/subscribes.txt"
        try:
            pr = http_get(pool_rel_url, timeout=20, deadline=fetch_deadline)
            if pr.status_code == 200:
                local_subs = _extract_sub_url_list(pr.text, strict=False)
                if local_subs:
                    print(f"[+] 从 Release airport-pool 读取二级机场订阅: {len(local_subs)} 条")
        except Exception as e:
            print(f"[!] 拉取 Release airport-pool 失败: {str(e)[:80]}")
    if not local_subs and os.path.isfile(local_pool_path):
        try:
            with open(local_pool_path, "r", encoding="utf-8") as lf:
                local_subs = _extract_sub_url_list(lf.read(), strict=False)
            if local_subs:
                print(f"[*] 回退本地 airport-pool/subscribes.txt: {len(local_subs)} 条")
        except Exception as e:
            print(f"[!] 读取本地机场池失败: {e}")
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
    main_budget_hit = False
    try:
        futs = {ex.submit(_fetch, j) for j in fetch_jobs}
        pending = set(futs)
        while pending:
            rem = (fetch_deadline - time.time()) if fetch_deadline else None
            if rem is not None and rem <= 0:
                main_budget_hit = True
                print(f"[!] prepare 主拉取阶段达到时间预算 ({PREPARE_FETCH_BUDGET_SEC}s)，取消剩余 {len(pending)} 个任务并提前进入分片")
                break
            done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
            if not done:
                main_budget_hit = True
                print(f"[!] prepare 主拉取阶段超时 ({PREPARE_FETCH_BUDGET_SEC}s)，取消剩余 {len(pending)} 个任务")
                break
            for f in done:
                try:
                    url, resolved_url, got, err, status_code, elapsed_ms, is_airport, idx, sub_urls = f.result()
                except Exception as e:
                    print(f"[!] 拉取任务异常: {type(e).__name__}: {str(e)[:80]}")
                    continue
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
        if main_budget_hit:
            _close_active_http_responses()
        ex.shutdown(wait=not main_budget_hit, cancel_futures=True)

    if secondary_jobs and (not fetch_deadline or time.time() < fetch_deadline):
        ex2 = ThreadPoolExecutor(MAX_WORKERS_FETCH)
        sec_budget_hit = False
        try:
            pending2 = {ex2.submit(_fetch_secondary_airport, su, pi, si) for su, pi, si in secondary_jobs}
            while pending2:
                rem2 = (fetch_deadline - time.time()) if fetch_deadline else None
                if rem2 is not None and rem2 <= 0:
                    sec_budget_hit = True
                    print(f"[!] prepare 二级机场拉取达到时间预算，取消剩余 {len(pending2)} 个任务")
                    break
                done2, pending2 = wait(pending2, timeout=rem2, return_when=FIRST_COMPLETED)
                if not done2:
                    sec_budget_hit = True
                    print(f"[!] prepare 二级机场拉取超时，取消剩余 {len(pending2)} 个任务")
                    break
                for f in done2:
                    try:
                        label, got, err, status_code, elapsed_ms = f.result()
                    except Exception as e:
                        print(f"[!] 二级机场拉取任务异常: {type(e).__name__}: {str(e)[:80]}")
                        continue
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
            if sec_budget_hit:
                _close_active_http_responses()
            ex2.shutdown(wait=not sec_budget_hit, cancel_futures=True)
    elif secondary_jobs:
        print(f"[!] prepare 已达总拉取预算 ({PREPARE_FETCH_BUDGET_SEC}s)，跳过 {len(secondary_jobs)} 条二级机场订阅")

    if AIRPORT_RAW_URIS:
        print(f"[*] 机场源去重原始节点: {len(AIRPORT_RAW_URIS)}")

    if FREESUB_ENABLE_VPNGATE:
        t_vg = time.time()
        if fetch_deadline and time.time() >= fetch_deadline:
            print("[!] prepare 已达总拉取预算，跳过 VPN Gate")
        else:
            try:
                vg_timeout = 20
                if fetch_deadline:
                    vg_timeout = max(1, min(20, int(fetch_deadline - time.time())))
                vg_uris, vg_src = vgs.fetch_vpngate_uris(
                    session=get_direct_session(),
                    state_path=VPNGATE_STATE_PATH,
                    timeout=vg_timeout,
                    deadline=fetch_deadline,
                )
                nodes.update(vg_uris)
                vg_label = vg_src or "vpngate://api/iphone"
                for u_raw in vg_uris:
                    RAW_SOURCE_MAP.setdefault(u_raw, vg_label)
                health_records.append({
                    "url": "vpngate://api/iphone",
                    "resolved_url": vg_src,
                    "source_type": "vpngate",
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
                    "source_type": "vpngate",
                    "ok": False,
                    "status_code": None,
                    "raw_count": 0,
                    "error": str(e)[:70],
                    "elapsed_ms": round((time.time() - t_vg) * 1000),
                })
                print(f"[!] VPN Gate 拉取失败: {e}")

    # 专项 HTTPS 代理列表 (仅拉取 HTTPS_PROXY_LIST_URLS 白名单, 强制 https/443, 严格逐行 IP:PORT 校验)
    https_urls_valid = []
    for h_url in HTTPS_PROXY_LIST_URLS:
        if fetch_deadline and time.time() >= fetch_deadline:
            break
        if not str(h_url).lower().startswith("https://"):
            print(f"[!] HTTPS专项 源非 https 已跳过: {str(h_url)[:80]}")
            continue
        https_urls_valid.append(h_url)
    if https_urls_valid:
        def _run_https_src(h_url: str):
            return h_url, _fetch_https_proxy_list_source(h_url, fetch_deadline)
        if len(https_urls_valid) > 1:
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS_FETCH, len(https_urls_valid))) as ex:
                https_results = list(ex.map(_run_https_src, https_urls_valid))
        else:
            https_results = [_run_https_src(https_urls_valid[0])]
        for h_url, (got, last_status, last_err, elapsed_ms) in https_results:
            if got:
                for u in got:
                    RAW_SOURCE_MAP.setdefault(u, h_url)
                nodes.update(got)
                print(f"[+] HTTPS专项 {h_url} → {len(got)} 节点")
            elif last_err:
                print(f"[!] HTTPS专项 {h_url} 失败: {last_err}")
            health_records.append({
                "url": h_url,
                "resolved_url": h_url,
                "source_type": "https_list",
                "ok": last_status == 200 and last_err is None,
                "status_code": last_status,
                "raw_count": len(got),
                "error": last_err,
                "elapsed_ms": elapsed_ms,
            })

    try:
        ensure_directories()
        health_payload = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "total_sources": len(health_records),
            "ok_sources": sum(1 for h in health_records if h["ok"]),
            "failed_sources": sum(1 for h in health_records if not h["ok"]),
            "total_raw_unique": len(nodes),
            "fail_reasons": _fail_reason_snapshot(),
            "sources": sorted(health_records, key=lambda x: (not x["ok"], -x["raw_count"], x["url"])),
        }
        _write_atomic_json(os.path.join(OUTPUT_DIR, "sources_health.json"), health_payload)
    except Exception as e:
        print(f"[!] 写入 sources_health.json 失败: {e}")

    print(f"[*] 初始抓取总量: {len(nodes)}")
    return list(nodes)


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 A: 端口预检 (削减死节点, 避免后面浪费 sing-box 全流程)
# ═══════════════════════════════════════════N═══════════════════════

# DoH 域名解析 (Cloudflare): 防 DNS 污染 (本地大陆网络); Actions 上顺带跳过其国内 DNS 限制
_DNS_CACHE = {}  # host -> (expiry_monotonic, [ips]) 或兼容旧格式 [ips]
_DNS_NEG_CACHE = {}  # host -> expiry monotonic timestamp
_BLOCKED_PROBE_HOSTS = set()  # R4-01: 指向私网/回环的 host (IP 字面量或 DNS 全非公网), 测活前必须拦截
_BLOCKED_PROBE_HOSTS_MAX = 8192
_DNS_NEG_TTL = 60.0
_DNS_CACHE_TTL = 600.0
_DNS_LOCK = threading.Lock()
_DNS_HOST_LOCKS = {}
_DNS_HOST_LOCKS_MAX = 1024
_DNS_CACHE_MAX = 4096
_DNS_RESOLVE_SEM = threading.Semaphore(16)
_URL_VALIDATE_DNS_SEM = threading.Semaphore(32)
_DNS_ACTIVE_THREAD_SEM = threading.Semaphore(64)  # S1-06: 硬上限在跑的阻塞 DNS 守护线程数


def _block_probe_host(host: str) -> None:
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return
    with _DNS_LOCK:
        if len(_BLOCKED_PROBE_HOSTS) >= _BLOCKED_PROBE_HOSTS_MAX and h not in _BLOCKED_PROBE_HOSTS:
            _BLOCKED_PROBE_HOSTS.pop()
        _BLOCKED_PROBE_HOSTS.add(h)


def _dns_cache_put(host: str, ips: list) -> None:
    now = time.monotonic()
    _DNS_CACHE[host] = (now + _DNS_CACHE_TTL, list(ips))
    if len(_DNS_CACHE) > _DNS_CACHE_MAX:
        for k in [k for k, v in _DNS_CACHE.items() if isinstance(v, tuple) and len(v) == 2 and v[0] <= now]:
            _DNS_CACHE.pop(k, None)
        while len(_DNS_CACHE) > _DNS_CACHE_MAX:
            oldest = min(
                _DNS_CACHE.items(),
                key=lambda kv: kv[1][0] if isinstance(kv[1], tuple) and len(kv[1]) == 2 else 0,
            )[0]
            _DNS_CACHE.pop(oldest, None)
    _DNS_NEG_CACHE.pop(host, None)


def _dns_neg_put(host: str, expiry: float) -> None:
    _DNS_NEG_CACHE[host] = expiry
    if len(_DNS_NEG_CACHE) > _DNS_CACHE_MAX:
        now = time.monotonic()
        for k in [k for k, v in _DNS_NEG_CACHE.items() if v <= now]:
            _DNS_NEG_CACHE.pop(k, None)
        while len(_DNS_NEG_CACHE) > _DNS_CACHE_MAX:
            oldest = min(_DNS_NEG_CACHE.items(), key=lambda kv: kv[1])[0]
            _DNS_NEG_CACHE.pop(oldest, None)


def _getaddrinfo_timeout(host: str, timeout: float = 3.0, sem=None) -> list:
    result = []
    sem = sem or _DNS_RESOLVE_SEM
    try:
        if not sem.acquire(timeout=0.1):
            return []
    except Exception:
        return []
    if not _DNS_ACTIVE_THREAD_SEM.acquire(blocking=False):
        try:
            sem.release()
        except Exception:
            pass
        return []
    released = threading.Event()
    release_lock = threading.Lock()
    thread_released = threading.Event()
    thread_release_lock = threading.Lock()

    def _release():
        with release_lock:
            if not released.is_set():
                released.set()
                try:
                    sem.release()
                except Exception:
                    pass

    def _release_thread():
        with thread_release_lock:
            if not thread_released.is_set():
                thread_released.set()
                try:
                    _DNS_ACTIVE_THREAD_SEM.release()
                except Exception:
                    pass

    def _run():
        try:
            result.extend(socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM))
        except Exception:
            pass
        finally:
            _release()
            _release_thread()

    t = threading.Thread(target=_run, daemon=True)
    try:
        t.start()
    except Exception:
        _release()
        _release_thread()
        return []
    t.join(timeout)
    if t.is_alive():
        # 挂起 DNS 不得长期占用调用方信号量槽位; 活跃守护线程上限由 _DNS_ACTIVE_THREAD_SEM 在 _run finally 回收
        _release()
        return []
    return result


def _dns_cache_get(host: str, now: float):
    ent = _DNS_CACHE.get(host)
    if ent is None:
        return None
    if isinstance(ent, tuple) and len(ent) == 2:
        exp, ips = ent
        if exp > now:
            return list(ips)
        _DNS_CACHE.pop(host, None)
        return None
    return list(ent)


def _filter_public_ips(addrs: list) -> list:
    out = []
    for raw_addr in addrs:
        a = str(raw_addr or "").strip().strip("[]")
        if not a:
            continue
        try:
            if _is_public_ip(ipaddress.ip_address(a)):
                out.append(a)
        except ValueError:
            continue
    return out


def _is_private_ip_literal(host: str) -> bool:
    """R4-01: host 为 IP 字面量且非公网地址 (回环/私网/链路本地/保留段) 时返回 True。"""
    h = str(host or "").strip().strip("[]")
    if not h or not is_ip_literal(h):
        return False
    try:
        return not _is_public_ip(ipaddress.ip_address(h))
    except ValueError:
        return False


def _is_blocked_probe_host(host: str) -> bool:
    """R4-01: 节点 server 为私网/回环 IP 字面量, 或其 DNS 解析结果全部非公网时为 True。
    测活阶段 Concord 会直连这些地址, 必须在进入测活/预检前拦截, 防止内网 SSRF。"""
    h = str(host or "").strip().strip("[]").rstrip(".")
    if not h:
        return False
    if _is_private_ip_literal(h):
        return True
    hl = h.lower()
    with _DNS_LOCK:
        return hl in _BLOCKED_PROBE_HOSTS


def resolve_hosts(host: str) -> list:
    """线程安全的 DoH 多记录解析 (查询 A 与 AAAA 全部记录, 返回公网 IP; 任一记录非公网则整域拦截; 失败退回系统 DNS)。
    缓存值统一为 IP 列表 (带 TTL); 负缓存仅在非 CI 环境生效 (CI 下一次 DNS 抖动不能直接判死节点)。"""
    host = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return []
    if is_ip_literal(host):
        return _filter_public_ips([host])
    in_ci = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    now = time.monotonic()
    with _DNS_LOCK:
        cached = _dns_cache_get(host, now)
        if cached is not None:
            return cached
        neg_exp = _DNS_NEG_CACHE.get(host, 0.0)
        if neg_exp > now:
            return []
        host_lock = _DNS_HOST_LOCKS.get(host)
        if host_lock is None:
            if len(_DNS_HOST_LOCKS) >= _DNS_HOST_LOCKS_MAX:
                for _hk, _hlk in list(_DNS_HOST_LOCKS.items()):
                    if not _hlk.locked():
                        _DNS_HOST_LOCKS.pop(_hk, None)
                        if len(_DNS_HOST_LOCKS) < _DNS_HOST_LOCKS_MAX:
                            break
            host_lock = threading.Lock()
            _DNS_HOST_LOCKS[host] = host_lock

    with host_lock:
        now = time.monotonic()
        with _DNS_LOCK:
            cached = _dns_cache_get(host, now)
            if cached is not None:
                return cached
            if _DNS_NEG_CACHE.get(host, 0.0) > now:
                return []

        doh_timeout = 2.5 if in_ci else 5.0
        ips = []
        resolved_any = []  # 解析到的全部原始地址 (含非公网), 用于区分"DNS 失败"与"解析到私网"
        # 1) DoH (Cloudflare 1.1.1.1, 走线程隔离 DIRECT_SESSION 可过墙)
        sess = get_direct_session()
        for qtype, rtype in (("A", 1), ("AAAA", 28)):
            try:
                r = sess.get(
                    f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type={qtype}",
                    headers={"Accept": "application/dns-json"}, timeout=doh_timeout)
                if r.status_code == 200:
                    for a in (r.json().get("Answer") or []):
                        if a.get("type") == rtype and a.get("data"):
                            v = a["data"].strip()
                            if v and v not in resolved_any:
                                resolved_any.append(v)
            except Exception:
                pass
        # 2) 系统 DNS 兜底 (同时支持 IPv4 / IPv6, 收集全部地址, 带超时)
        if not resolved_any:
            seen = []
            for info in _getaddrinfo_timeout(host, timeout=3.0):
                addr = info[4][0]
                if addr and addr not in seen:
                    seen.append(addr)
            resolved_any = seen
        # R4-01/S3: 只要任一解析结果非公网 (A/AAAA 混合私网或 DNS rebinding), 整域拦截,
        # 不返回公网子集 —— Mihomo 会二次解析, 混合记录仍可能被导向内网
        ips = _filter_public_ips(resolved_any)
        if resolved_any and len(ips) < len(resolved_any):
            ips = []
        if ips:
            with _DNS_LOCK:
                _dns_cache_put(host, ips)
            return list(ips)
        # R4-01: 解析到了地址但全部非公网 (回环/私网/链路本地/保留段) —— 记入探测黑名单,
        # 测活前拦截, 不得当作 "DNS 失败放行" 交给 Concord 直连内网。
        if resolved_any:
            _block_probe_host(host)
        with _DNS_LOCK:
            if in_ci:
                # CI: 仅做极短防抖 (5s), 不把瞬时 DNS 失败扩大成整轮判死
                _dns_neg_put(host, time.monotonic() + 5.0)
            else:
                _dns_neg_put(host, time.monotonic() + _DNS_NEG_TTL)
        return []


def resolve_host(host: str) -> str:
    """取首个解析结果 (兼容旧调用方)。"""
    ips = resolve_hosts(host)
    return ips[0] if ips else ""


_EXTRA_RES_ASNS_CACHE = None


def _load_extra_residential_asns(path: str = None, force_reload: bool = False, strict: bool = False) -> frozenset:
    """加载 nanoip-org/residential-asn-dataset JSON (剔除 DATACENTER_ASNS 重叠项)。"""
    global _EXTRA_RES_ASNS_CACHE
    use_default = path is None
    if use_default and _EXTRA_RES_ASNS_CACHE is not None and not force_reload:
        return _EXTRA_RES_ASNS_CACHE
    target = path or os.path.join(RUNTIME_DIR, "residential-asns.json")
    if not os.path.isfile(target):
        return frozenset()
    loaded = set()
    try:
        with open(target, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        for country_entry in (data.get("countries") if isinstance(data, dict) else []) or []:
            if not isinstance(country_entry, dict):
                continue
            for item in country_entry.get("asns") or []:
                asn_val = item.get("asn") if isinstance(item, dict) else None
                if isinstance(asn_val, int) and not isinstance(asn_val, bool) and asn_val > 0 and asn_val not in DATACENTER_ASNS:
                    loaded.add(asn_val)
    except Exception as e:
        print(f"[!] residential-asn-dataset 读取失败 (不写入空缓存): {str(e)[:80]}")
        if strict:
            raise
        return frozenset()
    result = frozenset(loaded)
    if use_default or target == os.path.join(RUNTIME_DIR, "residential-asns.json"):
        _EXTRA_RES_ASNS_CACHE = result
    return result


_ALL_RESIDENTIAL_ASNS_CACHE = None


def _get_all_residential_asns():
    # R4-15: 结果按 (RESIDENTIAL_ASNS, extra) 身份缓存, 避免每个候选 IP 都重新合并集合
    global _ALL_RESIDENTIAL_ASNS_CACHE
    extra = _load_extra_residential_asns()
    cached = _ALL_RESIDENTIAL_ASNS_CACHE
    if cached is not None and cached[0] is RESIDENTIAL_ASNS and cached[1] == extra:
        return cached[2]
    merged = RESIDENTIAL_ASNS | extra if extra else RESIDENTIAL_ASNS
    _ALL_RESIDENTIAL_ASNS_CACHE = (RESIDENTIAL_ASNS, extra, merged)
    return merged


def _open_openasn_db(path: str = None):
    """打开并校验 OpenASN-Core-v1 MMDB，失败或类型不匹配时返回 None。"""
    target = path or os.path.join(RUNTIME_DIR, "openasn.mmdb")
    if not os.path.isfile(target):
        return None
    reader = None
    try:
        reader = maxminddb.open_database(target)
        meta = reader.metadata()
        if getattr(meta, "database_type", "") != "OpenASN-Core-v1":
            reader.close()
            return None
        return reader
    except Exception:
        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass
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
        ip_obj = ipaddress.ip_address(str(ip_str).strip().strip("[]"))
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        lookup_ip = str(ip_obj)
        for net in CLOUDFLARE_IP_NETWORKS:
            if ip_obj in net:
                return False
        for net in CDN_IP_NETWORKS_EXTRA:
            if ip_obj in net:
                return False
        if openasn_reader is not None:
            verdict = openasn_lookup_verdict(lookup_ip, openasn_reader)
            if verdict in ("hosting", "vpn", "enterprise_gateway"):
                return False
            if verdict in ("residential_isp", "mobile"):
                # 仍核对一次本地黑名单 ASN，双保险防误标
                if asn_reader is not None:
                    rec_chk = asn_reader.get(lookup_ip)
                    asn_chk = rec_chk.get("autonomous_system_number") if isinstance(rec_chk, dict) else None
                    if isinstance(asn_chk, int) and asn_chk in DATACENTER_ASNS:
                        return False
                return True
        if asn_reader is None:
            return False
        rec = asn_reader.get(lookup_ip)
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
    # R4-01: 私网/回环 IP 字面量节点直接丢弃, 绝不进入预检/分支队列/测活
    _kept = []
    _blocked_literal = 0
    for it in candidates:
        if isinstance(it, (list, tuple)) and len(it) == 5 and _is_blocked_probe_host(it[2]):
            _blocked_literal += 1
            continue
        _kept.append(it)
    if _blocked_literal:
        print(f"[!] 预检前拦截私网/回环 IP 节点: {_blocked_literal} 个")
    candidates = _kept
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
    blocked_cnt = 0

    def _knock(item):
        try:
            if not isinstance(item, (list, tuple)) or len(item) != 5:
                return False, False, False
            raw, outbound, server, port, proto = item
            if isinstance(port, bool):
                port = 0
            try:
                port = int(port)
            except (TypeError, ValueError):
                return False, False, False
            t_proto = str(outbound.get("proto") or "").lower() if isinstance(outbound, dict) else ""
            is_udp = proto in ("hysteria2", "tuic") or (proto == "openvpn" and t_proto == "udp")
            try:
                ips = resolve_hosts(server)
            except Exception:
                ips = []
            # R4-01/S2: 解析到私网/回环地址的域名节点直接拒绝, 不按 "DNS 失败放行" 处理;
            # blocked=True 时无论 CI 与否都丢弃, 不得进入 deferred 后被本地路径放回测活
            if _is_blocked_probe_host(server):
                return False, False, True
            if not ips:
                # A7 加固: resolve_hosts 失败/负缓存命中时用系统 DNS 独立复核一次,
                # 若复核解析到非公网地址立即拦截; 否则仍按 A7 放行交给真实测活裁决
                try:
                    fresh = []
                    for info in _getaddrinfo_timeout(server, timeout=2.0):
                        addr = info[4][0]
                        if addr and addr not in fresh:
                            fresh.append(addr)
                    if fresh and len(_filter_public_ips(fresh)) < len(fresh):
                        _block_probe_host(server)
                        return False, False, True
                except Exception:
                    pass
            raw_hashable = isinstance(raw, (str, int, float, bytes, tuple))
            is_res_hint = (raw_hashable and raw in RES_HINT_RAWS) or any(
                _is_residential_asn_ip(ip, asn_reader, openasn_reader) for ip in ips[:4])
            if is_udp:
                return True, is_res_hint, False
            if not ips:
                # A7: DNS 失败不等于端口死亡 (CI 一次抖动不应整批淘汰) — 放行交给真实测活裁决
                return True, is_res_hint, False
            eff_timeout = PORT_KNOCK_RES_TIMEOUT if is_res_hint else PORT_KNOCK_TIMEOUT
            for ip in ips:
                try:
                    if not _is_public_ip(ipaddress.ip_address(str(ip).strip("[]"))):
                        continue
                except ValueError:
                    continue
                try:
                    with socket.create_connection((ip, port), timeout=eff_timeout):
                        return True, is_res_hint, False
                except Exception:
                    continue
            return False, is_res_hint, False
        except Exception:
            return False, False, False

    try:
        with ThreadPoolExecutor(max_workers=512) as ex:
            total = len(candidates)
            chunk_size = 10000
            for start in range(0, total, chunk_size):
                chunk = candidates[start:start + chunk_size]
                for item, (ok, is_rh, blocked) in zip(chunk, ex.map(_knock, chunk)):
                    if blocked:
                        blocked_cnt += 1
                        continue
                    if is_rh:
                        try:
                            res_hint_new.add(item[0])
                        except TypeError:
                            pass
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
    _funnel_update({
        "prefilter_total": len(candidates),
        "prefilter_passed": len(passed),
        "prefilter_dropped": len(deferred),
        "prefilter_blocked": blocked_cnt,
        "prefilter_res_hint_total": len(res_hint_new),
        "prefilter_res_hint_passed": res_hint_passed,
        "prefilter_res_hint_dropped": res_hint_dropped,
    })

    # 将新命中的家宽 ASN 预标候选前置到 priority 之后、普通轮转之前
    if priority_raws is not None and res_hint_new:
        def _is_in_set(raw_val, target_set):
            return isinstance(raw_val, (str, int, float, bytes, tuple)) and raw_val in target_set
        pri = [it for it in passed if _is_in_set(it[0], priority_raws)]
        rh = [it for it in passed if not _is_in_set(it[0], priority_raws) and _is_in_set(it[0], res_hint_new)]
        rest = [it for it in passed if not _is_in_set(it[0], priority_raws) and not _is_in_set(it[0], res_hint_new)]
        passed = pri + rh + rest

    in_ci = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    if in_ci:
        print(f"[+] 预检通过: {len(passed)} | 离线家宽ASN预标: {len(res_hint_new)} (过 {res_hint_passed}/弃 {res_hint_dropped}) | 私网拦截: {blocked_cnt} | CI 淘汰死端口: {len(deferred)}")
        return passed
    print(f"[+] 预检通过: {len(passed)} | 离线家宽ASN预标: {len(res_hint_new)} (过 {res_hint_passed}/弃 {res_hint_dropped}) | 私网拦截: {blocked_cnt} | 预检未过(本地调试保留): {len(deferred)}")
    return passed + deferred


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B: sing-box 真实测活
# ═══════════════════════════════════════════N═══════════════════════

_ALLOCATED_PORTS = {}
_RESERVED_PORT_SOCKS = {}
_ALLOC_PORT_LOCK = threading.Lock()


def _release_reserved_ports(ports=None) -> None:
    with _ALLOC_PORT_LOCK:
        if ports is None:
            keys = list(_RESERVED_PORT_SOCKS.keys())
        else:
            keys = list(dict.fromkeys(p for p in ports if p in _RESERVED_PORT_SOCKS))
        socks = [_RESERVED_PORT_SOCKS.pop(p, None) for p in keys]
    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def _alloc_socks_port() -> int:
    with _ALLOC_PORT_LOCK:
        while len(_ALLOCATED_PORTS) > 4096:
            _ALLOCATED_PORTS.pop(next(iter(_ALLOCATED_PORTS)))
        while len(_RESERVED_PORT_SOCKS) > 4096:
            old_port = next(iter(_RESERVED_PORT_SOCKS))
            old_sock = _RESERVED_PORT_SOCKS.pop(old_port)
            try:
                old_sock.close()
            except Exception:
                pass
        for _ in range(128):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            except Exception:
                s.close()
                continue
            if port not in _ALLOCATED_PORTS and port not in _RESERVED_PORT_SOCKS:
                _ALLOCATED_PORTS[port] = None
                _RESERVED_PORT_SOCKS[port] = s
                return port
            s.close()
        raise RuntimeError("无法分配唯一 SOCKS 端口 (连续冲突)")


def _alloc_socks_ports(count: int) -> list:
    ports = []
    try:
        for _ in range(count):
            ports.append(_alloc_socks_port())
    except Exception:
        _release_reserved_ports(ports)
        raise
    return ports


def _mask_proxy_url(value: str) -> str:
    """日志脱敏: 隐去代理 URL 中的 userinfo 凭据。"""
    raw = str(value or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
        if parsed.username is not None or parsed.password is not None:
            hostport = parsed.hostname or ""
            if ":" in hostport and not hostport.startswith("["):
                hostport = f"[{hostport}]"
            if parsed.port:
                hostport = f"{hostport}:{parsed.port}"
            return urllib.parse.urlunsplit((parsed.scheme, f"***@{hostport}", parsed.path, parsed.query, parsed.fragment))
    except Exception:
        pass
    return re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1***@", raw)


def _resolve_front_proxy():
    """读取 FRONT_PROXY 环境变量，返回 (front_clash_proxy, front_str) 或 (None, '')"""
    front = os.environ.get("FRONT_PROXY", "").strip()
    if not front:
        return None, ""
    try:
        parsed = urllib.parse.urlparse(front)
        scheme = (parsed.scheme or "").lower()
        fport = parsed.port
        if fport is None:
            if scheme == "https":
                fport = 443
            elif scheme in ("socks5", "socks5h"):
                fport = 1080
            else:
                fport = 80
    except Exception:
        parsed, scheme, fport = None, "", 0
    if parsed is None or scheme not in ("socks5", "socks5h", "http", "https") or not parsed.hostname or not (1 <= fport <= 65535):
        print_once("_FRONT_INVALID", f"[!] FRONT_PROXY 格式无效，已忽略: {_mask_proxy_url(front)[:80]}")
        return None, ""
    ftype = "socks5" if scheme.startswith("socks5") else "http"
    front_out = {
        "name": "front-proxy",
        "type": ftype,
        "server": parsed.hostname,
        "port": int(fport),
        "udp": (ftype == "socks5"),
    }
    if parsed.username:
        front_out["username"] = urllib.parse.unquote(parsed.username)
    if parsed.password:
        front_out["password"] = urllib.parse.unquote(parsed.password)
    if scheme == "https":
        front_out["tls"] = True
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


_RELAY_CONVERT_FAILED = object()


def _resolve_test_relay(chain_relay: dict = None) -> tuple[dict | None, str | None]:
    if chain_relay:
        relay_proxy = outbound_to_clash(chain_relay, "chain-relay")
        if relay_proxy:
            relay_proxy.pop("dialer-proxy", None)
            return relay_proxy, "chain-relay"
        return _RELAY_CONVERT_FAILED, None
    front_out, front_str = _resolve_front_proxy()
    if front_out:
        print_once("_FRONT_ENABLED", f"[*] 前置代理已启用: {_mask_proxy_url(front_str)} (模拟 CI 海外视角)")
        return front_out, "front-proxy"
    return None, None


def build_test_config(outbound: dict, socks_port: int, chain_relay: dict = None) -> dict | None:
    """构建单节点 Mihomo 测活 YAML 字典; 不支持转换的协议返回 None"""
    try:
        node_proxy = outbound_to_clash(outbound, "node")
    except Exception:
        node_proxy = None
    if not node_proxy:
        return None
    proxies = [node_proxy]
    relay_proxy, relay_name = _resolve_test_relay(chain_relay)
    if relay_proxy is _RELAY_CONVERT_FAILED:
        return None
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
    if relay_proxy is _RELAY_CONVERT_FAILED:
        _release_reserved_ports([p for _, p in outbounds_with_ports])
        return _mihomo_test_scaffold([], [])
    if relay_proxy:
        proxies.append(relay_proxy)

    for idx, (ob, socks_port) in enumerate(outbounds_with_ports):
        out_tag = f"node-{idx}"
        try:
            node_proxy = outbound_to_clash(ob, out_tag)
        except Exception:
            node_proxy = None
        if not node_proxy:
            _release_reserved_ports([socks_port])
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


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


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
        if _recv_exact(ctrl, 2) != b"\x05\x00":
            return False, False
        # UDP ASSOCIATE (0.0.0.0:0)
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = _recv_exact(ctrl, 4)
        if len(hdr) < 4 or hdr[0] != 5 or hdr[1] != 0:
            return False, False
        atyp = hdr[3]
        if atyp == 1:  # IPv4
            rest = _recv_exact(ctrl, 6)
            if len(rest) < 6:
                return False, False
            relay_ip = socket.inet_ntoa(rest[:4])
            relay_port = struct.unpack("!H", rest[4:6])[0]
        elif atyp == 4:  # IPv6
            rest = _recv_exact(ctrl, 18)
            if len(rest) < 18:
                return False, False
            relay_ip = socket.inet_ntop(socket.AF_INET6, rest[:16])
            relay_port = struct.unpack("!H", rest[16:18])[0]
        elif atyp == 3:  # 域名
            ln = _recv_exact(ctrl, 1)
            if len(ln) < 1:
                return False, False
            dom = _recv_exact(ctrl, ln[0] + 2)
            if len(dom) < ln[0] + 2:
                return False, False
            relay_host = dom[:ln[0]].decode("ascii", errors="ignore")
            relay_port = struct.unpack("!H", dom[ln[0]:ln[0] + 2])[0]
            try:
                resolved = resolve_hosts(relay_host)
            except Exception:
                return False, False
            if not resolved:
                return False, False
            relay_ip = resolved[0]
        else:
            return False, False
        if relay_ip == "0.0.0.0":
            relay_ip = "127.0.0.1"
        elif relay_ip == "::":
            relay_ip = "::1"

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
        data = b""
        recv_deadline = time.time() + timeout
        while time.time() < recv_deadline:
            try:
                pkt, src = udp_sock.recvfrom(2048)
            except socket.timeout:
                break
            if src[0] == relay_ip and src[1] == relay_port:
                data = pkt
                break
        if len(data) < 12:
            return False, False
        # 解包 SOCKS5 UDP 头
        r_atyp = data[3]
        if r_atyp == 1:
            hdr_len = 10
        elif r_atyp == 4:
            hdr_len = 22
        elif r_atyp == 3 and len(data) >= 5:
            hdr_len = 4 + 1 + data[4] + 2
        else:
            hdr_len = 0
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


# ══════════════════════════════════════════════════════════════════
# A2 探活失败原因分类 (仅本轮零状态聚合, 不跨轮)
# ══════════════════════════════════════════════════════════════════
FAIL_REASON_KEYS = (
    "timeout", "conn_refused", "dns", "tls_handshake", "conn_reset",
    "dial_failed", "deep_timeout", "semaphore_timeout", "aborted",
)
_FAIL_REASON_LOCK = threading.Lock()
_FAIL_REASON_COUNTS = {}


def _classify_probe_failure(exc) -> str:
    """按 requests/socket 异常类型与因果链映射失败原因 (未知归 dial_failed)。"""
    if exc is None:
        return "dial_failed"
    if isinstance(exc, str):
        chain = []
        msg = exc.lower()
    else:
        chain = []
        cur = exc
        depth = 0
        while cur is not None and depth < 8:
            chain.append(cur)
            nxt = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
            if nxt is cur:
                break
            cur = nxt
            depth += 1
        msg = " ".join(f"{type(e).__name__} {e}" for e in chain).lower()
    if any(isinstance(e, socket.gaierror) for e in chain) or any(
        k in msg for k in (
            "gaierror", "name or service not known", "getaddrinfo failed",
            "nameresolutionerror", "nodename nor servname", "name resolution",
        )
    ):
        return "dns"
    if any(isinstance(e, requests.exceptions.SSLError) for e in chain) or any(
        k in msg for k in (
            "sslerror", "certificate_verify_failed", "ssl:", "tls handshake",
            "handshake failure", "wrong version number", "sslv3",
        )
    ):
        return "tls_handshake"
    if any(isinstance(e, ConnectionRefusedError) for e in chain) or any(
        k in msg for k in ("connection refused", "econnrefused", "actively refused")
    ):
        return "conn_refused"
    if any(isinstance(e, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)) for e in chain) or any(
        k in msg for k in (
            "connection reset", "econnreset", "remote end closed", "remotedisconnected",
            "broken pipe", "connection aborted",
        )
    ):
        return "conn_reset"
    if any(isinstance(e, (requests.exceptions.Timeout, socket.timeout, TimeoutError)) for e in chain) or any(
        k in msg for k in ("timed out", "timeout")
    ):
        return "timeout"
    return "dial_failed"


def _record_fail_reason(reason: str, count: int = 1) -> None:
    if not reason or count <= 0:
        return
    with _FAIL_REASON_LOCK:
        _FAIL_REASON_COUNTS[reason] = _FAIL_REASON_COUNTS.get(reason, 0) + int(count)


def _reset_fail_reasons() -> None:
    with _FAIL_REASON_LOCK:
        _FAIL_REASON_COUNTS.clear()


def _fail_reason_snapshot() -> dict:
    with _FAIL_REASON_LOCK:
        return dict(sorted(_FAIL_REASON_COUNTS.items(), key=lambda kv: (-kv[1], kv[0])))


def _update_sources_health_fail_reasons(fail_reasons: dict = None) -> None:
    """将本轮失败原因分布回写到已生成的 sources_health.json (文件不存在时静默跳过)。"""
    path = os.path.join(OUTPUT_DIR, "sources_health.json")
    try:
        if not os.path.isfile(path):
            return
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if not isinstance(payload, dict):
            return
        snapshot = fail_reasons if isinstance(fail_reasons, dict) else _fail_reason_snapshot()
        # 与文件中已有计数合并: 分片 probe 进程各自回写同一 sources_health.json 时得到跨片汇总
        merged = {}
        for src in (payload.get("fail_reasons"), snapshot):
            if not isinstance(src, dict):
                continue
            for k, v in src.items():
                if isinstance(k, str) and not isinstance(v, bool) and isinstance(v, (int, float)):
                    merged[k] = merged.get(k, 0) + int(v)
        payload["fail_reasons"] = dict(sorted(merged.items(), key=lambda kv: (-kv[1], kv[0])))
        payload["fail_reason_total"] = sum(merged.values())
        _write_atomic_json(path, payload)
    except Exception:
        pass


def _probe_via_socks(item, socks_port: int, fast_liveness: bool = False) -> dict:
    """对已就绪的本地 SOCKS5 端口执行健康度探测 (多目标池取 2 次不同目标 HTTPS 成功/中位延迟/出口IP/MITM/WARP/UDP/断流)。
    注: fast_liveness 参数仅保留签名兼容，全部节点均需在目标池内取得 2 个不同目标的 HTTPS 成功。
    失败时返回含 alive=False 与 fail_reason 的字典，供调用方做本轮失败原因聚合 (不会进入 alive 列表)。"""
    raw, outbound, server, port, proto = item
    sess = get_probe_session()
    proxies = {"http": f"socks5h://127.0.0.1:{socks_port}",
               "https": f"socks5h://127.0.0.1:{socks_port}"}

    def _fail_result(reason: str) -> dict:
        return {
            "raw": raw, "outbound": outbound, "server": server, "port": port, "proto": proto,
            "alive": False, "fail_reason": reason or "dial_failed",
        }

    # --- 1) 活性探测: 目标池多级兜底, 取到 2 个不同目标的 HTTPS 成功即通过 (同一目标不重复计次),
    #     首次请求用宽超时 PROBE_TIMEOUT, 后续请求用窄重试超时; 单目标失败继续尝试池内下一目标;
    #     单节点总耗时受 LIVENESS_MAX_TOTAL_SEC 约束 (默认 13s = 首击宽超时 + 3 次窄重试), 防死节点在目标池上累加超时 ---
    is_res_hint = isinstance(raw, str) and raw in RES_HINT_RAWS
    retry_timeout = PROBE_RES_RETRY_TIMEOUT if is_res_hint else PROBE_RETRY_TIMEOUT
    liveness_budget = PROBE_TIMEOUT + 3.0 * retry_timeout
    if LIVENESS_MAX_TOTAL_SEC > 0:
        liveness_budget = min(liveness_budget, LIVENESS_MAX_TOTAL_SEC)
    liveness_t0 = time.time()
    lat_samples = []
    first_probe_url = None
    first_probe_empty = False
    probe_urls = []
    for _u in list(LIVENESS_URLS or []):
        if isinstance(_u, str) and _u.startswith("https://") and _u not in probe_urls:
            probe_urls.append(_u)
    last_fail_reason = "dial_failed"
    attempt_idx = 0
    for url in probe_urls:
        if len(lat_samples) >= 2:
            break
        remaining = liveness_budget - (time.time() - liveness_t0)
        if remaining <= 0.05:
            break
        base_timeout = PROBE_TIMEOUT if attempt_idx == 0 else retry_timeout
        timeout = max(0.05, min(base_timeout, remaining))
        attempt_idx += 1
        t_req = time.time()
        try:
            r = sess.get(url, proxies=proxies, timeout=timeout, allow_redirects=False, verify=True)
            if r.status_code in (204, 200):
                lat_samples.append(int((time.time() - t_req) * 1000))
                if first_probe_url is None:
                    first_probe_url = url
                    first_probe_empty = (len(r.content) == 0)
                continue
            last_fail_reason = "dial_failed"
        except Exception as e:
            reason = _classify_probe_failure(e)
            # 初筛已成功过 1 次后再超时: 记为 deep_timeout (区分纯入口超时)
            if lat_samples and reason == "timeout":
                reason = "deep_timeout"
            last_fail_reason = reason
    if len(lat_samples) < 2:
        return _fail_result(last_fail_reason if attempt_idx else "aborted")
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
                if not isinstance(j, dict):
                    continue
                ip = str(j.get("ip") or j.get("query") or j.get("your_ip") or "").strip()
                if not ip:
                    continue
                if url.startswith("https://api.ip.sb"):
                    e_ip = ip
                    e_cc = str(j.get("country_code") or "")
                    e_asn = j.get("asn")
                    e_org = str(j.get("asn_organization") or j.get("organization") or "")
                    e_isp = str(j.get("isp") or j.get("organization") or "")
                elif url.startswith("https://ipinfo.io"):
                    e_ip = ip
                    e_cc = e_cc or str(j.get("country") or "").upper()
                    org = str(j.get("org") or "")
                    if org and not e_asn:
                        mm = re.match(r"^AS(\d+)\s+(.*)", org)
                        if mm:
                            e_asn, e_org = int(mm.group(1)), mm.group(2)
                    e_isp = e_isp or org
                elif "ipwho.is" in url:
                    if j.get("success") is False:
                        continue
                    e_ip = ip
                    e_cc = e_cc or str(j.get("country_code") or "").upper()
                    conn = j.get("connection")
                    if not isinstance(conn, dict):
                        conn = {}
                    _asn = conn.get("asn")
                    if _asn is not None and not e_asn:
                        try:
                            e_asn = int(_asn)
                        except (TypeError, ValueError, OverflowError):
                            e_asn = None
                    e_org = e_org or str(conn.get("org") or "")
                    e_isp = e_isp or str(conn.get("isp") or conn.get("org") or "")
                else:
                    e_ip = ip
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
            # FREE-R3-08: 网络抖动返回未知态 None, 不误标 MITM 淘汰节点; 但不视为已校验通过 (mitm_verified=False)
            return None

    def _check_warp():
        s_local = get_probe_session()
        try:
            r = s_local.get(TRACE_URL, proxies=proxies, timeout=PROBE_RETRY_TIMEOUT, verify=True)
            return r.status_code == 200 and bool(re.search(r"^warp=on", r.text, re.M))
        except Exception:
            return False

    # R4-15: 复用模块级共享执行器, 避免每个存活节点都新建/销毁一个线程池
    meta_ex = _get_meta_probe_executor()
    futs = {
        meta_ex.submit(_fetch_exit_ip): "ip",
        meta_ex.submit(_check_warp): "warp",
        meta_ex.submit(check_udp_dns, socks_port, 2.5): "udp",
    }
    if need_mitm_recheck:
        futs[meta_ex.submit(_check_mitm)] = "mitm"

    exit_ip = exit_country = exit_asn = exit_asn_org = exit_isp = None
    is_warp = False
    udp_ok = dns_ok = False
    raw_mitm = False
    for fut, kind in futs.items():
        try:
            val = fut.result()
        except Exception:
            val = None
        if kind == "ip":
            exit_ip, exit_country, exit_asn, exit_asn_org, exit_isp = val if val else (None, None, None, None, None)
        elif kind == "warp":
            is_warp = bool(val)
        elif kind == "udp":
            udp_ok, dns_ok = val if val else (False, False)
        else:
            raw_mitm = val
    mitm_risk = raw_mitm is True
    mitm_verified = raw_mitm is False

    # --- 4) 断流检测: TTFB 后开始计传输时间, 区分测速源拦截(403/429等)与真实断流 ---
    speed_bps = 0
    ttfb_ms = 0
    speed_measured = False
    saw_http_block = False
    jitter_ms = None
    for speed_url in SPEED_TEST_URLS:
        downloaded = 0
        t_req_start = time.time()
        t_transfer = None
        last_chunk_time = None
        chunk_ts = []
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
                        chunk_ts.append(now)
                    if now - t_transfer > SPEED_TEST_BUDGET:
                        break
                    if now - last_chunk_time > 3.0:
                        break
            if downloaded > 0 and t_transfer is not None:
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                jitter_ms = _jitter_from_timestamps(chunk_ts)
                break
        except Exception:
            if downloaded > 0 and t_transfer is not None:
                # 已进入传输后中途断流/超时: 如实按已耗时计算吞吐，不重试掩盖
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                jitter_ms = _jitter_from_timestamps(chunk_ts)
                break
            continue

    speed_status = "measured" if speed_measured else ("blocked" if saw_http_block else "failed")
    # 家宽预标候选跳过阶段 B 70KB/s 盲杀，交由后续 IPPure + 0.5Mbps 独立门槛裁决 (彻底消除分类前误杀)
    if is_res_hint:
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
        "exit_asn_org_online": str(exit_asn_org or "")[:120],
        "exit_isp_online": str(exit_isp or "")[:120],
        "mitm_risk": mitm_risk,
        "mitm_verified": mitm_verified,
        "is_warp": is_warp,
        "udp_ok": udp_ok,
        "dns_ok": dns_ok,
        "speed_bps": speed_bps,
        "speed_status": speed_status,
        "is_stalled": is_stalled,
        "jitter_ms": jitter_ms,
        "fail_reason": None,
    }


def _probe_via_socks_with_slot(item, socks_port: int, fast_liveness: bool = False):
    """A2: 探测并发槽位保护; 排队超时未真正探测记为 semaphore_timeout 并返回 None。"""
    if PROBE_SEMAPHORE_TIMEOUT > 0:
        acquired = _PROBE_SLOT_SEM.acquire(timeout=PROBE_SEMAPHORE_TIMEOUT)
    else:
        acquired = _PROBE_SLOT_SEM.acquire()
    if not acquired:
        _record_fail_reason("semaphore_timeout")
        return None
    try:
        return _probe_via_socks(item, socks_port, fast_liveness=fast_liveness)
    finally:
        _PROBE_SLOT_SEM.release()


def _wait_ready_ports(proc, ports: list, timeout: float = 6.0, settle_sec: float = 2.0) -> list:
    """等待 SOCKS 端口就绪；兼容 Concord 跳过单个畸形节点（部分就绪稳定 settle_sec 后立即放行）。"""
    if not ports:
        return []
    deadline = time.time() + timeout
    pending = list(ports)
    ready = []
    last_ready_change = None

    def _try_port(p: int) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=0.35):
                return True
        except Exception:
            return False

    # R4-15: 整个等待循环复用一个执行器, 避免每 0.12s 新建一次线程池
    p_ex = ThreadPoolExecutor(max_workers=min(64, max(1, len(pending))))
    try:
        while time.time() < deadline and pending:
            if _proc_exited(proc):
                return ready
            flags = list(p_ex.map(_try_port, pending))
            next_pending = []
            newly_ready = 0
            for p, ok in zip(pending, flags):
                if ok:
                    ready.append(p)
                    newly_ready += 1
                else:
                    next_pending.append(p)
            if newly_ready:
                last_ready_change = time.time()
            pending = next_pending
            if not pending:
                break
            if ready and last_ready_change is not None and (time.time() - last_ready_change) >= settle_sec:
                break
            time.sleep(0.12)
    finally:
        p_ex.shutdown(wait=False)
    return ready


def _wait_ports_ready(proc, ports: list, timeout: float = 6.0) -> bool:
    return len(_wait_ready_ports(proc, ports, timeout=timeout)) == len(ports)


def _mihomo_exe() -> str:
    return CONCORD_BIN + (".exe" if os.name == "nt" else "")


def _proc_exited(proc) -> bool:
    try:
        return proc is not None and proc.poll() is not None
    except Exception:
        return False


_BAD_PROXY_IDX_RE = re.compile(
    r"(?:\bproxies\s*\[\s*(\d+)\s*\]|\bproxy\s+(\d+)|(?<![A-Za-z0-9._-])node-(\d+)(?![A-Za-z0-9_-]|\.[A-Za-z0-9]))",
    re.I,
)
_NODE_TAG_RE = re.compile(r"^node-(\d+)$")
_MAX_BAD_PROXY_PRUNES = 8


def _read_tail_text(path: str, max_bytes: int = 65536) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            return f.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _parse_bad_proxy_indices(err_text: str, cfg_proxies: list, item_count: int) -> set:
    """从内核报错日志精准提取坏节点在当前 batch items 中的索引 (支持 proxy N / proxies[N] / node-N)。"""
    bad = set()
    if not err_text or item_count <= 0:
        return bad
    proxies = cfg_proxies if isinstance(cfg_proxies, list) else []
    for m in _BAD_PROXY_IDX_RE.finditer(err_text):
        p_idx_s = m.group(1) or m.group(2)
        n_idx_s = m.group(3)
        if n_idx_s is not None:
            try:
                ni = int(n_idx_s)
            except ValueError:
                continue
            if 0 <= ni < item_count:
                bad.add(ni)
            continue
        if p_idx_s is None:
            continue
        try:
            pi = int(p_idx_s)
        except ValueError:
            continue
        if 0 <= pi < len(proxies) and isinstance(proxies[pi], dict):
            pname = str(proxies[pi].get("name") or "")
            nm = _NODE_TAG_RE.match(pname)
            if nm:
                ni = int(nm.group(1))
                if 0 <= ni < item_count:
                    bad.add(ni)
    return bad


def _start_mihomo(exe: str, cfg_path: str, home_dir: str):
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        ports = [ls.get("port") for ls in (cfg.get("listeners") or []) if isinstance(ls, dict) and ls.get("port")]
        _release_reserved_ports(ports)
    except Exception:
        pass
    err_fh = None
    try:
        if home_dir and os.path.isdir(home_dir):
            err_fh = open(os.path.join(home_dir, "concord.err"), "wb")
        return subprocess.Popen(
            [exe, "run", "-d", home_dir, "-f", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=(err_fh if err_fh is not None else subprocess.DEVNULL),
            creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
    finally:
        if err_fh is not None:
            try:
                err_fh.close()
            except Exception:
                pass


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
    home_dir = None
    proc = None
    try:
        try:
            config = build_test_config(outbound, socks_port, chain_relay=chain_relay)
        except Exception:
            config = None
        if not config:
            _record_fail_reason("dial_failed")
            return None

        os.makedirs(RUNTIME_DIR, exist_ok=True)
        home_dir = tempfile.mkdtemp(prefix="mh_one_", dir=RUNTIME_DIR)
        cfg_path = os.path.join(home_dir, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

        exe = _mihomo_exe()
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_timeout = 12.0 if proto == "openvpn" else 6.0
            if not _wait_ports_ready(proc, [socks_port], timeout=ready_timeout):
                _record_fail_reason("dial_failed")
                return None
            r = _probe_via_socks_with_slot(item, socks_port, fast_liveness=fast_liveness)
            if isinstance(r, dict) and r.get("alive"):
                return r
            if isinstance(r, dict):
                _record_fail_reason(r.get("fail_reason") or "dial_failed")
            return None
        except Exception as e:
            _record_fail_reason(_classify_probe_failure(e))
            return None
    finally:
        _stop_mihomo(proc, home_dir)
        _release_reserved_ports([socks_port])


def test_batch_nodes(items: list, chain_relay: dict = None, fast_liveness: bool = False, tested_out: set = None) -> list:
    """批量常驻单 Mihomo 进程并发探测一组节点; 正常路径跳过冗余 mihomo -t，失败时二分隔离坏节点。"""
    if not items:
        return []
    if len(items) == 1:
        if tested_out is not None:
            tested_out.add(items[0][0])
        r = test_single_node(items[0], chain_relay=chain_relay, fast_liveness=fast_liveness)
        return [r] if r else []

    def _fallback_split(target_items=None):
        split_items = items if target_items is None else target_items
        if not split_items:
            return []
        _funnel_inc("batch_bisect_fallbacks")
        if len(split_items) > BISECT_SPLIT_THRESHOLD:
            mid = len(split_items) // 2
            return (
                test_batch_nodes(split_items[:mid], chain_relay=chain_relay, fast_liveness=fast_liveness, tested_out=tested_out)
                + test_batch_nodes(split_items[mid:], chain_relay=chain_relay, fast_liveness=fast_liveness, tested_out=tested_out)
            )
        results_fb = []
        def _one(it):
            if tested_out is not None:
                tested_out.add(it[0])
            return test_single_node(it, chain_relay=chain_relay, fast_liveness=fast_liveness)
        with ThreadPoolExecutor(max_workers=min(4, len(split_items))) as sub_ex:
            for r in sub_ex.map(_one, split_items):
                if r:
                    results_fb.append(r)
        return results_fb

    work_items = list(items)
    for _prune_attempt in range(_MAX_BAD_PROXY_PRUNES + 1):
        if not work_items:
            return []
        if len(work_items) == 1:
            if tested_out is not None:
                tested_out.add(work_items[0][0])
            r = test_single_node(work_items[0], chain_relay=chain_relay, fast_liveness=fast_liveness)
            return [r] if r else []

        ports = _alloc_socks_ports(len(work_items))
        home_dir = None
        proc = None
        cfg_proxies = []
        err_log_path = ""
        try:
            try:
                outbounds_with_ports = [(it[1], p) for it, p in zip(work_items, ports)]
                config = build_batch_test_config(outbounds_with_ports, chain_relay=chain_relay)
            except Exception:
                config = {"listeners": []}
            if not config.get("listeners"):
                _release_reserved_ports(ports)
                return _fallback_split(work_items)

            cfg_proxies = config.get("proxies") or []
            os.makedirs(RUNTIME_DIR, exist_ok=True)
            home_dir = tempfile.mkdtemp(prefix="mh_bat_", dir=RUNTIME_DIR)
            err_log_path = os.path.join(home_dir, "concord.err")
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
                    if 0 <= idx < len(work_items):
                        port_to_item[ls["port"]] = work_items[idx]
            try:
                proc = _start_mihomo(exe, cfg_path, home_dir)
                wait_sec = 18.0 if len(work_items) >= 128 else (12.0 if len(work_items) >= 64 else 8.0)
                ready_ports = _wait_ready_ports(proc, active_ports, timeout=wait_sec)
                if not ready_ports:
                    raise RuntimeError("batch concord ports not ready")
                # A2: 进程在就绪阶段中途死亡时不得带"部分 ready"继续 — 否则未就绪节点既不测也不进入二分回退, 整批静默丢失
                if _proc_exited(proc):
                    raise RuntimeError(f"batch concord exited early (rc={proc.returncode}) with {len(ready_ports)}/{len(active_ports)} ports ready")
                if len(ready_ports) < len(active_ports):
                    _funnel_inc("concord_skipped_ports", len(active_ports) - len(ready_ports))
                results = []
                pairs = [(port_to_item[p], p) for p in ready_ports if p in port_to_item]
                def _probe_pair(pair):
                    if tested_out is not None:
                        tested_out.add(pair[0][0])
                    r = _probe_via_socks_with_slot(pair[0], pair[1], fast_liveness=fast_liveness)
                    if isinstance(r, dict) and r.get("alive"):
                        return r
                    if isinstance(r, dict):
                        _record_fail_reason(r.get("fail_reason") or "dial_failed")
                    return None
                with ThreadPoolExecutor(max_workers=min(PROBE_MAX_THREADS, len(pairs))) as sub_ex:
                    for r in sub_ex.map(_probe_pair, pairs):
                        if r:
                            results.append(r)
                # 只要内核在探测期间退出就进入 bad_idxs 剔除/二分回退, 不因已有部分结果而静默丢弃其余节点
                if _proc_exited(proc):
                    raise RuntimeError(f"batch concord exited during probe (rc={proc.returncode})")
                return results
            except Exception:
                # 优先解析内核 stderr 精准剔除报错坏节点 (proxy N / proxies[N] / node-N)，避免无谓二分风暴
                bad_idxs = set()
                if _prune_attempt < _MAX_BAD_PROXY_PRUNES:
                    err_text = _read_tail_text(err_log_path)
                    bad_idxs = _parse_bad_proxy_indices(err_text, cfg_proxies, len(work_items))
                _stop_mihomo(proc, home_dir)
                proc = None
                home_dir = None
                _release_reserved_ports(ports)
                if bad_idxs and len(bad_idxs) < len(work_items):
                    _funnel_inc("concord_bad_proxy_pruned", len(bad_idxs))
                    if tested_out is not None:
                        for bi in bad_idxs:
                            tested_out.add(work_items[bi][0])
                    work_items = [it for i, it in enumerate(work_items) if i not in bad_idxs]
                    continue
                return _fallback_split(work_items)
        finally:
            _stop_mihomo(proc, home_dir)
            _release_reserved_ports(ports)
    return _fallback_split(work_items)


def _probe_cn_delay_via_socks(socks_port: int, timeout: float = CN_RETEST_TIMEOUT):
    """经本地 SOCKS5 端口探测中国大陆连通性端点延迟 (ms)，失败返回 None。"""
    sess = get_probe_session()
    proxies = {
        "http": f"socks5h://127.0.0.1:{socks_port}",
        "https": f"socks5h://127.0.0.1:{socks_port}",
    }
    for url in CN_LIVENESS_URLS:
        t0 = time.time()
        try:
            with sess.get(url, proxies=proxies, timeout=timeout, allow_redirects=False,
                          verify=url.startswith("https://"), stream=True) as r:
                if r.status_code == 204:
                    return max(1, int(round((time.time() - t0) * 1000)))
                if r.status_code == 200:
                    # 不可信代理可能返回超大响应体: 流式限长读取, 最多消费 65 字节
                    total_bytes = 0
                    for chunk in r.iter_content(chunk_size=64):
                        if not chunk:
                            continue
                        total_bytes += len(chunk)
                        if total_bytes > 64:
                            break
                    if total_bytes <= 64:
                        return max(1, int(round((time.time() - t0) * 1000)))
        except Exception:
            continue
    return None


def probe_nodes_cn_delay(nodes: list, deadline_ts: float = None) -> list:
    """对通过严筛的导出节点执行中国大陆目标二段延迟复测 (best-effort，写入 node['cn_ms'])。"""
    if not nodes:
        return []
    exe = _mihomo_exe()
    if not os.path.isfile(exe):
        print("[*] 跳过中国大陆二段复测: 未找到 Concord 内核")
        return []
    # 预算为 0 时立即跳过, 不得用 max(1, ...) 强行多等 1s
    cn_deadline = time.time() + max(0, CN_RETEST_BUDGET_SEC)
    if deadline_ts is not None:
        cn_deadline = min(cn_deadline, deadline_ts)
    if time.time() >= cn_deadline:
        print("[*] 跳过中国大陆二段复测: 剩余时间预算不足")
        return []

    # 清除全部入参上的旧字段防止超上限节点残留
    for n in nodes:
        if isinstance(n, dict):
            n.pop("cn_ms", None)

    candidates = [
        n for n in nodes
        if isinstance(n, dict)
        and isinstance(n.get("outbound"), dict)
        and n["outbound"].get("type") != "openvpn"
    ]
    if CN_RETEST_MAX_NODES > 0:
        candidates = candidates[:CN_RETEST_MAX_NODES]
    _funnel_set("cn_retest_candidates", len(candidates))
    if not candidates:
        return []

    batch_size = min(BATCH_PROBES_SIZE, 128)
    print(f"[*] 中国大陆目标二段延迟复测: {len(candidates)} 节点 (每批≤{batch_size}) ...")
    passed = []
    for start in range(0, len(candidates), batch_size):
        if time.time() >= cn_deadline:
            print(f"[*] 中国大陆二段复测触达时间预算，已测 {start}/{len(candidates)}")
            break
        work_batch = list(candidates[start:start + batch_size])
        for _cn_try in range(4):
            if not work_batch or time.time() >= cn_deadline:
                break
            ports = _alloc_socks_ports(len(work_batch))
            home_dir = None
            proc = None
            cfg_proxies = []
            err_log_path = ""
            try:
                cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(work_batch, ports)])
                if not cfg.get("listeners"):
                    break
                cfg_proxies = cfg.get("proxies") or []
                os.makedirs(RUNTIME_DIR, exist_ok=True)
                home_dir = tempfile.mkdtemp(prefix="mh_cn_", dir=RUNTIME_DIR)
                err_log_path = os.path.join(home_dir, "concord.err")
                cfg_path = os.path.join(home_dir, "config.yaml")
                with open(cfg_path, "w", encoding="utf-8") as f:
                    yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
                active_ports = [ls["port"] for ls in cfg["listeners"]]
                port_to_node = {}
                for ls in cfg["listeners"]:
                    tag = ls.get("proxy", "")
                    if tag.startswith("node-"):
                        idx = int(tag.split("-", 1)[1])
                        if 0 <= idx < len(work_batch):
                            port_to_node[ls["port"]] = work_batch[idx]
                proc = _start_mihomo(exe, cfg_path, home_dir)
                rem_cn = cn_deadline - time.time()
                if rem_cn <= 0:
                    break
                wait_sec = min(15.0 if len(work_batch) >= 64 else 8.0, rem_cn)
                ready_ports = _wait_ready_ports(proc, active_ports, timeout=wait_sec)
                if not ready_ports or _proc_exited(proc):
                    bad_idxs = _parse_bad_proxy_indices(_read_tail_text(err_log_path), cfg_proxies, len(work_batch))
                    if bad_idxs and len(bad_idxs) < len(work_batch):
                        work_batch = [n for i, n in enumerate(work_batch) if i not in bad_idxs]
                        continue
                    break
                pairs = [(port_to_node[p], p) for p in ready_ports if p in port_to_node]
                def _probe_one(pair):
                    remaining = cn_deadline - time.time()
                    if remaining <= 0:
                        return None
                    timeout_one = max(0.05, min(CN_RETEST_TIMEOUT, remaining))
                    ms = _probe_cn_delay_via_socks(pair[1], timeout=timeout_one)
                    return (pair[0], ms) if ms is not None else None
                with ThreadPoolExecutor(max_workers=min(PROBE_MAX_THREADS, max(1, len(pairs)))) as ex:
                    for res in ex.map(_probe_one, pairs):
                        if res is not None:
                            node_obj, ms = res
                            node_obj["cn_ms"] = int(ms)
                            passed.append(node_obj)
                break
            except Exception as e:
                print(f"[!] 中国大陆二段复测批次异常已忽略 ({type(e).__name__}: {str(e)[:80]})")
                break
            finally:
                _stop_mihomo(proc, home_dir)
                _release_reserved_ports(ports)

    passed.sort(key=lambda n: (n.get("cn_ms") or 99999, n.get("latency_ms") or 99999))
    _funnel_set("cn_retest_passed", len(passed))
    print(f"[+] 中国大陆二段复测完成: 通过 {len(passed)}/{len(candidates)}")
    return passed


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
                    rest = 0
                    for _b in batch_iter:
                        rest += len(_b)
                    if rest:
                        _record_fail_reason("aborted", rest)
                    return True
                try:
                    b = next(batch_iter)
                except StopIteration:
                    return False
                batch_fast = bool(priority_raws is not None and not any(it[0] in priority_raws for it in b))
                pending[ex.submit(test_batch_nodes, b, None, batch_fast)] = (len(b), b, batch_fast)
            return False

        budget_hit = _submit_more()
        while pending:
            done_futs, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
            for fut in done_futs:
                b_len, b_items, batch_fast = pending.pop(fut)
                try:
                    batch_res = fut.result() or []
                except Exception as e:
                    _funnel_inc("liveness_batch_errors")
                    print(f"[!] 测活批次异常已隔离 ({type(e).__name__}: {str(e)[:80]})，回退单节点探测 {len(b_items)} 个")
                    batch_res = []
                    for idx_it, it in enumerate(b_items):
                        if deadline_ts and time.time() >= deadline_ts:
                            print("[!] 单节点回退达到时间预算，停止剩余节点")
                            _record_fail_reason("aborted", len(b_items) - idx_it)
                            break
                        try:
                            r = test_single_node(it, fast_liveness=batch_fast)
                        except Exception as e2:
                            _record_fail_reason(_classify_probe_failure(e2))
                            r = None
                        if r:
                            batch_res.append(r)
                done_count += b_len
                results.extend(batch_res)
            if done_count >= next_print or (not pending and done_count == len(candidates)):
                print(f"[*] 测活进度: {done_count}/{len(candidates)}, 通过 {len(results)}")
                while next_print <= done_count:
                    next_print += 160
            if not budget_hit:
                budget_hit = _submit_more()
                if budget_hit:
                    print(f"[*] 已达时间预算上限，停止派发新批次 (已完成 {done_count}/{len(candidates)})，等待在跑批次收尾...")

    # 死节点 (alive=False) 只参与失败原因聚合, 绝不进入 alive/后续分类池
    results = [r for r in results if isinstance(r, dict) and r.get("alive")]
    alive = [r for r in results if r["alive"] and not r["is_stalled"]]
    mitm = sum(1 for r in results if r["mitm_risk"])
    stalled = sum(1 for r in results if r["is_stalled"])
    udp_ok = sum(1 for r in alive if r.get("udp_ok"))
    fail_snapshot = _fail_reason_snapshot()
    _funnel_set("fail_reasons", fail_snapshot)
    _update_sources_health_fail_reasons(fail_snapshot)
    print(f"[+] 测活完成: 真活 {len(alive)} (UDP通 {udp_ok}) | 断流淘汰 {stalled} | MITM 风险 {mitm}")
    if fail_snapshot:
        print(f"[*] 本轮失败原因分布: {fail_snapshot}")
    return results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B2: 家宽链式复测 (chain relay retest)
# ════════════════════════════════════════════════════════════════════

def chain_retest(test_results: list, deadline_ts: float = None) -> list:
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
    res_members = {}
    seen_candidate_raws = set()
    ip_type_cache = {}  # 按 exit_ip 去重缓存，避免回填后对上万重复 IP 单线程狂打 rDNS
    for r in test_results:
        if isinstance(r, dict):
            _normalize_node_fields(r)
    try:
        for r in test_results:
            if not isinstance(r, dict):
                continue
            if deadline_ts and time.time() >= deadline_ts:
                print("[!] 链式复测达到时间预算，停止候选初筛")
                break
            if not (r.get("alive") and not r.get("is_stalled") and not r.get("mitm_risk")):
                continue
            raw_val = r.get("raw") or ""
            if not raw_val:
                continue
            eip = r.get("exit_ip")
            cc_raw = r.get("exit_country_online")
            asn_raw = r.get("exit_asn_online")
            cache_key = (eip, cc_raw or "", asn_raw or "") if eip else None
            if r.get("ippure_checked") and r.get("net_type"):
                t, c = r.get("net_type"), _safe_int_field(r.get("confidence"), 0)
            elif cache_key and cache_key in ip_type_cache:
                t, c = ip_type_cache[cache_key]
            else:
                cc = cc_raw
                asn = asn_raw
                org = r.get("exit_asn_org_online")
                if country_reader and eip and (not cc or not asn):
                    off_c, off_asn, off_org = offline_ip_lookup(eip, country_reader, asn_reader)
                    cc = cc or off_c
                    asn = asn or off_asn
                    org = org or off_org
                t, c = classify_network_type(eip, cc, asn, org, None, openasn_reader=openasn_reader)
                if cache_key and cc and asn:
                    ip_type_cache[cache_key] = (t, c)
            if t in ("residential", "mobile") and c >= 60:
                if raw_val in seen_candidate_raws:
                    continue
                seen_candidate_raws.add(raw_val)
                # A6: key 必须带凭据/传输指纹 — 同入口同端口不同 UUID/密码的节点不能互相覆盖
                _ob = r.get("outbound") if isinstance(r.get("outbound"), dict) else (parse_node_uri(r.get("raw") or "") or [None])[0]
                _fp = cred_fingerprint(_ob or {}, r.get("proto", ""))
                _k = ((r.get("server") or "").lower(), r.get("port"), r.get("proto"), _fp)
                if _k not in res_candidates:
                    res_candidates[_k] = r
                res_members.setdefault(_k, []).append(r)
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
        [r for r in test_results if isinstance(r, dict) and r.get("alive") and not r.get("is_stalled") and not r.get("mitm_risk")],
        key=lambda x: (0 if x.get("udp_ok") else 1, 0 if not x.get("is_warp") else 1, _safe_latency_ms(x)))

    relays = []
    seen_relay_asn = set()
    for r in alive_sorted:
        if r.get("proto") == "openvpn":
            continue
        relay_asn = str(r.get("exit_asn_online") or r.get("proto") or "")
        if relay_asn in seen_relay_asn and len(alive_sorted) > 5:
            continue
        relay_out = r.get("outbound")
        if not relay_out:
            p = parse_node_uri(r.get("raw") or "")
            if p:
                relay_out = p[0]
        if not relay_out or not outbound_to_clash(relay_out, "relay-check"):
            continue
        # 同一凭据指纹的节点已是家宽候选时, 不能再拿它当普通 relay
        _rk = ((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(relay_out, r.get("proto", "")))
        if _rk in res_candidates:
            continue
        relay_out = dict(relay_out)
        relay_out.pop("detour", None)
        relay_out.pop("dialer_proxy", None)  # A16: outbound 内部键名是下划线 dialer_proxy
        relays.append((r, relay_out))
        seen_relay_asn.add(relay_asn)
        if len(relays) >= 3:
            break

    if not relays:
        print("[!] 链式复测: 无可用 relay 节点, 跳过")
        return test_results

    print("[*] 链式备选 relay: " + ", ".join(
        f"{rr.get('proto', '')} {rr.get('server', '')}:{rr.get('port', '')}({_safe_latency_ms(rr)}ms)" for rr, _ in relays))

    # 逐个 relay 并发复测未通过的家宽候选，任一 relay 通过即算过关
    pending_keys = list(res_candidates.keys())
    passed_keys = set()
    tested_keys = set()
    for relay_meta, relay_out in relays:
        if not pending_keys:
            break
        if deadline_ts and time.time() >= deadline_ts:
            print("[!] 链式复测达到时间预算，停止派发新 relay")
            break
        relay_udp = bool(relay_meta.get("udp_ok"))
        items_to_test = []
        key_for_raw = {}
        for k in pending_keys:
            r = res_candidates[k]
            raw_val = r.get("raw") or ""
            if not raw_val or raw_val in key_for_raw:
                continue
            ob = r.get("outbound")
            if not isinstance(ob, dict):
                ob = (parse_node_uri(raw_val) or [None])[0]
            if not isinstance(ob, dict):
                continue
            # UDP OpenVPN 节点必须经过支持 UDP 的前置 relay 测试，避免非 UDP relay 误杀
            if r.get("proto") == "openvpn" and ob.get("proto") == "udp" and not relay_udp:
                continue
            items_to_test.append((raw_val, ob, r.get("server") or "", r.get("port"), r.get("proto") or ""))
            key_for_raw[raw_val] = k
        if not items_to_test:
            continue

        batches = [items_to_test[i:i + BATCH_PROBES_SIZE] for i in range(0, len(items_to_test), BATCH_PROBES_SIZE)]
        if batches:
            max_workers = min(3, len(batches))
            with ThreadPoolExecutor(max_workers=max_workers) as ex:
                pending = {}
                batch_iter = iter(batches)
                exhausted = False

                def _submit_next():
                    nonlocal exhausted
                    while len(pending) < max_workers:
                        if deadline_ts and time.time() >= deadline_ts:
                            print("[!] 链式复测达到时间预算，停止剩余批次")
                            exhausted = True
                            return
                        try:
                            batch = next(batch_iter)
                        except StopIteration:
                            exhausted = True
                            return
                        batch_tested = set()
                        fut = ex.submit(test_batch_nodes, batch, chain_relay=relay_out, tested_out=batch_tested)
                        pending[fut] = (batch, batch_tested)

                _submit_next()
                while pending:
                    done_futs, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
                    for fut in done_futs:
                        batch, batch_tested = pending.pop(fut)
                        try:
                            batch_res = fut.result() or []
                            batch_ok = True
                        except Exception:
                            batch_res = []
                            batch_ok = False
                        if batch_ok:
                            for raw_val in batch_tested:
                                k = key_for_raw.get(raw_val)
                                if k:
                                    tested_keys.add(k)
                        for recheck in batch_res:
                            if recheck and recheck.get("alive") and not recheck.get("is_stalled"):
                                k = key_for_raw.get(recheck.get("raw"))
                                if k:
                                    passed_keys.add(k)
                    if not exhausted:
                        _submit_next()
        pending_keys = [k for k in pending_keys if k not in passed_keys]

    failed_keys = [k for k in pending_keys if k in tested_keys]
    for k in failed_keys:
        for _r in res_members.get(k, [res_candidates[k]]):
            _r["_chain_failed"] = True

    print(f"[+] 链式复测完成: 双跳可用 {len(passed_keys)} | 双跳失败降级普通区 {len(failed_keys)} | 未测保留 {len(pending_keys) - len(failed_keys)}")
    return test_results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 C: 出口 IP 离线字典 (GeoLite2) + 缓存 + Scamalytics 兜底
# ═══════════════════════════════════════════N═══════════════════════

_IP_CACHE_LOCK = threading.Lock()
_IP_CACHE_MEM = None
MAX_IP_CACHE_ENTRIES = 50_000


def _trim_ip_cache(cache: dict) -> None:
    """A21: 内存/磁盘缓存条目上限 — 超限时按 ts 淘汰最旧的 20%。"""
    if len(cache) <= MAX_IP_CACHE_ENTRIES:
        return
    overflow = len(cache) - int(MAX_IP_CACHE_ENTRIES * 0.8)
    for k, _v in sorted(cache.items(), key=lambda kv: (kv[1].get("ts", 0) if isinstance(kv[1], dict) else 0))[:overflow]:
        cache.pop(k, None)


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
                    for k, v in raw.items():
                        if not isinstance(v, dict):
                            continue
                        ts = v.get("ts", 0)
                        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                            continue
                        try:
                            ts_f = float(ts)
                        except (TypeError, ValueError, OverflowError):
                            continue
                        if not math.isfinite(ts_f) or ts_f > now + 60:
                            continue
                        if now - ts_f < IP_INTEL_CACHE_TTL:
                            data[k] = v
            except Exception:
                data = {}
        _trim_ip_cache(data)
        _IP_CACHE_MEM = data
        return _IP_CACHE_MEM


def _save_ip_cache():
    with _IP_CACHE_LOCK:
        if _IP_CACHE_MEM is None:
            return
        _trim_ip_cache(_IP_CACHE_MEM)
        tmp = f"{_ip_cache_path()}.{os.getpid()}.part"
        try:
            os.makedirs(RUNTIME_DIR, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_IP_CACHE_MEM, f)
            os.replace(tmp, _ip_cache_path())
        except Exception:
            pass
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass


atexit.register(_save_ip_cache)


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
        if isinstance(ent, dict):
            ttl = ent.get("ttl", IP_INTEL_CACHE_TTL)
            if not isinstance(ttl, (int, float)) or isinstance(ttl, bool):
                ttl = IP_INTEL_CACHE_TTL
            try:
                ts = float(ent.get("ts", 0) or 0)
                if not math.isfinite(ts) or ts > time.time() + 60:
                    ts = 0.0
            except (TypeError, ValueError, OverflowError):
                ts = 0.0
            if time.time() - ts < ttl:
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
        cache[key] = {"ts": time.time(), "val": rdns, "ttl": IP_INTEL_CACHE_TTL if rdns else 300}
    return rdns


# 商宽/固定IP/机房特征词 (即使在民用 ASN 下出现也应降级, 防止商宽VPS混入家宽)
BUSINESS_STATIC_PATTERNS = [
    "static", "business", "corp", "enterprise", "office", "leased",
    "dedicated", "vps", "server", "colo", "colocation", "hosting", "cloud",
]


def _match_name_pattern(text: str, patterns: list, word_boundary_short: bool = True,
                        word_boundary_all: bool = False) -> bool:
    """对短词 (<=4 字符纯字母数字) 或 word_boundary_all=True 时使用字母边界正则，避免 colo->Colombia / office->backoffice / cust->custom 误命中"""
    if not text:
        return False
    tl = str(text).lower()
    for kw in patterns:
        kw_l = str(kw).lower()
        if word_boundary_all:
            if re.search(rf"(?<![a-z]){re.escape(kw_l)}(?![a-z])", tl):
                return True
        elif word_boundary_short and len(kw_l) <= 4 and kw_l.isalnum():
            if re.search(rf"(?<![a-z0-9]){re.escape(kw_l)}(?![a-z0-9])", tl):
                return True
        elif kw_l in tl:
            return True
    return False


def classify_network_type(ip: str, country: str, asn, org: str, ip_api_rec: dict = None, openasn_reader=None, allow_rdns: bool = True) -> tuple:
    """
    返回 (net_type, confidence):
      net_type ∈ {datacenter, residential, mobile, cdn, unknown}
    优先级: CDN 网段 > ip-api hosting/proxy/mobile > ASN 黑白名单(配合商宽/rDNS复核) > 名称关键词
    """
    ip_str = str(ip).strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
            ip_str = str(ip_obj)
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
    if isinstance(asn, int) and not isinstance(asn, bool):
        asn_int = asn
    elif isinstance(asn, str) and asn:
        m = re.match(r"AS(\d+)", asn)
        if m:
            try:
                asn_int = int(m.group(1))
            except (ValueError, OverflowError):
                asn_int = None

    org_lower = str(org or "").lower()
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
            try:
                asn_int = int(m.group(1))
            except (ValueError, OverflowError):
                asn_int = None
        name_parts = [
            str(ip_api_rec.get("asname") or "").strip(),
            str(ip_api_rec.get("org") or "").strip(),
            str(ip_api_rec.get("isp") or "").strip(),
            str(org or "").strip(),
        ]
        # 正向识别合并 asname/org/isp/离线 org，避免缩写漏认；
        # 商宽/机房关键词检查保留在线优先语义并剔除已知民用运营商法定名称，防止误杀 HiNet 等宽带
        org_lower = " ".join(p for p in name_parts if p).lower()
        idc_text = str(ip_api_rec.get("asname") or ip_api_rec.get("org") or org or "").lower()
        api_reverse = str(ip_api_rec.get("reverse") or "").strip().rstrip(".").lower()

    def _sanitize_isp_for_business_check(text: str) -> str:
        # 台湾中华电信 HiNet (AS3462) 的官方 AS 名称即 "Data Communication Business Group"；
        # 以及日韩美主流宽带商名称普遍含 Corp./Corporation/Enterprises，仅剔除这些法定后缀，rDNS 仍严格校验
        cleaned = text.replace("data communication business group", " ")
        cleaned = re.sub(r"\b(corporation|corp\.?|enterprises)\b", " ", cleaned)
        return cleaned

    def _resolve_rdns() -> str:
        return api_reverse or (get_rdns(ip_str) if allow_rdns else "")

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
        if _match_name_pattern(idc_text, IDC_NAME_PATTERNS, True) or _match_name_pattern(idc_checked, BUSINESS_STATIC_PATTERNS, word_boundary_all=True):
            return "datacenter", 75
        rdns = _resolve_rdns()
        if rdns and (_match_name_pattern(rdns, IDC_NAME_PATTERNS, True) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, word_boundary_all=True)):
            return "datacenter", 75
        return "residential", 82

    # 4) ISP 名称关键词
    if org_lower:
        if _match_name_pattern(idc_text, IDC_NAME_PATTERNS, True):
            return "datacenter", 70
        if _match_name_pattern(_sanitize_isp_for_business_check(org_lower), BUSINESS_STATIC_PATTERNS, word_boundary_all=True):
            return "datacenter", 70
        if _match_name_pattern(org_lower, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 70

    # 5) rDNS 兜底
    rdns = _resolve_rdns()
    if rdns:
        if _match_name_pattern(rdns, IDC_NAME_PATTERNS, True) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, word_boundary_all=True):
            return "datacenter", 60
        if _match_name_pattern(rdns, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 60

    return "unknown", 30


# ═══════════════════════════════════════════N═══════════════════════
# 节点 → 各客户端配置转换
# ═══════════════════════════════════════════N═══════════════════════

def outbound_to_clash(node: dict, name: str) -> dict:
    """sing-box outbound → Clash (Meta/mihomo) proxy dict; 畸形出站返回 None 不拖垮整轮。"""
    try:
        return _outbound_to_clash_impl(node, name)
    except Exception:
        return None


def _safe_str_list(value) -> list[str]:
    if isinstance(value, str):
        return [x for x in (p.strip() for p in value.split(",")) if x]
    if isinstance(value, (list, tuple)):
        return [str(x) for x in value if isinstance(x, (str, int, float)) and not isinstance(x, bool) and str(x)]
    return []


def _safe_headers_dict(value) -> dict:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items() if isinstance(k, str) and isinstance(v, (str, int, float)) and not isinstance(v, bool)}


def _safe_server_ports(value) -> list[str]:
    items = [value] if isinstance(value, str) else (value if isinstance(value, (list, tuple)) else [])
    out = []
    for item in items:
        if not isinstance(item, str):
            continue
        item = item.strip()
        if re.fullmatch(r"\d{1,5}(?::\d{1,5})?", item):
            parts = [int(x) for x in item.split(":")]
            if all(1 <= x <= 65535 for x in parts) and (len(parts) == 1 or parts[0] <= parts[1]):
                out.append(item)
    return out


def _safe_outbound_endpoint(node: dict):
    server = node.get("server")
    if not isinstance(server, str) or not server.strip():
        return None, None
    server = server.strip()
    port = None
    if node.get("server_port") not in (None, ""):
        port = _safe_port_field(node.get("server_port"))
    if not isinstance(port, int) or not (1 <= port <= 65535):
        ports = _safe_server_ports(node.get("server_ports"))
        if ports:
            try:
                port = int(ports[0].split(":")[0])
            except (ValueError, OverflowError):
                port = None
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return None, None
    return server, port


def _outbound_to_clash_impl(node: dict, name: str) -> dict:
    if not isinstance(node, dict):
        return None
    t = node.get("type")
    server, port = _safe_outbound_endpoint(node)
    if not server:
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
                if transport.get("max_early_data"):
                    proxy["ws-opts"]["max-early-data"] = transport["max_early_data"]
                    proxy["ws-opts"]["early-data-header-name"] = transport.get("early_data_header_name", "Sec-WebSocket-Protocol")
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
                if transport.get("max_early_data"):
                    proxy["ws-opts"]["max-early-data"] = transport["max_early_data"]
                    proxy["ws-opts"]["early-data-header-name"] = transport.get("early_data_header_name", "Sec-WebSocket-Protocol")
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
    elif t == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if (tls.get("utls") or {}).get("fingerprint"):
            proxy["client-fingerprint"] = tls["utls"]["fingerprint"]
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
                if transport.get("headers"):
                    proxy["ws-opts"]["headers"] = transport["headers"]
                if transport.get("max_early_data"):
                    proxy["ws-opts"]["max-early-data"] = transport["max_early_data"]
                    proxy["ws-opts"]["early-data-header-name"] = transport.get("early_data_header_name", "Sec-WebSocket-Protocol")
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
    elif t == "shadowsocks":
        proxy["type"] = "ss"
        proxy["cipher"] = node["method"]
        proxy["password"] = node["password"]
        if node.get("plugin"):
            plugin_name = str(node["plugin"]).strip()
            opts = {}
            for part in str(node.get("plugin_opts") or "").split(";"):
                part = part.strip()
                if not part:
                    continue
                if "=" in part:
                    k, _, v = part.partition("=")
                    opts[k.strip()] = v.strip()
                else:
                    opts[part] = True
            if plugin_name in ("obfs-local", "simple-obfs", "obfs"):
                proxy["plugin"] = "obfs"
                norm_opts = {}
                for k, v in opts.items():
                    if k == "obfs":
                        norm_opts["mode"] = v
                    elif k == "obfs-host":
                        norm_opts["host"] = v
                    else:
                        norm_opts[k] = v
                if norm_opts:
                    proxy["plugin-opts"] = norm_opts
            else:
                proxy["plugin"] = plugin_name
                if opts:
                    proxy["plugin-opts"] = opts
    elif t == "hysteria2":
        proxy["type"] = "hysteria2"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if tls.get("alpn"):
            proxy["alpn"] = _safe_str_list(tls.get("alpn"))
        obfs_d = node.get("obfs")
        if isinstance(obfs_d, dict) and obfs_d.get("type"):
            proxy["obfs"] = str(obfs_d.get("type"))
            proxy["obfs-password"] = str(obfs_d.get("password") or "")
        sp = _safe_server_ports(node.get("server_ports"))
        if sp:
            proxy["ports"] = ",".join(p.replace(":", "-") for p in sp)
    elif t == "tuic":
        proxy["type"] = "tuic"
        proxy["uuid"] = node["uuid"]
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        proxy["congestion-controller"] = str(node.get("congestion_control") or "bbr")
        proxy["udp-relay-mode"] = str(node.get("udp_relay_mode") or "native")
        if tls.get("alpn"):
            proxy["alpn"] = _safe_str_list(tls.get("alpn"))
    elif t == "anytls":
        proxy["type"] = "anytls"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if tls.get("alpn"):
            proxy["alpn"] = _safe_str_list(tls.get("alpn"))
        if (tls.get("utls") or {}).get("fingerprint"):
            proxy["client-fingerprint"] = tls["utls"]["fingerprint"]
    elif t == "http":
        tls = node.get("tls") or {}
        if not tls.get("enabled"):
            return None
        proxy["type"] = "http"
        proxy["udp"] = False
        proxy["tls"] = True
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if node.get("username") and node.get("password"):
            proxy["username"] = str(node["username"])
            proxy["password"] = str(node["password"])
    elif t == "socks5":
        proxy["type"] = "socks5"
        proxy["udp"] = True
        if node.get("username") and node.get("password"):
            proxy["username"] = str(node["username"])
            proxy["password"] = str(node["password"])
        tls = node.get("tls") or {}
        if tls.get("enabled"):
            proxy["tls"] = True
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
    elif t == "ssh":
        # S1-08: ssh 无分享链接但 Mihomo 原生支持, 必须能进 Clash 导出而不是静默丢弃
        ssh_user = str(node.get("user") or node.get("username") or "").strip()
        if not ssh_user:
            return None
        proxy["type"] = "ssh"
        proxy["username"] = ssh_user
        if node.get("password"):
            proxy["password"] = str(node["password"])
        if node.get("private_key"):
            proxy["private-key"] = str(node["private_key"])
        if node.get("host_key"):
            proxy["host-key"] = str(node["host_key"])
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
    server, port = _safe_outbound_endpoint(node)
    if not server:
        return ""
    # A3: URI 中 IPv6 字面量必须带方括号; outbound 内部始终保存裸地址
    server_uri = f"[{server}]" if ":" in server and not server.startswith("[") else server
    tls = node.get("tls") if isinstance(node.get("tls"), dict) else {}
    transport = node.get("transport") if isinstance(node.get("transport"), dict) else {}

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
            if _safe_headers_dict(transport.get("headers")).get("Host"):
                data["host"] = transport["headers"]["Host"]
            if transport.get("max_early_data"):
                sep = "&" if "?" in (data["path"] or "") else "?"
                data["path"] = (data["path"] or "") + f"{sep}ed={transport['max_early_data']}"
        elif ttype == "grpc":
            if transport.get("service_name"):
                data["path"] = transport["service_name"]
        elif ttype == "http":
            if transport.get("path"):
                data["path"] = transport["path"]
            if transport.get("host"):
                data["host"] = ",".join(_safe_str_list(transport.get("host")))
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
                if _safe_headers_dict(transport.get("headers")).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "http":
                if transport.get("host"):
                    q["host"] = ",".join(_safe_str_list(transport.get("host")))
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
                q["alpn"] = ",".join(_safe_str_list(tls.get("alpn")))
            if tls.get("utls"):
                q["fp"] = tls["utls"].get("fingerprint", "chrome")
            if tls.get("insecure"):
                q["allowInsecure"] = "1"
        if node.get("flow"):
            q["flow"] = node["flow"]
        query = urllib.parse.urlencode(q)
        return f"vless://{urllib.parse.quote(node['uuid'], safe='')}@{server_uri}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "trojan":
        q = {"security": "tls"}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(_safe_str_list(tls.get("alpn")))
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
                if _safe_headers_dict(transport.get("headers")).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "http":
                if transport.get("host"):
                    q["host"] = ",".join(_safe_str_list(transport.get("host")))
                if transport.get("path"):
                    q["path"] = transport["path"]
            elif ttype == "httpupgrade":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if transport.get("host"):
                    q["host"] = transport["host"]
        query = urllib.parse.urlencode(q)
        return f"trojan://{urllib.parse.quote(node['password'], safe='')}@{server_uri}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "shadowsocks":
        # SIP002: userinfo = urlsafe-base64(method:password), ★ 必须保留 padding ("=")
        # 实测: rstrip("=") 砍 padding 后 v2rayN 解析失败 (无 padding 的畸形 base64)
        # urlsafe 字母表 (A-Za-z0-9-_) + "=" 均为 URI 合法字符, 不需再 quote (quote 反而破坏 "=")
        userinfo = base64.urlsafe_b64encode(
            f"{node['method']}:{node['password']}".encode()).decode()
        ss_q = {}
        if node.get("plugin"):
            plugin_str = str(node["plugin"])
            if node.get("plugin_opts"):
                plugin_str += ";" + str(node["plugin_opts"])
            ss_q["plugin"] = plugin_str
        ss_query = f"?{urllib.parse.urlencode(ss_q)}" if ss_q else ""
        return f"ss://{userinfo}@{server_uri}:{port}{ss_query}#{urllib.parse.quote(name)}"
    if t == "hysteria2":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(_safe_str_list(tls.get("alpn")))
        if tls.get("insecure"):
            q["insecure"] = "1"
        obfs_d = node.get("obfs")
        if isinstance(obfs_d, dict) and obfs_d.get("type"):
            q["obfs"] = str(obfs_d.get("type"))
            q["obfs-password"] = str(obfs_d.get("password") or "")
        sp = _safe_server_ports(node.get("server_ports"))
        if sp:
            q["mport"] = ",".join(p.replace(":", "-") for p in sp)
        query = urllib.parse.urlencode(q)
        return f"hysteria2://{urllib.parse.quote(node['password'], safe='')}@{server_uri}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "tuic":
        q = {
            "congestion_control": node.get("congestion_control", "bbr"),
            "udp_relay_mode": node.get("udp_relay_mode", "native"),
            "alpn": ",".join(_safe_str_list(tls.get("alpn")) or ["h3"]),
        }
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["allow_insecure"] = "1"
        query = urllib.parse.urlencode(q)
        return f"tuic://{urllib.parse.quote(node['uuid'], safe='')}:{urllib.parse.quote(node['password'], safe='')}@{server_uri}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "anytls":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(_safe_str_list(tls.get("alpn")))
        if tls.get("insecure"):
            q["insecure"] = "1"
        if (tls.get("utls") or {}).get("fingerprint"):
            q["fp"] = tls["utls"]["fingerprint"]
        query = urllib.parse.urlencode(q)
        return f"anytls://{urllib.parse.quote(node['password'], safe='')}@{server_uri}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "http":
        if not tls.get("enabled"):
            return ""
        auth = ""
        if node.get("username") and node.get("password"):
            auth = f"{urllib.parse.quote(str(node['username']), safe='')}:{urllib.parse.quote(str(node['password']), safe='')}@"
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["insecure"] = "1"
        q_str = f"?{urllib.parse.urlencode(q)}" if q else ""
        return f"https://{auth}{server_uri}:{port}{q_str}#{urllib.parse.quote(name)}"
    if t == "socks5":
        auth = ""
        if node.get("username") and node.get("password"):
            auth = f"{urllib.parse.quote(str(node['username']), safe='')}:{urllib.parse.quote(str(node['password']), safe='')}@"
        q = {}
        if tls.get("enabled"):
            q["tls"] = "1"
            if tls.get("server_name"):
                q["sni"] = tls["server_name"]
            if tls.get("insecure"):
                q["insecure"] = "1"
        q_str = f"?{urllib.parse.urlencode(q)}" if q else ""
        return f"socks5://{auth}{server_uri}:{port}{q_str}#{urllib.parse.quote(name)}"
    return ""


# ═══════════════════════════════════════════N═══════════════════════
# 分类 + 导出
# ═══════════════════════════════════════════N═══════════════════════

def scamalytics_fraud_score(ip: str) -> int:
    """Scamalytics 免费风控评分 (带 24h 本地缓存)
    返回 0-100: 越高越危险; 失败返回 -1 (不参与判定)"""
    try:
        ip = str(ipaddress.ip_address(str(ip or "").strip()))
    except ValueError:
        return -1
    cache = _load_ip_cache()
    try:
        with _IP_CACHE_LOCK:
            ent = cache.get(f"scam:{ip}")
            if ent:
                ts_raw = ent.get("ts", 0)
                if isinstance(ts_raw, bool):
                    raise TypeError("bool ts")
                ts = float(ts_raw)
                if math.isfinite(ts) and time.time() - ts < IP_INTEL_CACHE_TTL:
                    val_raw = ent["val"]
                    if isinstance(val_raw, bool):
                        raise TypeError("bool val")
                    if isinstance(val_raw, float) and not math.isfinite(val_raw):
                        raise ValueError("non-finite val")
                    val = int(val_raw)
                    if 0 <= val <= 100:
                        return val
    except (TypeError, ValueError, KeyError, OverflowError):
        pass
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


def classify_and_export(test_results: list, deadline_ts: float = None, sh_extra_out: list = None):
    """deadline_ts: job 级总截止时间 (A1), 各外部复核阶段都不得越过它。
    sh_extra_out: 可选输出列表，由调用方传入并显式转交 export_all，避免模块级全局状态残留。"""
    print("[*] 出口 IP 离线初标 (MaxMind GeoLite2；在线权威统一走 IPPure) ...")
    country_reader = asn_reader = None
    openasn_reader = _open_openasn_db()
    try:
        country_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "Country.mmdb"))
        asn_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "ASN.mmdb"))
    except Exception as e:
        print(f"[!] MaxMind 数据库打开失败: {e}")

    nodes = []
    past_deadline = False
    try:
        for r in test_results:
            if not isinstance(r, dict):
                continue
            _normalize_node_fields(r)
            if deadline_ts and time.time() >= deadline_ts:
                past_deadline = True
            exit_ip = r.get("exit_ip") or ""
            online_country = r.get("exit_country_online")
            country = online_country
            asn, org = r.get("exit_asn_online"), r.get("exit_asn_org_online")
            if isinstance(asn, int) and not isinstance(asn, bool):
                pass
            elif isinstance(asn, str):
                m = re.match(r"AS(\d+)", asn)
                if m:
                    try:
                        asn = int(m.group(1))
                    except (ValueError, OverflowError):
                        asn = None
                else:
                    asn = None

            # 在线情报缺失 → 本地 MaxMind 离线字典兜底
            if country_reader and exit_ip and (not country or not asn):
                off_c, off_asn, off_org = offline_ip_lookup(exit_ip, country_reader, asn_reader)
                country = country or off_c
                asn = asn or off_asn
                org = org or off_org

            # ★ 仅当有 exit_ip 但查不到国家 (如出口为内网/特殊段) 时，才谨慎回退入口 IP；
            #    无任何 exit_ip 的节点直接归为 OTHER，避免把出站异常节点混入具体国家
            if not past_deadline and exit_ip and (not country or country in ("OTHER", "ZZ")) and r.get("server"):
                srv_ip = r["server"] if is_ip_literal(r["server"]) else resolve_host(r["server"])
                if srv_ip and country_reader:
                    off_c, srv_asn, srv_org = offline_ip_lookup(srv_ip, country_reader, asn_reader)
                    if off_c and off_c not in ("OTHER", "ZZ"):
                        country = off_c
                        asn, org = asn or srv_asn, org or srv_org

            if r.get("ippure_checked") and r.get("net_type"):
                rc = r.get("country")
                if rc and rc not in ("OTHER", "ZZ"):
                    country = rc
                asn = r.get("asn") if r.get("asn") is not None else asn
                org = r.get("org") or org
                net_type = r["net_type"]
                confidence = _safe_int_field(r.get("confidence"), 0)
            else:
                net_type, confidence = classify_network_type(
                    exit_ip, country, asn, org, None, openasn_reader=openasn_reader,
                    allow_rdns=not past_deadline)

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

            fs_raw = r.get("fraud_score")
            try:
                fraud_score = int(fs_raw) if fs_raw is not None and not isinstance(fs_raw, bool) else -1
            except (TypeError, ValueError, OverflowError):
                fraud_score = -1
            item_node = {
                "raw": r.get("raw") or "",
                "server": r.get("server") or "",
                "port": r.get("port"),
                "proto": r.get("proto") or "",
                "outbound": r.get("outbound"),
                "country": _normalize_country_code(country),
                "net_type": net_type,
                "confidence": confidence,
                "exit_ip": exit_ip,
                "asn": asn,
                "org": org,
                "isp": r.get("exit_isp_online") or "",
                "fraud_score": fraud_score,
                "latency_ms": r.get("latency_ms"),
                "speed_bps": r.get("speed_bps"),
                "udp_ok": bool(r.get("udp_ok")),
                "dns_ok": bool(r.get("dns_ok")),
                "is_warp": bool(r.get("is_warp")),
                "is_airport": is_airport,
                "mitm_risk": bool(r.get("mitm_risk")),
                "mitm_verified": r.get("mitm_verified") if isinstance(r.get("mitm_verified"), bool) else None,
                "is_stalled": bool(r.get("is_stalled")),
            }
            # 保留分片阶段已完成的 IPPure 与实测速结果，避免 merge 重复执行
            for extra_k in (
                "ippure_checked", "ippure_attempted", "ippure_is_residential", "ippure_is_broadcast",
                "ippure_fraud_score", "is_native", "speed_mbps", "speed_probed",
                "speed_probe_failed", "speed_stalled", "insecure_tls", "security_note", "jitter_ms",
            ):
                if extra_k in r:
                    item_node[extra_k] = r[extra_k]
            nodes.append(item_node)
    finally:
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
    # 去重优先保留安全评估通过的节点: 避免"快但弱 TLS/明文"节点挤掉"稍慢但可信 TLS"节点后被安全过滤整组丢弃
    def _pre_sec_rank(node) -> int:
        try:
            ob = node.get("outbound")
            if not isinstance(ob, dict):
                return 0
            sec_ok, insecure, _ = assess_node_security(dict(ob), node.get("proto", ""))
            if not sec_ok:
                return 0
            return 1 if insecure else 2
        except Exception:
            return 0

    best_by_key = {}
    for n in safe_nodes:
        srv = (n.get("server") or "").lower()
        key = (f"{n['exit_ip']}|{srv}:{n['port']}|{n['proto']}"
               if n["exit_ip"] else f"{srv}:{n['port']}|{n['proto']}|{n['raw'][:64]}")
        cur = best_by_key.get(key)
        if not cur:
            best_by_key[key] = n
            continue
        rank_new, rank_cur = _pre_sec_rank(n), _pre_sec_rank(cur)
        if rank_new > rank_cur or (rank_new == rank_cur and _safe_latency_ms(n) < _safe_latency_ms(cur)):
            best_by_key[key] = n
    unique_nodes = list(best_by_key.values())
    dup_dropped = len(safe_nodes) - len(unique_nodes)
    print(f"[*] 去重: {len(safe_nodes)} → {len(unique_nodes)} (剔除重复 {dup_dropped})")

    # 收集家宽候选 (同 exit_ip 多条入口路线先全部保留参与测速，测速排序后再按 exit_ip 择优去重，避免唯一慢入口误杀真家宽)
    # ★ 链式复测 (chain_retest) 双跳失败的家宽候选 → 统一降级普通区 (datacenter, 保留在总订阅/国家普通区, 退出家宽专区)
    chain_failed_raws = set()
    chain_failed_keys = set()
    for r in test_results:
        if not isinstance(r, dict):
            continue
        _normalize_node_fields(r)
        if r.get("_chain_failed"):
            chain_failed_raws.add(r.get("raw"))
            _ob = r.get("outbound")
            if isinstance(_ob, dict):
                chain_failed_keys.add(((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(_ob, r.get("proto", ""))))
    residential = []
    for n in unique_nodes:
        if n["net_type"] in ("residential", "mobile") and n["confidence"] >= 60:
            _nob = n.get("outbound")
            _nkey = ((n.get("server") or "").lower(), n.get("port"), n.get("proto"), cred_fingerprint(_nob, n.get("proto", ""))) if isinstance(_nob, dict) else None
            if n.get("raw") in chain_failed_raws or (_nkey and _nkey in chain_failed_keys):
                n["chain_failed"] = True
                n["net_type"] = "datacenter"
                n["confidence"] = 70
                continue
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
            deadline_ts=_cap_deadline(_budget_deadline(IPPURE_BUDGET_SEC), deadline_ts, 0.6),
        )
        prev_res_cnt = len(residential)
        residential = [
            n for n in unique_nodes
            if n.get("net_type") in ("residential", "mobile")
            and n.get("confidence", 0) >= 60
            and not n.get("chain_failed")
            and not (0 <= n.get("fraud_score", -1) >= RES_MAX_FRAUD_SCORE)
        ]
        res_ids = {id(n) for n in residential}
        unique_nodes = [
            n for n in unique_nodes
            if not (0 <= n.get("fraud_score", -1) >= (RES_MAX_FRAUD_SCORE if id(n) in res_ids else MAX_FRAUD_SCORE))
        ]
        unique_ids = {id(x) for x in unique_nodes}
        residential = [n for n in residential if id(n) in unique_ids]
        res_ids = {id(n) for n in residential}
        non_residential = [n for n in unique_nodes if id(n) not in res_ids]
        print(f"[+] IPPure 一段校正后家宽候选: {prev_res_cnt} → {len(residential)}")

    # 排序: 家宽在前, 延迟升序
    unique_nodes.sort(key=lambda x: (0 if id(x) in res_ids else 1, _safe_latency_ms(x)))
    residential.sort(key=_safe_latency_ms)
    non_residential.sort(key=_safe_latency_ms)
    # ★ 链式复测双跳失败的家宽 → 降级普通区 (v2rayN 链式场景不可靠)
    #    保留在总订阅/国家订阅里 (直连场景仍可用), 只是退出家宽专区

    # 重建 outbound (测活阶段的 outbound 已验证可用); 剥离测试专用字段 (detour 等绝不入订阅)
    # P2 安全分级: 剔除明文/弱加密协议；普通/机场严格剔除不信任 TLS，稀缺家宽若已过端到端防 MITM 校验则保留并标 ⚠TLS 后排
    filtered_nodes = []
    sh_extra_cands = []
    weak_dropped = 0
    insecure_tls_dropped = 0
    res_insecure_tls_kept = 0
    sh_insecure_tls_kept = 0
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
            n["insecure_tls"] = insecure_tls
            if sec_reason:
                n["security_note"] = sec_reason
            if insecure_tls:
                if id(n) in res_ids and n.get("mitm_verified") is True:
                    res_insecure_tls_kept += 1
                else:
                    insecure_tls_dropped += 1
                    if (
                        SOCKS_HTTPS_ALLOW_INSECURE_TLS
                        and n.get("proto") in ("http", "socks5")
                        and n.get("mitm_verified") is True
                    ):
                        sh_extra_cands.append(n)
                        sh_insecure_tls_kept += 1
                    continue
        else:
            continue
        filtered_nodes.append(n)
    if weak_dropped or insecure_tls_dropped or res_insecure_tls_kept or sh_insecure_tls_kept:
        print(
            f"[*] 安全策略剔除: 弱加密/明文 {weak_dropped} 个 | 普通/机场不信任 TLS {insecure_tls_dropped} 个 "
            f"| 家宽保留 ⚠TLS(已过端到端防MITM) {res_insecure_tls_kept} 个 "
            f"| HTTPS/SOCKS5 专区候选保留 ⚠TLS {sh_insecure_tls_kept} 个"
        )
    unique_nodes = filtered_nodes
    unique_set = {id(n) for n in unique_nodes}
    residential = [n for n in residential if id(n) in unique_set]
    res_ids = {id(n) for n in residential}
    non_residential = [n for n in unique_nodes if id(n) not in res_ids]

    # 严格中位延迟硬过滤 (普通/机场 ≤ MAX_LATENCY_MS，家宽 ≤ RES_MAX_LATENCY_MS)
    _lat_val = _safe_latency_ms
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
        bps = _safe_float_field(n.get("speed_bps"), 0.0)
        if bps > 0 and not n.get("speed_mbps"):
            n["speed_mbps"] = round(bps * 8.0 / 1_000_000.0, 2)

    # 统一全量实测速 (若分片阶段已完成测速则直接跳过，仅补测未测节点)
    sh_extra_cands = [
        n for n in sh_extra_cands
        if 0 <= _lat_val(n) <= MAX_LATENCY_MS
        and not (0 <= _safe_int_field(n.get("fraud_score"), -1) >= MAX_FRAUD_SCORE)
    ]
    need_spd_res = [n for n in residential if not n.get("speed_probed") and not n.get("speed_probe_failed")]
    need_spd_non = [n for n in non_residential if not n.get("speed_probed") and not n.get("speed_probe_failed")]
    need_spd_sh = [n for n in sh_extra_cands if not n.get("speed_probed") and not n.get("speed_probe_failed")]
    if need_spd_res or need_spd_non:
        speed_deadline_ts = _cap_deadline(_budget_deadline(SPEED_PROBE_BUDGET_SEC), deadline_ts, 0.75)
        probe_top_nodes_speed(need_spd_res, need_spd_non, deadline_ts=speed_deadline_ts)
    if need_spd_sh:
        # 专区候选独立预算切片与配额上限，避免海量开放 HTTPS/SOCKS5 挤占主池/家宽测速名额
        if SOCKS_HTTPS_SPEED_MAX_NODES > 0 and len(need_spd_sh) > SOCKS_HTTPS_SPEED_MAX_NODES:
            need_spd_sh = sorted(need_spd_sh, key=_safe_latency_ms)[:SOCKS_HTTPS_SPEED_MAX_NODES]
        sh_speed_deadline_ts = _cap_deadline(
            _budget_deadline(SOCKS_HTTPS_SPEED_BUDGET_SEC), deadline_ts, 0.9
        )
        probe_top_nodes_speed([], need_spd_sh, deadline_ts=sh_speed_deadline_ts)

    # 严格真实吞吐硬门槛 (普通/机场 ≥ MIN_SPEED_MBPS，家宽 ≥ RES_MIN_SPEED_MBPS)
    def _pass_speed(node, min_mbps: float) -> bool:
        if node.get("speed_probe_failed") or node.get("speed_stalled"):
            return False
        # 必须经过真实测速，未测速/预算截断节点不得凭 liveness speed_bps 回填值通过门槛
        if node.get("speed_probed") is not True:
            return False
        return _safe_float_field(node.get("speed_mbps"), 0.0) >= min_mbps
    res_before_spd, non_before_spd = len(residential), len(non_residential)
    residential = [n for n in residential if _pass_speed(n, RES_MIN_SPEED_MBPS)]
    non_residential = [n for n in non_residential if _pass_speed(n, MIN_SPEED_MBPS)]
    sh_extra_passed = [
        n for n in sh_extra_cands
        if _pass_speed(n, SOCKS_HTTPS_MIN_SPEED_MBPS)
        and not (0 <= _safe_int_field(n.get("fraud_score"), -1) >= MAX_FRAUD_SCORE)
    ]
    sh_extra_passed.sort(key=lambda x: (-_safe_float_field(x.get("speed_mbps"), 0.0), _lat_val(x)))
    _sh_seen_ips = set()
    _sh_dedup = []
    for n in sh_extra_passed:
        eip = n.get("exit_ip")
        if eip:
            if eip in _sh_seen_ips:
                continue
            _sh_seen_ips.add(eip)
        _sh_dedup.append(n)
    if isinstance(sh_extra_out, list):
        sh_extra_out.clear()
        sh_extra_out.extend(_sh_dedup)
    if sh_extra_cands:
        print(f"[*] HTTPS/SOCKS5 专区⚠TLS独立筛选(≥{SOCKS_HTTPS_MIN_SPEED_MBPS:g}Mbps, ≤{MAX_LATENCY_MS}ms, fraud<{MAX_FRAUD_SCORE}): {len(_sh_dedup)}/{len(sh_extra_cands)} (按出口IP去重后)")
    spd_dropped_res = res_before_spd - len(residential)
    spd_dropped_non = non_before_spd - len(non_residential)
    print(f"[*] 吞吐硬门槛: 普通/机场(≥{MIN_SPEED_MBPS:g}Mbps) {len(non_residential)}/{non_before_spd} (剔除 {spd_dropped_non}) | 家宽(≥{RES_MIN_SPEED_MBPS:g}Mbps) {len(residential)}/{res_before_spd} (剔除 {spd_dropped_res})")
    _funnel_update({
        "res_before_speed": res_before_spd,
        "res_dropped_speed": spd_dropped_res,
        "ippure_unchecked_dc": sum(
            1 for n in non_residential if not n.get("ippure_checked") and n.get("net_type") == "datacenter"
        ),
    })
    unique_nodes = residential + non_residential

    # IPPure 第二段: 对全部通过测速且尚未在分片尝试复核的高速节点执行主权威复核 (最多 3 次重试，默认不限时)
    ippure_stage2_targets = [n for n in non_residential if not n.get("ippure_checked") and not n.get("ippure_attempted")]
    if ippure_stage2_targets:
        probe_nodes_ippure(
            ippure_stage2_targets,
            label="IPPure 二段(高速终筛)",
            deadline_ts=_cap_deadline(_budget_deadline(IPPURE_BUDGET_SEC), deadline_ts, 0.35),
        )
        res_set_cur = {id(n) for n in residential}
        new_non = []
        added_cnt = 0
        for n in non_residential:
            if (
                id(n) not in res_set_cur
                and not n.get("chain_failed")
                and n.get("net_type") in ("residential", "mobile")
                and _safe_int_field(n.get("confidence"), 0) >= 60
                and 0 <= _safe_latency_ms(n) <= RES_MAX_LATENCY_MS
                and _safe_float_field(n.get("speed_mbps"), 0.0) >= RES_MIN_SPEED_MBPS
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
        if n.get("exit_ip") and _safe_int_field(n.get("fraud_score"), -1) < 0
    })
    if fallback_scam_ips:
        print(f"[*] Scamalytics 兜底补查 (仅 IPPure 缺失风险分): {len(fallback_scam_ips)} 个唯一出口 IP ...")
        scam_fallback = {}
        ex = ThreadPoolExecutor(max_workers=6)
        try:
            def _scam_worker(ip):
                if deadline_ts and time.time() >= deadline_ts:
                    return ip, -1
                return ip, scamalytics_fraud_score(ip)
            futs = {ex.submit(_scam_worker, ip): ip for ip in fallback_scam_ips}
            for fut in as_completed(futs):
                if deadline_ts and time.time() >= deadline_ts:
                    print("[!] Scamalytics 兜底达到时间预算，停止剩余查询")
                    break
                try:
                    ip, score = fut.result()
                except Exception:
                    continue
                if score >= 0:
                    scam_fallback[ip] = score
        finally:
            # 等待在途查询结束再落缓存, 避免保存后仍有线程回写缓存导致漏盘/并发修改
            ex.shutdown(wait=True, cancel_futures=True)
        if scam_fallback:
            for n in unique_nodes:
                if _safe_int_field(n.get("fraud_score"), -1) < 0 and n.get("exit_ip") in scam_fallback:
                    n["fraud_score"] = scam_fallback[n["exit_ip"]]
                    n["scamalytics_score"] = scam_fallback[n["exit_ip"]]
        print(f"[+] Scamalytics 兜底完成: {len(scam_fallback)}/{len(fallback_scam_ips)}")
    _save_ip_cache()  # A4: 无论是否走 scam 兜底都把本轮 rDNS/Scamalytics 缓存落盘

    before_final_fraud = len(unique_nodes)
    residential = [n for n in residential if not (0 <= _safe_int_field(n.get("fraud_score"), -1) >= RES_MAX_FRAUD_SCORE)]
    non_residential = [n for n in non_residential if not (0 <= _safe_int_field(n.get("fraud_score"), -1) >= MAX_FRAUD_SCORE)]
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
        -_safe_float_field(x.get("speed_mbps"), 0.0),
        _lat_val(x),
        -x["quality_score"],
    )
    sort_key_res = lambda x: (
        1 if x.get("insecure_tls") else 0,
        1 if (0 <= x.get("fraud_score", -1) >= RES_MAX_FRAUD_SCORE) else 0,
        0 if x.get("is_native") is True else (1 if x.get("is_native") is None else 2),
        -_safe_float_field(x.get("speed_mbps"), 0.0),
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
    _funnel_update({
        "res_before_ip_dedup": len(residential),
        "res_after_ip_dedup": len(res_dedup),
    })
    residential_all_before_dedup = residential
    residential = res_dedup

    # P1 对精选家宽节点执行 AI 解锁探测 (OpenAI GPT⁺/GPT · Gemini · Claude)
    ai_deadline = _cap_deadline(_budget_deadline(180), deadline_ts, 0.5) if deadline_ts else None
    probe_residential_ai_unlock(residential, deadline_ts=ai_deadline)

    # AI 探测完成后重算家宽评分并保持最终排序一致；全量总池保留多入口家宽节点
    residential_all = list(residential_all_before_dedup)
    for n in residential:
        n["quality_score"] = compute_node_score(n, is_residential=True)
    res_dedup_ids = {id(n) for n in residential}
    seen_all_res = set(res_dedup_ids)
    all_res_keep = list(residential)
    for n in residential_all:
        if id(n) not in seen_all_res:
            seen_all_res.add(id(n))
            all_res_keep.append(n)
    unique_nodes = all_res_keep + non_residential
    unique_nodes.sort(key=sort_key_non)
    residential.sort(key=sort_key_res)
    non_residential.sort(key=sort_key_non)

    return unique_nodes, residential, non_residential


_WEAK_SS_CIPHERS = {
    "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "chacha20", "chacha20-ietf",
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
    kind = str(outbound.get("type") or proto or "").lower()
    tls_cfg = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
    insecure_tls = bool(tls_cfg.get("insecure"))

    if kind == "shadowsocks":
        method = str(outbound.get("method") or "").lower().strip()
        if method in _WEAK_SS_CIPHERS or method.startswith("camellia-"):
            return False, insecure_tls, f"weak ss cipher: {method}"
    elif kind == "vmess":
        try:
            alter_id = int(outbound.get("alter_id") or 0)
        except (TypeError, ValueError, OverflowError):
            alter_id = 0
        if alter_id > 0:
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
    lat = _safe_latency_ms(node)
    score += max(0.0, 200.0 - lat * 0.2)
    speed_mbps = _safe_float_field(node.get("speed_mbps"), 0.0)
    if speed_mbps > 0:
        score += min(400.0, speed_mbps * 5.0)
    ai_tags = node.get("ai_tags")
    if not isinstance(ai_tags, (list, tuple)):
        ai_tags = []
    score += len(ai_tags) * 40.0
    if node.get("udp_ok"):
        score += 20.0
    if node.get("is_native") is True:
        score += 25.0
    if node.get("insecure_tls"):
        score -= 150.0
    fraud = _safe_int_field(node.get("fraud_score"), -1)
    if fraud >= 40:
        score -= fraud * 1.5
    if node.get("speed_stalled"):
        score -= 250.0
    # A3 抖动扣分: 仅当有有效 jitter_ms 时生效 (缺失/非法按中性不奖不罚)
    jitter_ms = _safe_float_field(node.get("jitter_ms"), -1.0)
    if jitter_ms >= 0.0 and JITTER_MAX_PENALTY > 0.0 and JITTER_PENALTY_PER_MS > 0.0:
        jitter_penalty = max(0.0, jitter_ms - JITTER_FREE_MS) * JITTER_PENALTY_PER_MS
        if jitter_penalty > JITTER_MAX_PENALTY:
            jitter_penalty = JITTER_MAX_PENALTY
        score -= jitter_penalty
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

    def _run_speed_batch(batch):
        nonlocal budget_hit
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            for node in batch:
                node["speed_deferred"] = True
            return
        ports = _alloc_socks_ports(len(batch))
        try:
            cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(batch, ports)])
        except Exception:
            cfg = {}
        if not cfg.get("listeners"):
            _release_reserved_ports(ports)
            if len(batch) > 1:
                mid = len(batch) // 2
                _run_speed_batch(batch[:mid])
                _run_speed_batch(batch[mid:])
            else:
                batch[0]["speed_probe_failed"] = True
            return
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = None
        try:
            home_dir = tempfile.mkdtemp(prefix="mh_spd_", dir=RUNTIME_DIR)
            cfg_path = os.path.join(home_dir, "config.yaml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        except Exception:
            if home_dir:
                shutil.rmtree(home_dir, ignore_errors=True)
            _release_reserved_ports(ports)
            if len(batch) > 1:
                mid = len(batch) // 2
                _run_speed_batch(batch[:mid])
                _run_speed_batch(batch[mid:])
            else:
                batch[0]["speed_probe_failed"] = True
            return
        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("spd_no_port", f"[!] 实测速批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                _stop_mihomo(proc, home_dir)
                proc = None
                home_dir = None
                _release_reserved_ports(ports)
                if len(batch) > 1:
                    mid = len(batch) // 2
                    _run_speed_batch(batch[:mid])
                    _run_speed_batch(batch[mid:])
                else:
                    batch[0]["speed_probe_failed"] = True
                return
            if _proc_exited(proc):
                raise RuntimeError(f"speed batch concord exited early (rc={proc.returncode})")
            ready_set = set(ready_ports)

            def _speed_one(pair):
                node, sport = pair
                if node.get("speed_probed") or node.get("speed_probe_failed"):
                    return
                if deadline_ts and time.time() >= deadline_ts:
                    node["speed_deferred"] = True
                    return
                is_res_cand = (id(node) in res_id_set)
                win_sec = RES_SPEED_PROBE_TIMEOUT if is_res_cand else SPEED_PROBE_TIMEOUT
                conn_sec = 6.0 if is_res_cand else 4.0
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                best_bytes = 0
                best_dt = 0.0
                best_mbps = 0.0
                best_jitter_ms = None
                for url in probe_urls:
                    if deadline_ts and time.time() >= deadline_ts:
                        break  # A21: 批内也检查 deadline, 到点立即放弃该节点
                    t_transfer = None
                    cur_bytes = 0
                    had_error = False
                    chunk_ts = []
                    try:
                        with sess.get(url, proxies=proxies, timeout=(conn_sec, win_sec), stream=True) as r:
                            if r.status_code != 200:
                                continue
                            t_transfer = time.time()
                            for chunk in r.iter_content(chunk_size=65536):
                                now = time.time()
                                if chunk:
                                    cur_bytes += len(chunk)
                                    chunk_ts.append(now)
                                if cur_bytes >= SPEED_PROBE_BYTES or (now - t_transfer) >= win_sec:
                                    break
                    except Exception:
                        had_error = True
                    if cur_bytes > 0 and t_transfer is not None:
                        raw_dt = time.time() - t_transfer
                        if had_error and (cur_bytes < 512 * 1024 or raw_dt < 0.25):
                            continue
                        cur_dt = max(0.05, raw_dt)
                        cur_mbps = (cur_bytes * 8.0) / (cur_dt * 1_000_000.0)
                        if cur_mbps > best_mbps:
                            best_bytes, best_dt, best_mbps = cur_bytes, cur_dt, cur_mbps
                            best_jitter_ms = _jitter_from_timestamps(chunk_ts)
                        # 普通节点拿到有效结果即止; 家宽候选若低于门槛则继续试备用测速源取最高值
                        if (not is_res_cand) or cur_mbps >= RES_MIN_SPEED_MBPS:
                            break
                if best_bytes > 0 and best_dt > 0:
                    node["speed_mbps"] = round(best_mbps, 2)
                    node["speed_probed"] = True
                    node["speed_probe_failed"] = False
                    if best_jitter_ms is not None:
                        node["jitter_ms"] = best_jitter_ms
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
            _stop_mihomo(proc, home_dir)
            proc = None
            home_dir = None
            _release_reserved_ports(ports)
            if len(batch) == 1:
                if not batch[0].get("speed_probed"):
                    batch[0]["speed_probe_failed"] = True
                return
            pending = [n for n in batch if not n.get("speed_probed") and not n.get("speed_probe_failed")]
            if len(pending) > 1:
                mid = len(pending) // 2
                _run_speed_batch(pending[:mid])
                _run_speed_batch(pending[mid:])
            elif len(pending) == 1:
                _run_speed_batch(pending)
            else:
                for node in batch:
                    if not node.get("speed_probed"):
                        node["speed_probe_failed"] = True
        finally:
            _stop_mihomo(proc, home_dir)
            _release_reserved_ports(ports)

    for i in range(0, len(candidates), batch_size):
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            print(f"[!] 实测速时间预算已到 ({i}/{len(candidates)})，其余未测节点按未达标剔除")
            for rest_node in candidates[i:]:
                rest_node["speed_deferred"] = True
            break
        try:
            _run_speed_batch(candidates[i:i + batch_size])
        except Exception as e:
            print(f"[!] 实测速批次异常已隔离: {type(e).__name__}: {str(e)[:80]}")
            for node in candidates[i:i + batch_size]:
                if not node.get("speed_probed"):
                    node["speed_probe_failed"] = True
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
    fscore_val = -1
    if has_fs:
        try:
            if isinstance(fscore_raw, int) or math.isfinite(fscore_raw):
                fscore_int = int(fscore_raw)
                if 0 <= fscore_int <= 100:
                    fscore_val = fscore_int
        except (OverflowError, ValueError, TypeError):
            pass

    rescued_any = False
    cc_val = str(info.get("countryCode") or "").strip().upper()
    asn_raw = info.get("asn")
    asn_val = int(asn_raw) if isinstance(asn_raw, int) and not isinstance(asn_raw, bool) else None
    org_val = str(info.get("asOrganization") or "").strip()[:120]
    ip_val = str(info.get("ip") or "").strip()
    ip_mismatch = bool(expected_ip and ip_val and ip_val != expected_ip)
    targets = nodes[:1] if ip_mismatch else nodes
    for n in targets:
        n["ippure_checked"] = True
        n["ippure_attempted"] = True
        if ip_val and (not n.get("exit_ip") or ip_mismatch):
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
        # 主权威判定: IPPure isResidential 决定是否家宽（仅跳过硬编码 CDN/Anycast 段与链式复测失败节点）
        if is_res_val is True and n.get("net_type") != "cdn" and not n.get("chain_failed"):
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
        if not isinstance(n, dict) or not n.get("outbound") or n.get("ippure_checked") or n.get("ippure_attempted") or id(n) in seen_ids:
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
    mismatch_retry = []
    mismatch_seen = set()

    def _run_ippure_batch(batch, is_retry=False):
        nonlocal checked_ok, rescued_cnt, native_cnt, broadcast_cnt, budget_hit
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            return
        ports = _alloc_socks_ports(len(batch))
        try:
            cfg = build_batch_test_config([(n["outbound"], p) for (_, n), p in zip(batch, ports)])
        except Exception:
            cfg = {}
        if not cfg.get("listeners"):
            _release_reserved_ports(ports)
            if len(batch) > 1:
                mid = len(batch) // 2
                _run_ippure_batch(batch[:mid], is_retry=is_retry)
                _run_ippure_batch(batch[mid:], is_retry=is_retry)
            return
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = None
        try:
            home_dir = tempfile.mkdtemp(prefix="mh_ipp_", dir=RUNTIME_DIR)
            cfg_path = os.path.join(home_dir, "config.yaml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        except Exception:
            if home_dir:
                shutil.rmtree(home_dir, ignore_errors=True)
            _release_reserved_ports(ports)
            if len(batch) > 1:
                mid = len(batch) // 2
                _run_ippure_batch(batch[:mid], is_retry=is_retry)
                _run_ippure_batch(batch[mid:], is_retry=is_retry)
            return
        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("probe_no_port", f"[!] 探测批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                _stop_mihomo(proc, home_dir)
                proc = None
                home_dir = None
                _release_reserved_ports(ports)
                if len(batch) > 1:
                    mid = len(batch) // 2
                    _run_ippure_batch(batch[:mid], is_retry=is_retry)
                    _run_ippure_batch(batch[mid:], is_retry=is_retry)
                return
            if _proc_exited(proc):
                raise RuntimeError(f"ippure batch concord exited early (rc={proc.returncode})")
            ready_set = set(ready_ports)

            def _fetch_one(item):
                key, _rep, sport = item
                if any(m.get("ippure_checked") or m.get("ippure_attempted") for m in groups.get(key, [])):
                    return key, None
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                attempted = False
                for attempt in range(IPPURE_MAX_ATTEMPTS):
                    if deadline_ts and time.time() >= deadline_ts:
                        break  # A21: 批内 deadline 检查
                    attempted = True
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
                if attempted:
                    for _m in groups.get(key, []):
                        _m["ippure_attempted"] = True  # 已实际尝试(失败); 预算 break 未发请求的不标记
                return key, None

            items = [(k, n, p) for (k, n), p in zip(batch, ports) if p in ready_set]
            with ThreadPoolExecutor(max_workers=min(IPPURE_WORKERS, len(items))) as ex:
                for key, info in ex.map(_fetch_one, items):
                    if not info:
                        continue
                    if not is_retry:
                        checked_ok += 1
                        if info.get("isBroadcast") is False:
                            native_cnt += 1
                        elif info.get("isBroadcast") is True:
                            broadcast_cnt += 1
                    expected_ip = key[3:] if key.startswith("ip:") else ((groups.get(key) or [{}])[0].get("_ippure_expected_ip") or "")
                    prev_res_ids = {id(m) for m in groups[key] if m.get("net_type") == "residential"}
                    if apply_ippure_info(groups[key], info, expected_ip=expected_ip):
                        rescued_cnt += sum(
                            1 for m in groups[key]
                            if id(m) not in prev_res_ids
                            and m.get("net_type") == "residential"
                            and m.get("ippure_is_residential") is True
                        )
                    if expected_ip and info.get("ip") and str(info.get("ip")).strip() != expected_ip:
                        for _m in groups[key]:
                            if not _m.get("ippure_checked") and not _m.get("ippure_attempted") and id(_m) not in mismatch_seen:
                                mismatch_seen.add(id(_m))
                                # 重试使用 id: 键, 必须随身携带期望出口 IP, 否则错配守卫失效会污染节点情报
                                _m["_ippure_expected_ip"] = expected_ip
                                mismatch_retry.append(_m)
        except Exception:
            _stop_mihomo(proc, home_dir)
            proc = None
            home_dir = None
            _release_reserved_ports(ports)
            if len(batch) == 1:
                return
            pending = [
                it for it in batch
                if not any(m.get("ippure_checked") or m.get("ippure_attempted") for m in groups.get(it[0], []))
            ]
            if len(pending) > 1:
                mid = len(pending) // 2
                _run_ippure_batch(pending[:mid], is_retry=is_retry)
                _run_ippure_batch(pending[mid:], is_retry=is_retry)
            elif len(pending) == 1:
                _run_ippure_batch(pending, is_retry=is_retry)
        finally:
            _stop_mihomo(proc, home_dir)
            _release_reserved_ports(ports)

    for i in range(0, len(representatives), batch_size):
        if deadline_ts and time.time() >= deadline_ts:
            budget_hit = True
            print(f"[!] {label} 时间预算已到 ({i}/{len(representatives)})，其余保持原判定")
            break
        try:
            _run_ippure_batch(representatives[i:i + batch_size])
        except Exception as e:
            print(f"[!] {label} 批次异常已隔离: {type(e).__name__}: {str(e)[:80]}")

    max_retry_rounds = 3
    for _round in range(max_retry_rounds):
        if budget_hit or (deadline_ts and time.time() >= deadline_ts):
            break
        leftover = [
            n for n in mismatch_retry
            if n.get("outbound") and not n.get("ippure_checked") and not n.get("ippure_attempted")
        ]
        if not leftover:
            break
        retry_groups = {}
        retry_reps = []
        seen_retry = set()
        for n in leftover:
            if id(n) in seen_retry:
                continue
            seen_retry.add(id(n))
            key = f"id:{id(n)}"
            retry_groups[key] = [n]
            retry_reps.append((key, n))
        groups.update(retry_groups)
        for i in range(0, len(retry_reps), batch_size):
            if deadline_ts and time.time() >= deadline_ts:
                budget_hit = True
                break
            try:
                _run_ippure_batch(retry_reps[i:i + batch_size], is_retry=True)
            except Exception as e:
                print(f"[!] {label} 复核重试批次异常已隔离: {type(e).__name__}: {str(e)[:80]}")

    for _n in nodes:
        if isinstance(_n, dict):
            _n.pop("_ippure_expected_ip", None)
    for _n in mismatch_retry:
        if isinstance(_n, dict):
            _n.pop("_ippure_expected_ip", None)
    tag = " (预算截断)" if budget_hit else ""
    print(f"[+] {label} 完成{tag}: 命中 {checked_ok}/{len(representatives)} | 原生 {native_cnt} / 广播 {broadcast_cnt} | 新识别家宽 {rescued_cnt}")
    return rescued_cnt


def probe_residential_ai_unlock(residential_nodes: list, deadline_ts: float = None):
    """对全部家宽节点分批探测 ChatGPT (Web+App -> GPT⁺/GPT) / Gemini / Claude 可达性"""
    all_targets = [n for n in residential_nodes if isinstance(n, dict) and n.get("outbound")]
    if not all_targets:
        return
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return
    print(f"[*] 精选家宽 AI 解锁探测 (ChatGPT / Gemini / Claude): {len(all_targets)} 个节点 ...")
    def _run_ai_batch(targets):
        if deadline_ts and time.time() >= deadline_ts:
            return
        ports = _alloc_socks_ports(len(targets))
        try:
            cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(targets, ports)])
        except Exception:
            cfg = {}
        if not cfg.get("listeners"):
            _release_reserved_ports(ports)
            if len(targets) > 1:
                mid = len(targets) // 2
                _run_ai_batch(targets[:mid])
                _run_ai_batch(targets[mid:])
            return
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = None
        try:
            home_dir = tempfile.mkdtemp(prefix="mh_ai_", dir=RUNTIME_DIR)
            cfg_path = os.path.join(home_dir, "config.yaml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        except Exception:
            if home_dir:
                shutil.rmtree(home_dir, ignore_errors=True)
            _release_reserved_ports(ports)
            if len(targets) > 1:
                mid = len(targets) // 2
                _run_ai_batch(targets[:mid])
                _run_ai_batch(targets[mid:])
            return

        proc = None
        try:
            proc = _start_mihomo(exe, cfg_path, home_dir)
            ready_ports = _wait_ready_ports(proc, active_ports, timeout=10.0)
            if not ready_ports:
                print_once("ai_no_port", f"[!] 探测批次无端口就绪 (rc={proc.poll()})，检查 Concord 启动状态")
                _stop_mihomo(proc, home_dir)
                proc = None
                home_dir = None
                _release_reserved_ports(ports)
                if len(targets) > 1:
                    mid = len(targets) // 2
                    _run_ai_batch(targets[:mid])
                    _run_ai_batch(targets[mid:])
                return
            if _proc_exited(proc):
                raise RuntimeError(f"ai batch concord exited early (rc={proc.returncode})")
            ready_set = set(ready_ports)

            def _check_one(pair):
                node, sport = pair
                if "ai_tags" in node:
                    return
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                tags = []
                # 1) OpenAI Web + Mobile App 双检测 (参考 subs-check-pro/check/platform/openai.go)
                if deadline_ts and time.time() >= deadline_ts:
                    return
                cookies_ok = False
                client_ok = False
                try:
                    r = sess.get("https://api.openai.com/compliance/cookie_requirements", proxies=proxies, timeout=5)
                    # 仅 2xx 且无地区封锁文案才算可达 (4xx 错误页不再误判为支持)
                    if 200 <= r.status_code < 300 and "unsupported_country" not in (r.text or "").lower():
                        cookies_ok = True
                except Exception:
                    pass
                if deadline_ts and time.time() >= deadline_ts:
                    return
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
                    if 200 <= r.status_code < 300 and "unsupported_country" not in low and "vpn" not in low:
                        client_ok = True
                except Exception:
                    pass
                if cookies_ok and client_ok:
                    tags.append("GPT⁺")
                elif cookies_ok or client_ok:
                    tags.append("GPT")

                # 2) Gemini 检测 (参考 subs-check-pro/check/platform/gemini.go)
                if deadline_ts and time.time() >= deadline_ts:
                    return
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
                if deadline_ts and time.time() >= deadline_ts:
                    return
                try:
                    r = sess.get("https://claude.ai/", proxies=proxies, timeout=5, allow_redirects=False)
                    cf_mitigated = (r.headers.get("cf-mitigated") or "").lower()
                    loc_l = (r.headers.get("Location") or "").lower()
                    blocked_loc = any(w in loc_l for w in ("challenge", "blocked", "denied", "unsupported", "unavailable"))
                    if r.status_code == 200 and "challenge" not in cf_mitigated:
                        tags.append("Claude")
                    elif r.status_code in (301, 302, 307, 308) and "challenge" not in cf_mitigated and not blocked_loc:
                        tags.append("Claude")
                except Exception:
                    pass
                node["ai_tags"] = tags

            pairs = [(n, p) for n, p in zip(targets, ports) if p in ready_set]
            with ThreadPoolExecutor(max_workers=min(8, len(pairs))) as ex:
                list(ex.map(_check_one, pairs))
        except Exception:
            _stop_mihomo(proc, home_dir)
            proc = None
            home_dir = None
            _release_reserved_ports(ports)
            if len(targets) == 1:
                return
            pending = [n for n in targets if "ai_tags" not in n]
            if len(pending) > 1:
                mid = len(pending) // 2
                _run_ai_batch(pending[:mid])
                _run_ai_batch(pending[mid:])
            elif len(pending) == 1:
                _run_ai_batch(pending)
        finally:
            _stop_mihomo(proc, home_dir)
            _release_reserved_ports(ports)

    for b_idx in range(0, len(all_targets), 16):
        if deadline_ts and time.time() >= deadline_ts:
            print(f"[!] AI 解锁探测达到时间预算 ({b_idx}/{len(all_targets)})，其余节点跳过")
            break
        try:
            _run_ai_batch(all_targets[b_idx:b_idx + 16])
        except Exception as e:
            print(f"[!] AI 解锁探测批次异常已隔离: {type(e).__name__}: {str(e)[:80]}")
    unlocked = sum(1 for n in all_targets if n.get("ai_tags"))
    print(f"[+] AI 解锁探测完成: {unlocked}/{len(all_targets)} 个家宽支持 GPT/Gemini/Claude")


def make_node_name(item, idx, force_residential=False, force_airport=False):
    cc = _normalize_country_code(item.get("country"))
    flag = get_country_flag(cc)
    cname = COUNTRY_NAMES.get(cc, cc)
    confidence = _safe_int_field(item.get("confidence"), 0)
    is_res = item.get("net_type") in ("residential", "mobile") and (confidence >= 60 or force_residential)
    is_air = bool(item.get("is_airport") or force_airport)
    tags = []
    if is_res:
        base_tag = "家宽" if item.get("net_type") == "residential" else "移动家宽"
        if item.get("is_native") is True:
            base_tag = f"{base_tag}·原生"
        elif item.get("is_native") is False:
            base_tag = f"{base_tag}·广播"
        ai_tags = item.get("ai_tags") or []
        if not isinstance(ai_tags, (list, tuple)):
            ai_tags = []
        tags.append(f"{base_tag}·{'+'.join(str(t) for t in ai_tags)}" if ai_tags else base_tag)
    if is_air:
        tags.append("机场")
    tag = f" ({'·'.join(tags)})" if tags else ""
    # IPPure 风控分: 40..MAX_FRAUD_SCORE-1 标 R分数, >= MAX_FRAUD_SCORE 标 ⚠R, 低危不标 (保持简洁)
    fraud = _safe_int_field(item.get("fraud_score"), -1)
    risk_tag = f" R{fraud}" if 40 <= fraud < MAX_FRAUD_SCORE else (" ⚠R" if fraud >= MAX_FRAUD_SCORE else "")
    speed_mbps = _safe_float_field(item.get("speed_mbps"), 0.0)
    spd_tag = f" ⚡{speed_mbps:.1f}M" if speed_mbps >= 1.0 else ""
    tls_tag = " ⚠TLS" if item.get("insecure_tls") else ""
    return f"{flag} {cname} {idx:02d}{tag}{spd_tag}{risk_tag}{tls_tag}"


def _atomic_write_text(path: str, text: str) -> None:
    tmp = f"{path}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _swap_directory(new_dir: str, final_dir: str) -> None:
    """目录级原子替换: 新目录全部写完后与旧目录交换; 交换失败则恢复旧目录。"""
    old_dir = final_dir + ".old"
    if not os.path.isdir(final_dir) and os.path.isdir(old_dir):
        os.replace(old_dir, final_dir)
    shutil.rmtree(old_dir, ignore_errors=True)
    if os.path.isdir(final_dir):
        os.replace(final_dir, old_dir)
    try:
        os.replace(new_dir, final_dir)
    except Exception:
        if os.path.isdir(old_dir) and not os.path.isdir(final_dir):
            os.replace(old_dir, final_dir)
        raise
    shutil.rmtree(old_dir, ignore_errors=True)


def export_all(unique_nodes, residential, non_residential, sh_extra_nodes=None):
    ensure_directories()
    # 链式复测失败节点已降级普通区, 任何情况下都不得进入家宽产物
    residential = [n for n in residential if isinstance(n, dict) and not n.get("chain_failed")]

    skipped = []

    def build_group(nodes_list, force_res=False, force_air=False, include_openvpn=False, proto_out=None):
        links, proxies = [], []
        for idx, item in enumerate(nodes_list, start=1):
            if not isinstance(item, dict):
                continue
            ob = item.get("outbound")
            if not isinstance(ob, dict) or not ob:
                continue
            if not include_openvpn and ob.get("type") == "openvpn":
                continue
            # 单节点转换失败必须隔离
            try:
                name = make_node_name(item, idx, force_res, force_air)
                lk = outbound_to_v2ray_link(ob, name)
                if lk:
                    links.append(lk)
                    if proto_out is not None:
                        pr = str(item.get("proto") or ob.get("type") or "unknown").lower()
                        proto_out[pr] = proto_out.get(pr, 0) + 1
                cp = outbound_to_clash(ob, name)
                if cp:
                    proxies.append(cp)
            except Exception as e:
                skipped.append(f"{item.get('proto')}/{ob.get('type')}: {type(e).__name__}: {e}")
        return links, proxies

    # 1) 全量 (常规协议，兼容普通 Clash 与 Base64 客户端)
    proto_counts = {}
    all_links, all_proxies = build_group(unique_nodes, include_openvpn=False, proto_out=proto_counts)
    _atomic_write_text(os.path.join(OUTPUT_DIR, "v2ray.txt"), base64.b64encode("\n".join(all_links).encode()).decode())
    export_clash_yaml(all_proxies, os.path.join(OUTPUT_DIR, "clash.yaml"), concord=False)
    export_clash_yaml(all_proxies, os.path.join(OUTPUT_DIR, "concord.yaml"), concord=True)

    # 2) 家宽总订阅 (纯粹家宽节点，无链式代理前置；可在客户端内自行配置链式代理)
    res_links, res_proxies = build_group(residential, force_res=True, include_openvpn=False)
    _atomic_write_text(os.path.join(OUTPUT_DIR, "residential.txt"), base64.b64encode("\n".join(res_links).encode()).decode())

    # 2.1) HTTPS / SOCKS5 代理独立订阅 (主池可信节点 + 专区独立保留的 anti-MITM ⚠TLS 节点，后者绝不混入全量主池)
    sh_main_nodes = [
        n for n in unique_nodes
        if isinstance(n, dict)
        and isinstance(n.get("outbound"), dict)
        and n["outbound"].get("type") in ("http", "socks5")
    ]
    sh_seen_raw = {n.get("raw") for n in sh_main_nodes if n.get("raw")}
    sh_seen_ips = {n.get("exit_ip") for n in sh_main_nodes if n.get("exit_ip")}
    sh_extra_selected = []
    for n in (sh_extra_nodes or []):
        if not isinstance(n, dict) or not isinstance(n.get("outbound"), dict):
            continue
        if n["outbound"].get("type") not in ("http", "socks5"):
            continue
        raw_u = n.get("raw")
        eip = n.get("exit_ip")
        if (raw_u and raw_u in sh_seen_raw) or (eip and eip in sh_seen_ips):
            continue
        if raw_u:
            sh_seen_raw.add(raw_u)
        if eip:
            sh_seen_ips.add(eip)
        sh_extra_selected.append(n)
    socks_https_nodes = sorted(
        sh_main_nodes + sh_extra_selected,
        key=lambda x: (
            1 if x.get("insecure_tls") else 0,
            -_safe_float_field(x.get("speed_mbps"), 0.0),
            _safe_latency_ms(x),
        ),
    )
    sh_links, sh_proxies = build_group(socks_https_nodes, include_openvpn=False)
    _atomic_write_text(os.path.join(OUTPUT_DIR, "socks-https.txt"), base64.b64encode("\n".join(sh_links).encode()).decode())
    if sh_proxies:
        export_clash_yaml(sh_proxies, os.path.join(OUTPUT_DIR, "socks-https-clash.yaml"), concord=False)
        export_clash_yaml(sh_proxies, os.path.join(OUTPUT_DIR, "socks-https-concord.yaml"), concord=True)
    else:
        for fn in ("socks-https-clash.yaml", "socks-https-concord.yaml"):
            p = os.path.join(OUTPUT_DIR, fn)
            if os.path.exists(p):
                os.remove(p)

    # 2.2) 机场总订阅 (独立提取，总合计仍保留在上方 v2ray.txt / clash.yaml / concord.yaml 中)
    airport_nodes = [
        n for n in unique_nodes
        if isinstance(n, dict) and n.get("is_airport") and isinstance(n.get("outbound"), dict) and n["outbound"].get("type") != "openvpn"
    ]
    air_links, air_proxies = build_group(airport_nodes, force_air=True, include_openvpn=False)
    _atomic_write_text(os.path.join(OUTPUT_DIR, "airport.txt"), base64.b64encode("\n".join(air_links).encode()).decode())
    if air_proxies:
        export_clash_yaml(air_proxies, os.path.join(OUTPUT_DIR, "airport-clash.yaml"), concord=False)
        export_clash_yaml(air_proxies, os.path.join(OUTPUT_DIR, "airport-concord.yaml"), concord=True)
    else:
        for fn in ("airport-clash.yaml", "airport-concord.yaml"):
            p = os.path.join(OUTPUT_DIR, fn)
            if os.path.exists(p):
                os.remove(p)

    # 2.5) 中国大陆目标二段复测独立订阅 (按 cn_ms 升序; 仅在有复测通过节点时写出)
    cn_nodes = sorted(
        [
            n for n in unique_nodes
            if isinstance(n, dict)
            and isinstance(n.get("cn_ms"), (int, float))
            and not isinstance(n.get("cn_ms"), bool)
            and n["cn_ms"] > 0
            and isinstance(n.get("outbound"), dict)
            and n["outbound"].get("type") != "openvpn"
        ],
        key=lambda n: (n["cn_ms"], n.get("latency_ms") or 99999),
    )
    cn_links, cn_proxies = build_group(cn_nodes, include_openvpn=False) if cn_nodes else ([], [])
    if cn_links and cn_proxies:
        _atomic_write_text(os.path.join(OUTPUT_DIR, "cn-v2ray.txt"), base64.b64encode("\n".join(cn_links).encode()).decode())
        export_clash_yaml(cn_proxies, os.path.join(OUTPUT_DIR, "cn-clash.yaml"), concord=False)
        export_clash_yaml(cn_proxies, os.path.join(OUTPUT_DIR, "cn-concord.yaml"), concord=True)
    else:
        for fn in ("cn-v2ray.txt", "cn-clash.yaml", "cn-concord.yaml"):
            p = os.path.join(OUTPUT_DIR, fn)
            if os.path.exists(p):
                os.remove(p)

    # 2.6) 家宽 YAML 导出 (纯粹家宽节点，不挂 dialer-proxy、不混入普通前置节点)
    res_export_proxies = list(res_proxies)
    alive_vg_keys = []
    for idx, item in enumerate(residential, start=1):
        if not isinstance(item, dict):
            continue
        ob = item.get("outbound")
        if not isinstance(ob, dict):
            continue
        ob = dict(ob)
        if ob.get("type") != "openvpn":
            continue
        ob.pop("dialer_proxy", None)
        try:
            lname = make_node_name(item, idx, force_residential=True)
            cp = outbound_to_clash(ob, lname)
            if cp:
                res_export_proxies.append(cp)
                alive_vg_keys.append(f"{ob.get('server')}:{ob.get('server_port')}:{ob.get('proto')}")
        except Exception as e:
            skipped.append(f"res-ovpn/{ob.get('type')}: {type(e).__name__}: {e}")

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
        if res_export_proxies:
            export_clash_yaml(res_export_proxies, res_path, concord=is_concord)
        elif os.path.exists(res_path):
            os.remove(res_path)

    def _bucket_nodes(nodes_list, skip_openvpn=True):
        out = []
        for n in nodes_list:
            if not isinstance(n, dict):
                continue
            ob = n.get("outbound")
            if not isinstance(ob, dict):
                continue
            if skip_openvpn and ob.get("type") == "openvpn":
                continue
            out.append(n)
        return out

    # 3) 按国家 - 普通区 (A13: 先写临时目录, 全部成功后再整目录替换, 中途失败保留上一版)
    tmp_country = COUNTRY_DIR + ".tmp"
    shutil.rmtree(tmp_country, ignore_errors=True)
    os.makedirs(tmp_country, exist_ok=True)
    by_cc = {}
    for n in _bucket_nodes(non_residential, skip_openvpn=True):
        by_cc.setdefault(_normalize_country_code(n.get("country")), []).append(n)
    for cc, lst in by_cc.items():
        l, p = build_group(lst, include_openvpn=False)
        if not l or not p:
            continue
        _atomic_write_text(os.path.join(tmp_country, f"{cc}.txt"), base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(tmp_country, f"clash-{cc}.yaml"))
    _swap_directory(tmp_country, COUNTRY_DIR)

    # 4) 按国家 - 家宽区 (常规协议; VPN Gate OpenVPN 已收录于 residential-mihomo.yaml)
    tmp_res_country = RESIDENTIAL_COUNTRY_DIR + ".tmp"
    shutil.rmtree(tmp_res_country, ignore_errors=True)
    os.makedirs(tmp_res_country, exist_ok=True)
    res_by_cc = {}
    for n in _bucket_nodes(residential, skip_openvpn=True):
        res_by_cc.setdefault(_normalize_country_code(n.get("country")), []).append(n)
    for cc, lst in res_by_cc.items():
        l, p = build_group(lst, force_res=True, include_openvpn=False)
        if not l or not p:
            continue
        _atomic_write_text(os.path.join(tmp_res_country, f"{cc}.txt"), base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(tmp_res_country, f"clash-{cc}.yaml"))
    _swap_directory(tmp_res_country, RESIDENTIAL_COUNTRY_DIR)

    # 5) 按国家 - 机场区 (独立提取，总合计仍保留在上方全量与普通区中)
    tmp_air_country = AIRPORT_COUNTRY_DIR + ".tmp"
    shutil.rmtree(tmp_air_country, ignore_errors=True)
    os.makedirs(tmp_air_country, exist_ok=True)
    air_by_cc = {}
    for n in _bucket_nodes(airport_nodes, skip_openvpn=True):
        air_by_cc.setdefault(_normalize_country_code(n.get("country")), []).append(n)
    for cc, lst in air_by_cc.items():
        l, p = build_group(lst, force_air=True, include_openvpn=False)
        if not l or not p:
            continue
        _atomic_write_text(os.path.join(tmp_air_country, f"{cc}.txt"), base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(tmp_air_country, f"clash-{cc}.yaml"))
    _swap_directory(tmp_air_country, AIRPORT_COUNTRY_DIR)

    # 6) 机读索引 output/manifest.json (供自动化消费者与 SubHub 查询版本、总数、协议分布与实际产出文件清单)
    manifest_files = {
        "v2ray.txt": len(all_links),
        "clash.yaml": len(all_proxies),
        "concord.yaml": len(all_proxies),
        "residential.txt": len(res_links),
        "socks-https.txt": len(sh_links),
        "airport.txt": len(air_links),
    }
    if res_export_proxies:
        manifest_files["residential-clash.yaml"] = len(res_export_proxies)
        manifest_files["residential-mihomo.yaml"] = len(res_export_proxies)
        manifest_files["residential-concord.yaml"] = len(res_export_proxies)
    if sh_proxies:
        manifest_files["socks-https-clash.yaml"] = len(sh_proxies)
        manifest_files["socks-https-concord.yaml"] = len(sh_proxies)
    if air_proxies:
        manifest_files["airport-clash.yaml"] = len(air_proxies)
        manifest_files["airport-concord.yaml"] = len(air_proxies)
    if cn_links and cn_proxies:
        manifest_files["cn-v2ray.txt"] = len(cn_links)
        manifest_files["cn-clash.yaml"] = len(cn_proxies)
        manifest_files["cn-concord.yaml"] = len(cn_proxies)
    manifest = {
        "schema_version": 1,
        "updated_utc": datetime.now(timezone.utc).isoformat(),
        "policy_version": FILTER_POLICY_VERSION,
        "counts": {
            "total": len(all_links),
            "residential": len(res_export_proxies),
            "residential_uri": len(res_links),
            "residential_total": len(res_export_proxies),
            "socks_https": len(sh_links),
            "airport": len(air_links),
            "cn": len(cn_links),
        },
        "protocols": dict(sorted(proto_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "files": manifest_files,
    }
    _write_atomic_json(os.path.join(OUTPUT_DIR, "manifest.json"), manifest)

    if skipped:
        uniq_skip = sorted(set(skipped))
        print(f"[!] 导出跳过 {len(skipped)} 个节点 (转换失败已隔离): {len(uniq_skip)} 类原因")
        for s in uniq_skip[:5]:
            print(f"    - {s}")

    print(f"[*] 导出完毕: 全量 {len(all_links)} | 纯净家宽 {len(res_export_proxies)} (URI {len(res_links)} + OpenVPN {len(res_export_proxies) - len(res_links)}) | HTTPS/SOCKS5 {len(sh_links)} (主池 {len(sh_main_nodes)} + 专区⚠TLS {len(sh_extra_selected)}) | 机场 {len(air_links)} | 大陆复测 {len(cn_links)}")
    return len(all_links), len(res_export_proxies), len(air_links)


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
                break
        if _HOME_REGION_RE.search(n):
            home_names.append(n)
        if not matched_region:
            other_names.append(n)
    return buckets, home_names, other_names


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
    auto_type = tpl.get("auto_type") or ("smart" if concord else "url-test")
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
    tmp = f"{filepath}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)
        os.replace(tmp, filepath)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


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
    socks_https_count: int = 0,
) -> None:
    """Generate a self-hosted full-width subscription summary card for README."""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    cards = [
        (24, "🚀 全量总池", total_count, f"双探针 · ≥{MIN_SPEED_MBPS:g}Mbps 严筛", "#38bdf8", "#06b6d4"),
        (292, "🏠 家宽专区", res_count, f"IPPure · ≥{RES_MIN_SPEED_MBPS:g}Mbps · 宽评<{RES_MAX_FRAUD_SCORE}", "#34d399", "#10b981"),
        (560, "🔌 HTTPS / SOCKS5", socks_https_count, f"防 MITM · ≥{SOCKS_HTTPS_MIN_SPEED_MBPS:g}Mbps", "#fbbf24", "#f59e0b"),
        (828, "🛫 机场专线", airport_count, f"来自 {pool_subs_cnt} 条健康订阅", "#a78bfa", "#8b5cf6"),
    ]
    card_rows = []
    for x, label, value, note, stroke, accent in cards:
        card_rows.append(
            f'<rect x="{x}" y="22" width="248" height="134" rx="14" fill="#0f172a" fill-opacity="0.62" stroke="{stroke}" stroke-opacity="0.45"/>'
            f'<text x="{x + 124}" y="58" text-anchor="middle" fill="#f8fafc" font-size="16" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(label)}</text>'
            f'<text x="{x + 124}" y="108" text-anchor="middle" fill="{accent}" font-size="42" font-weight="800" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{value}</text>'
            f'<text x="{x + 124}" y="140" text-anchor="middle" fill="#a8b7cb" font-size="14" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(note)}</text>'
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
    _atomic_write_text(out_path, svg)


def generate_stats_svg(
    total_count: int,
    res_count: int,
    protocols: dict,
    updated_utc: str,
    out_path: str,
) -> None:
    """生成 README 顶部三张卖点卡 + 协议分布色带 SVG。"""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    # 协议分布：按数量降序；数据缺失或非法时退化为空色带，保证仍产出合法 SVG
    proto_items = []
    if isinstance(protocols, dict):
        for _pname, _pcnt in protocols.items():
            try:
                _cnt = int(_pcnt)
            except (TypeError, ValueError):
                continue
            if _cnt > 0:
                proto_items.append((str(_pname), _cnt))
    proto_items.sort(key=lambda kv: -kv[1])
    proto_total = sum(v for _, v in proto_items)

    cards = [
        ("真测活", f"{DEFAULT_SHARD_COUNT} 分片 · {len(DEFAULT_LIVENESS_URLS)} 目标 · {BATCH_PROBES_SIZE} 节点/批", "#38bdf8", "#06b6d4"),
        ("实测速", f"≥{MIN_SPEED_MBPS:g} Mbps 入池 · 中位延迟 ≤{MAX_LATENCY_MS}ms", "#a78bfa", "#8b5cf6"),
        ("家宽复核", f"{int(res_count or 0)} 住宅节点 · IPPure 逐个查出口", "#34d399", "#10b981"),
    ]
    card_rows = []
    for idx, (title, desc, _line_col, accent) in enumerate(cards):
        x = 24 + idx * 356
        card_rows.append(
            f'<rect x="{x}" y="22" width="340" height="150" rx="12" fill="#ffffff" fill-opacity="0.04" stroke="#ffffff" stroke-opacity="0.10"/>'
            f'<rect x="{x + 24}" y="44" width="44" height="4" rx="2" fill="{accent}"/>'
            f'<text x="{x + 24}" y="92" fill="#f8fafc" font-size="40" font-weight="800" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(title)}</text>'
            f'<text x="{x + 24}" y="132" fill="#a8b7cb" font-size="15" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">{_xml_esc(desc)}</text>'
        )

    palette = ["#06b6d4", "#8b5cf6", "#3b82f6", "#22d3ee", "#34d399", "#a78bfa", "#60a5fa", "#fbbf24", "#f472b6", "#94a3b8"]
    bar_x, bar_y, bar_w, bar_h = 24, 228, 1052, 14
    bar_segs = []
    if proto_total > 0:
        cursor = 0
        running = 0
        for idx, (_name, cnt) in enumerate(proto_items):
            running += cnt
            if idx == len(proto_items) - 1:
                end = bar_w
            else:
                end = max(cursor, round(bar_w * running / proto_total))
            seg_w = end - cursor
            if seg_w > 0:
                bar_segs.append(
                    f'<rect x="{bar_x + cursor}" y="{bar_y}" width="{seg_w}" height="{bar_h}" fill="{palette[idx % len(palette)]}"/>'
                )
            cursor = end

    legend_rows = []
    ly = 268
    lx = 24
    if proto_items and proto_total > 0:
        for idx, (name, cnt) in enumerate(proto_items):
            label = f"{name} {cnt:,}"
            est_w = 18 + int(len(label) * 8.4) + 20
            if lx > 24 and lx + est_w > 1076:
                lx = 24
                ly += 26
            col = palette[idx % len(palette)]
            legend_rows.append(
                f'<circle cx="{lx + 6}" cy="{ly - 5}" r="6" fill="{col}"/>'
                f'<text x="{lx + 18}" y="{ly}" fill="#dbe6f3" font-size="14" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_xml_esc(label)}</text>'
            )
            lx += est_w
        svg_h = ly + 24
    else:
        legend_rows.append(
            f'<text x="24" y="{ly}" fill="#a8b7cb" font-size="14" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">暂无协议分布</text>'
        )
        svg_h = ly + 24

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 {svg_h}" width="1100" height="{svg_h}" role="img" aria-label="FreeProxy-sub 真测活 实测速 家宽复核 协议分布">
  <defs>
    <linearGradient id="cardBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#05080f"/>
      <stop offset="50%" stop-color="#0a1224"/>
      <stop offset="100%" stop-color="#0b0f1e"/>
    </linearGradient>
    <clipPath id="protoClip">
      <rect x="{bar_x}" y="{bar_y}" width="{bar_w}" height="{bar_h}" rx="7"/>
    </clipPath>
  </defs>
  <rect x="0.5" y="0.5" width="1099" height="{svg_h - 1}" rx="18" fill="url(#cardBg)" stroke="#38bdf8" stroke-opacity="0.2"/>
  {"".join(card_rows)}
  <text x="24" y="210" fill="#f8fafc" font-size="16" font-weight="700" font-family="-apple-system,Segoe UI,PingFang SC,sans-serif">协议分布</text>
  <text x="1076" y="210" text-anchor="end" fill="#a8b7cb" font-size="14" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{int(total_count or 0):,} 节点 · {_xml_esc(updated_utc)}</text>
  <g clip-path="url(#protoClip)">
    <rect x="{bar_x}" y="{bar_y}" width="{bar_w}" height="{bar_h}" fill="#1e293b" fill-opacity="0.72"/>
    {"".join(bar_segs)}
  </g>
  {"".join(legend_rows)}
</svg>
"""
    _atomic_write_text(out_path, svg)


README_EMO = {
    "target": "\U0001F3AF", "bolt": "\u26A1", "home": "\U0001F3E0",
    "pin": "\U0001F4CC", "globe": "\U0001F30D", "build": "\U0001F3D7\uFE0F",
    "map": "\U0001F5FA\uFE0F", "pray": "\U0001F64F", "doc": "\U0001F4C4",
    "plane": "\U0001F6EB", "plug": "\U0001F50C", "check": "\u2705",
    "soon": "\U0001F51C", "todo": "\u2B1C",
}

HERO_PROTO_BUCKETS = [
    ("VLESS", {"vless"}, "#06b6d4"),
    ("VMess", {"vmess"}, "#3b82f6"),
    ("SS", {"shadowsocks", "ss"}, "#8b5cf6"),
    ("Hysteria2", {"hysteria2", "hy2"}, "#34d399"),
    ("Trojan", {"trojan"}, "#f59e0b"),
]
HERO_FONT = "-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif"


def _bucket_protocols(protocols):
    safe = []
    if isinstance(protocols, dict):
        for k, v in protocols.items():
            try:
                n = int(v)
            except (TypeError, ValueError, OverflowError):
                continue
            if isinstance(v, bool) or n <= 0:
                continue
            safe.append((str(k).lower(), n))
    used = set()
    out = []
    for name, keys, color in HERO_PROTO_BUCKETS:
        n = sum(cnt for k, cnt in safe if k in keys)
        used |= keys
        if n > 0:
            out.append((name, n, color))
    other = sum(cnt for k, cnt in safe if k not in used)
    if other > 0:
        out.append(("其他", other, "#64748b"))
    return sorted(out, key=lambda x: -x[1])


def _hero_text_w(s, size):
    w = 0.0
    for ch in str(s):
        w += size if ord(ch) > 0x2E80 else size * 0.55
    return w


def generate_hero_svg(
    total_count: int,
    res_count: int,
    airport_count: int,
    cn_count: int,
    raw_unique: int,
    protocols: dict,
    min_speed_mbps: float,
    out_path: str,
) -> None:
    """生成 README 首屏 hero 单图 SVG（深空渐变 + 标题 + 漏斗 + 胶囊 + 卖点卡 + 协议色带）。"""
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    W, H = 1100, 700
    total = int(total_count or 0)
    res = int(res_count or 0)
    airport = int(airport_count or 0)
    cn = int(cn_count or 0)
    raw_unique = int(raw_unique or 0)
    raw_wan = f"{round(raw_unique / 10000)}万" if raw_unique >= 10000 else f"{raw_unique:,}"
    keep_pct = (total / raw_unique * 100.0) if raw_unique else 0.0
    p = []
    p.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="FreeProxy-sub \u2014 {_xml_esc(raw_wan)}候选逐个测活测速，只留 {total:,} 个能用的">')
    p.append(
        '<defs>'
        '<linearGradient id="heroBg" x1="0%" y1="0%" x2="100%" y2="100%">'
        '<stop offset="0%" stop-color="#05080f"/><stop offset="50%" stop-color="#0a1224"/><stop offset="100%" stop-color="#0b0f1e"/>'
        '</linearGradient>'
        '<linearGradient id="heroTitle" x1="0%" y1="0%" x2="100%" y2="0%">'
        '<stop offset="0%" stop-color="#06b6d4"/><stop offset="50%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#8b5cf6"/>'
        '</linearGradient>'
        '<radialGradient id="glowCyan" cx="50%" cy="50%" r="50%">'
        '<stop offset="0%" stop-color="#06b6d4" stop-opacity="0.32"/><stop offset="100%" stop-color="#06b6d4" stop-opacity="0"/>'
        '</radialGradient>'
        '<radialGradient id="glowPurple" cx="50%" cy="50%" r="50%">'
        '<stop offset="0%" stop-color="#8b5cf6" stop-opacity="0.30"/><stop offset="100%" stop-color="#8b5cf6" stop-opacity="0"/>'
        '</radialGradient>'
        '</defs>'
    )
    p.append(f'<rect x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="18" fill="url(#heroBg)" stroke="#ffffff" stroke-opacity="0.1"/>')
    p.append('<circle cx="110" cy="70" r="320" fill="url(#glowCyan)"/>')
    p.append('<circle cx="990" cy="60" r="320" fill="url(#glowPurple)"/>')

    p.append(f'<text x="550" y="98" text-anchor="middle" fill="url(#heroTitle)" font-family="{HERO_FONT}" font-size="58" font-weight="800" letter-spacing="-1">FreeProxy-sub</text>')
    p.append(f'<text x="550" y="140" text-anchor="middle" fill="#94a3b8" font-family="{HERO_FONT}" font-size="17" font-weight="500" letter-spacing="4">百万海选 · 真测活 · 实测速 · 家宽复核</text>')

    p.append(
        f'<text x="550" y="202" text-anchor="middle" font-family="{HERO_FONT}" font-size="25" font-weight="700">'
        f'<tspan fill="#67e8f9">{_xml_esc(raw_wan)}</tspan><tspan fill="#e6edf3">候选节点逐个测活测速</tspan></text>'
    )
    p.append(
        f'<text x="550" y="242" text-anchor="middle" font-family="{HERO_FONT}" font-size="25" font-weight="700">'
        f'<tspan fill="#e6edf3">只留 </tspan><tspan fill="#34d399">{total:,}</tspan><tspan fill="#e6edf3"> 个能用的</tspan></text>'
    )

    p.append(
        f'<text x="550" y="292" text-anchor="middle" font-family="{HERO_FONT}" font-size="22" font-weight="800">'
        f'<tspan fill="#e6edf3">{raw_unique:,}</tspan>'
        f'<tspan fill="#60a5fa"> 候选 ─测活→ ─测速→ ─严筛→ </tspan>'
        f'<tspan fill="#34d399">{total:,}</tspan><tspan fill="#e6edf3"> 入池</tspan>'
        f'<tspan fill="#94a3b8" font-size="15" font-weight="600"> · 留存 {keep_pct:.1f}%</tspan></text>'
    )

    pills = [f"家宽 {res:,}", f"机场池 {airport:,}", f"大陆优选 {cn:,}", "每 2 小时更新"]
    pw, gap = 168, 14
    px = (W - (len(pills) * pw + (len(pills) - 1) * gap)) / 2
    for i, t in enumerate(pills):
        x = px + i * (pw + gap)
        p.append(f'<rect x="{x:.0f}" y="320" width="{pw}" height="34" rx="17" fill="#ffffff" fill-opacity="0.05" stroke="#ffffff" stroke-opacity="0.16"/>')
        p.append(f'<text x="{x + pw / 2:.0f}" y="343" text-anchor="middle" fill="#cbd5e1" font-family="{HERO_FONT}" font-size="16" font-weight="600">{_xml_esc(t)}</text>')

    cards = [
        (f"{README_EMO['target']} 真测活", "真实内核", "#67e8f9", "不是 ping 一下", "真建隧道访问外网验证"),
        (f"{README_EMO['bolt']} 实测速", f"≥{min_speed_mbps:g} Mbps", "#60a5fa", "每个节点实测带宽", "慢的直接淘汰"),
        (f"{README_EMO['home']} 家宽复核", f"{res:,} 住宅", "#34d399", "逐个查出口 IP", "原生家宽单独成池"),
    ]
    cw, ch, cgap = 315, 178, 20
    cx0 = (W - (3 * cw + 2 * cgap)) / 2
    cy = 384
    for i, (title, big, color, d1, d2) in enumerate(cards):
        x = cx0 + i * (cw + cgap)
        p.append(f'<rect x="{x:.0f}" y="{cy}" width="{cw}" height="{ch}" rx="14" fill="#ffffff" fill-opacity="0.045" stroke="#ffffff" stroke-opacity="0.1"/>')
        p.append(f'<text x="{x + 22:.0f}" y="{cy + 38}" fill="#94a3b8" font-family="{HERO_FONT}" font-size="17" font-weight="600">{_xml_esc(title)}</text>')
        p.append(f'<text x="{x + 22:.0f}" y="{cy + 98}" fill="{color}" font-family="{HERO_FONT}" font-size="34" font-weight="800">{_xml_esc(big)}</text>')
        p.append(f'<text x="{x + 22:.0f}" y="{cy + 134}" fill="#8b949e" font-family="{HERO_FONT}" font-size="16">{_xml_esc(d1)}</text>')
        p.append(f'<text x="{x + 22:.0f}" y="{cy + 158}" fill="#8b949e" font-family="{HERO_FONT}" font-size="16">{_xml_esc(d2)}</text>')

    buckets = _bucket_protocols(protocols)
    bar_x, bar_w, bar_y, bar_h = cx0, 3 * cw + 2 * cgap, 600, 12
    if buckets:
        tot = sum(n for _, n, _ in buckets)
        cur = bar_x
        for name, n, color in buckets:
            seg = bar_w * n / tot
            w = max(6.0, seg - 2)
            p.append(f'<rect x="{cur:.1f}" y="{bar_y}" width="{w:.1f}" height="{bar_h}" rx="6" fill="{color}"/>')
            cur += seg
    else:
        p.append(f'<rect x="{bar_x:.0f}" y="{bar_y}" width="{bar_w:.0f}" height="{bar_h}" rx="6" fill="#1e293b"/>')

    rows, row, row_w = [], [], 0.0
    for name, n, color in buckets:
        label = f"{name} {n:,}"
        iw = 14 + _hero_text_w(label, 15) + 20
        if row and row_w + iw > bar_w:
            rows.append(row)
            row, row_w = [], 0.0
        row.append((label, color, iw))
        row_w += iw
    if row:
        rows.append(row)
    ly = 644
    for row in rows:
        total_w = sum(iw for _, _, iw in row)
        lx = (W - total_w) / 2
        for label, color, iw in row:
            p.append(f'<circle cx="{lx + 4:.1f}" cy="{ly - 5}" r="4.5" fill="{color}"/>')
            p.append(f'<text x="{lx + 14:.1f}" y="{ly}" fill="#94a3b8" font-family="{HERO_FONT}" font-size="15">{_xml_esc(label)}</text>')
            lx += iw
        ly += 26

    p.append('</svg>')
    _atomic_write_text(out_path, "\n".join(p))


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

    def _safe_nonneg_int(val, default=0):
        try:
            if isinstance(val, bool):
                return default
            n = int(val)
            return n if n >= 0 else default
        except (TypeError, ValueError, OverflowError):
            return default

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
    sh_total = count_file(os.path.join(OUTPUT_DIR, "socks-https.txt"))
    updated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    country_cnt = len(normal_counts)
    console_url = os.environ.get("SUBHUB_CONSOLE_URL", "https://freeproxy-sub.bursaonline.eu.org/").strip() or "https://freeproxy-sub.bursaonline.eu.org/"

    # manifest.json: protocols + counts.cn; 文件缺失或字段异常时安全降级
    manifest_obj = {}
    try:
        _manifest_path = os.path.join(OUTPUT_DIR, "manifest.json")
        if os.path.isfile(_manifest_path):
            with open(_manifest_path, "r", encoding="utf-8") as _mf:
                _m_obj = json.load(_mf)
            if isinstance(_m_obj, dict):
                manifest_obj = _m_obj
    except Exception:
        manifest_obj = {}
    protocols = manifest_obj.get("protocols") if isinstance(manifest_obj.get("protocols"), dict) else {}
    _m_counts = manifest_obj.get("counts") if isinstance(manifest_obj.get("counts"), dict) else {}
    if "cn" in _m_counts:
        cn_count = _safe_nonneg_int(_m_counts.get("cn"), 0)
    else:
        cn_count = count_file(os.path.join(OUTPUT_DIR, "cn-v2ray.txt"))

    # sources_health.json: 候选原始量与源数; 缺失或字段异常时安全降级为 0
    total_raw_unique = 0
    total_sources = 0
    try:
        _health_path = os.path.join(OUTPUT_DIR, "sources_health.json")
        if os.path.isfile(_health_path):
            with open(_health_path, "r", encoding="utf-8") as _hf:
                _h_obj = json.load(_hf)
            if isinstance(_h_obj, dict):
                total_raw_unique = _safe_nonneg_int(_h_obj.get("total_raw_unique"), 0)
                total_sources = _safe_nonneg_int(_h_obj.get("total_sources"), 0)
    except Exception:
        total_raw_unique = 0
        total_sources = 0

    total_i = int(total_count or 0)
    res_i = int(res_count or 0)
    airport_i = int(airport_count or 0)
    res_total = sum(res_counts.values())
    # S2-08: 家宽卡片口径与 manifest/export_all 对齐 (含 OpenVPN 家宽节点), 避免仅统计 URI 少算
    res_svg_count = max(res_i, res_total)
    raw_wan = f"{round(total_raw_unique / 10000)}万" if total_raw_unique >= 10000 else f"{total_raw_unique:,}"

    # 旧版 SVG 继续刷新（README 不再引用 stats.svg / subscribe.svg）
    generate_stats_svg(
        total_count=total_i,
        res_count=res_svg_count,
        protocols=protocols,
        updated_utc=updated_utc,
        out_path=os.path.join(BASEDIR, "assets", "stats.svg"),
    )
    generate_subscribe_svg(
        total_count=total_i,
        res_count=res_svg_count,
        airport_count=airport_i,
        pool_subs_cnt=pool_subs_cnt,
        country_cnt=country_cnt,
        updated_utc=updated_utc,
        out_path=os.path.join(BASEDIR, "assets", "subscribe.svg"),
        socks_https_count=sh_total,
    )
    generate_hero_svg(
        total_count=total_i,
        res_count=res_svg_count,
        airport_count=airport_i,
        cn_count=cn_count,
        raw_unique=total_raw_unique,
        protocols=protocols,
        min_speed_mbps=MIN_SPEED_MBPS,
        out_path=os.path.join(BASEDIR, "assets", "hero.svg"),
    )

    cdn_base = f"https://cdn.jsdelivr.net/gh/{repo_name}@main/output"
    raw_base = f"https://raw.githubusercontent.com/{repo_name}/main/output"

    # shields.io endpoint 徽章数据 (外部可能引用, 继续写出)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    _write_atomic_json(os.path.join(OUTPUT_DIR, "badge-nodes.json"), {
        "schemaVersion": 1,
        "label": "NODES",
        "message": f"{total_i:,}",
        "color": "22c55e",
    })
    _write_atomic_json(os.path.join(OUTPUT_DIR, "badge-residential.json"), {
        "schemaVersion": 1,
        "label": "RESIDENTIAL",
        "message": f"{res_i:,}",
        "color": "34d399",
    })
    _write_atomic_json(os.path.join(OUTPUT_DIR, "badge-updated.json"), {
        "schemaVersion": 1,
        "label": "UPDATED",
        "message": updated_utc,
        "color": "3b82f6",
    })

    vpngate_note = (
        f"**家宽兼容链接**：额外提供 [VPN Gate 纯净家宽 YAML · CDN]({cdn_base}/residential-mihomo.yaml) · [Raw]({raw_base}/residential-mihomo.yaml)。\n"
        if FREESUB_ENABLE_VPNGATE and os.path.isfile(os.path.join(OUTPUT_DIR, "residential-mihomo.yaml"))
        else ""
    )

    speed_budget_desc = (
        "默认不限时跑完为止"
        if SPEED_PROBE_BUDGET_SEC <= 0
        else f"{SPEED_PROBE_BUDGET_SEC // 60} 分钟预算防截断"
    )
    fail_reason_desc = "/".join(f"`{k}`" for k in FAIL_REASON_KEYS)

    def _fmt_cnt(n):
        return f"{_safe_nonneg_int(n, 0):,}"

    def _fmt_reg(n):
        return str(_safe_nonneg_int(n, 0))

    def _fmt_cdn(fn):
        return f"[CDN]({cdn_base}/{fn})" if os.path.isfile(os.path.join(OUTPUT_DIR, fn)) else "—"

    def _shield_val(text):
        return urllib.parse.quote(str(text).replace("-", "--").replace("_", "__").replace(",", ""), safe="")

    pool_rows = [
        (f"{README_EMO['globe']} 全量总池", total_i, ("clash.yaml", "concord.yaml", "v2ray.txt")),
        (f"{README_EMO['home']} 家宽专区", res_i, ("residential-clash.yaml", "residential-concord.yaml", "residential.txt")),
        (f"{README_EMO['plug']} HTTPS/SOCKS5", sh_total, ("socks-https-clash.yaml", "socks-https-concord.yaml", "socks-https.txt")),
        (f"{README_EMO['plane']} 机场专线", airport_i, ("airport-clash.yaml", "airport-concord.yaml", "airport.txt")),
        ("🇨🇳 大陆复测", cn_count, ("cn-clash.yaml", "cn-concord.yaml", "cn-v2ray.txt")),
    ]
    pool_lines = [
        "| 订阅池 | 节点数 | Mihomo / Clash YAML | Concord YAML | Base64 TXT |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for _pname, _pcnt, (_f1, _f2, _f3) in pool_rows:
        pool_lines.append(
            f"| {_pname} | **{_fmt_cnt(_pcnt)}** | {_fmt_cdn(_f1)} | {_fmt_cdn(_f2)} | {_fmt_cdn(_f3)} |"
        )
    pools_md = "\n".join(pool_lines)

    copy_sections = []
    for _pname, _pcnt, (_f1, _f2, _f3) in pool_rows:
        _blocks = []
        for _flabel, _fn in (("Mihomo / Clash YAML", _f1), ("Concord YAML", _f2), ("Base64 TXT", _f3)):
            if os.path.isfile(os.path.join(OUTPUT_DIR, _fn)):
                _blocks.append(f"{_flabel}\n```text\n{cdn_base}/{_fn}\n```")
        if _blocks:
            copy_sections.append(f"**{_pname}（{_fmt_cnt(_pcnt)}）**\n\n" + "\n".join(_blocks))
    copy_drawer_md = ""
    if copy_sections:
        copy_drawer_md = (
            "<details>\n"
            "<summary><b>📋 一键复制订阅直链</b>（展开后每条链接独立成块，点击右上角即可复制）</summary>\n\n"
            + "\n\n".join(copy_sections)
            + "\n\n</details>"
        )

    sh_table_md = "\n".join([
        "| 订阅池 | 节点数 | Mihomo / Clash YAML | Concord YAML | Base64 TXT |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| {README_EMO['plug']} **HTTPS / SOCKS5 合计** | **{_fmt_cnt(sh_total)}** | {_fmt_cdn('socks-https-clash.yaml')} | {_fmt_cdn('socks-https-concord.yaml')} | {_fmt_cdn('socks-https.txt')} |",
    ])

    def _region_label(cc):
        if cc == "OTHER":
            return f"{README_EMO['globe']} 其他"
        name = COUNTRY_NAMES.get(cc, cc)
        name = name.split(" (", 1)[0]
        if name.startswith("中国") and name != "中国大陆":
            name = name[2:]
        return f"{get_country_flag(cc)} {name}"

    def _region_codes(store, sub):
        return [
            cc for cc in sorted(store.keys(), key=lambda c: -store[c])
            if os.path.isfile(os.path.join(OUTPUT_DIR, sub, f"{cc}.txt"))
            or os.path.isfile(os.path.join(OUTPUT_DIR, sub, f"clash-{cc}.yaml"))
        ]

    def _region_cells(store, sub, cc):
        txt_fn = f"{cc}.txt"
        yaml_fn = f"clash-{cc}.yaml"
        has_txt = os.path.isfile(os.path.join(OUTPUT_DIR, sub, txt_fn))
        has_yaml = os.path.isfile(os.path.join(OUTPUT_DIR, sub, yaml_fn))
        txt_cell = f"[CDN]({cdn_base}/{sub}/{txt_fn})" if has_txt else "—"
        yaml_cell = f"[CDN]({cdn_base}/{sub}/{yaml_fn})" if has_yaml else "—"
        return f"{_region_label(cc)} | **{_fmt_reg(store[cc])}** | {txt_cell} | {yaml_cell}"

    def _region_table(store, sub, codes):
        rl = [
            "| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |",
            "| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: |",
        ]
        for i in range(0, len(codes), 2):
            left = _region_cells(store, sub, codes[i])
            right = _region_cells(store, sub, codes[i + 1]) if i + 1 < len(codes) else " |  |  | "
            rl.append(f"| {left} | {right} |")
        return "\n".join(rl)

    POPULAR_REGIONS = ("HK", "TW", "JP", "SG", "US", "KR", "GB", "DE", "FR", "NL", "CA")

    def _region_section_md(store, sub, codes, fold_label_tpl, top_n=8):
        if not codes:
            return (
                "| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |\n"
                "| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: |\n"
                "| — | **0** | — | — |  |  |  |  |"
            )
        code_set = set(codes)
        featured = [cc for cc in POPULAR_REGIONS if cc in code_set][:top_n]
        featured_set = set(featured)
        if not featured:
            featured = codes[:top_n]
            featured_set = set(featured)
        rest = [cc for cc in codes if cc not in featured_set]
        md = _region_table(store, sub, featured)
        if rest:
            md += (
                f"\n\n<details>\n<summary><b>{fold_label_tpl.format(n=len(rest))}</b></summary>\n\n"
                + _region_table(store, sub, rest)
                + "\n\n</details>"
            )
        return md

    res_codes = _region_codes(res_counts, "residential-by-country")
    air_codes = _region_codes(air_counts, "airport-by-country")
    normal_codes = _region_codes(normal_counts, "by-country")
    res_md = _region_section_md(res_counts, "residential-by-country", res_codes, "展开其余 {n} 个家宽地区")
    air_md = _region_section_md(air_counts, "airport-by-country", air_codes, "展开其余 {n} 个机场地区")
    country_md = _region_section_md(normal_counts, "by-country", normal_codes, "展开其余 {n} 个地区")

    src_label = f"{total_sources} 个公开源" if total_sources else "多源聚合"
    src_funnel = f"{total_sources} 个源聚合" if total_sources else "多源聚合"
    badge_total = _shield_val(f"{total_i} nodes")
    badge_res = _shield_val(f"{res_i} IP")

    readme = f"""<a id="top"></a>

<div align="center">

<a href="{console_url}"><img src="./assets/hero.svg" alt="FreeProxy-sub — {raw_wan}候选逐个测活测速，只留 {total_i:,} 个能用的" width="100%" /></a>

<p>
  <a href="{console_url}"><img src="https://img.shields.io/badge/SubHub-%E5%9C%A8%E7%BA%BF%E6%8E%A7%E5%88%B6%E5%8F%B0-06b6d4?style=flat-square&logo=cloudflarepages&logoColor=white" alt="SubHub 在线控制台" /></a>
  <img src="https://img.shields.io/badge/ALIVE-{badge_total}-10b981?style=flat-square" alt="当前存活节点" />
  <img src="https://img.shields.io/badge/RESIDENTIAL-{badge_res}-8b5cf6?style=flat-square" alt="住宅家宽 IP" />
  <img src="https://img.shields.io/badge/UPDATE-every_2h-3b82f6?style=flat-square&logo=githubactions&logoColor=white" alt="每 2 小时自动更新" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.1-f59e0b?style=flat-square" alt="MITNC-1.1 License" /></a>
</p>

<p><b>{src_label} · {raw_wan}候选去重 · 真实内核建隧道测活 · 实测速 ≥{MIN_SPEED_MBPS:g} Mbps · 家宽逐个复核</b></p>

<p>
  <a href="#-全部节点总订阅">核心订阅</a> ·
  <a href="#-住宅-ip-家宽订阅">住宅家宽</a> ·
  <a href="#-https--socks5-代理订阅">HTTPS / SOCKS5</a> ·
  <a href="#-机场独立线路订阅">机场专线</a> ·
  <a href="#-国家与地区订阅">国家地区</a> ·
  <a href="#-工作原理">工作原理</a> ·
  <a href="#maintainer">维护者文档</a>
</p>

</div>

> [!TIP]
> **新手首选**：复制下方「全量总池」链接导入客户端即可（Mihomo / Clash 系选 YAML，通用客户端选 Base64 TXT）；也可打开 [SubHub 在线控制台]({console_url}) 预览节点、生成二维码。

---

## {README_EMO["pin"]} 全部节点总订阅

{pools_md}

{copy_drawer_md}

> 机读索引：[manifest.json]({cdn_base}/manifest.json) · [Raw]({raw_base}/manifest.json) ｜ 最近更新：`{updated_utc}`

---

## {README_EMO["home"]} 住宅 IP 家宽订阅

以 IPPure 两段式 `my.ippure.com/v1/info` 经代理复核为唯一在线权威（最多 {IPPURE_MAX_ATTEMPTS} 次重试），离线以 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset` 兜底；独立门槛 **≥ {RES_MIN_SPEED_MBPS:g} Mbps · ≤ {RES_MAX_LATENCY_MS}ms · `fraud < {RES_MAX_FRAUD_SCORE}`**，输出纯粹落地节点（不含 `dialer-proxy`）。

{res_md}

---

## {README_EMO["plug"]} HTTPS / SOCKS5 代理订阅

独立汇总通过双 HTTPS 防 MITM 校验、公网 IP 与假凭据拦截的 **HTTPS** 与 **SOCKS5** 代理（独立门槛 **≥ {SOCKS_HTTPS_MIN_SPEED_MBPS:g} Mbps · ≤ {MAX_LATENCY_MS}ms · `fraud < {MAX_FRAUD_SCORE}`**；已过防 MITM 校验的自签证书标 `⚠TLS` 且不进入全量主池），当前存活 **{sh_total:,}** 个。

{sh_table_md}

---

## {README_EMO["plane"]} 机场独立线路订阅

从公开渠道自动发现并注册健康机场订阅，14 天冷却轮换，经同一套真实内核测活与实测速严筛。

{air_md}

---

## {README_EMO["map"]} 国家与地区订阅

按出口地区拆分的常规节点订阅，默认展示热门地区，其余按节点数降序折叠收纳。

{country_md}

---

## {README_EMO["build"]} 工作原理

`{src_funnel} → {raw_wan}候选去重 → 真实内核测活 → 实测速 ≥{MIN_SPEED_MBPS:g} Mbps → 家宽复核 → {total_i:,} 入池`

```mermaid
flowchart LR
    S1["公开聚合源 / TG"]:::src --> M["多源聚合去重"]:::eng
    S2["机场发现与自动注册"]:::src --> M
    M --> P["真实内核建隧道测活"]:::eng
    P --> G["实测速 & 风控严筛"]:::gate
    G --> R["家宽逐个复核"]:::gate
    G --> O1["CDN / Raw 订阅产物"]:::out
    R --> O1
    O1 --> O2["SubHub 在线控制台"]:::out

    classDef src fill:#0f172a,stroke:#64748b,stroke-width:1.5px,color:#f8fafc
    classDef eng fill:#1e1b4b,stroke:#8b5cf6,stroke-width:1.5px,color:#f8fafc
    classDef gate fill:#064e3b,stroke:#10b981,stroke-width:1.5px,color:#f8fafc
    classDef out fill:#083344,stroke:#06b6d4,stroke-width:1.5px,color:#f8fafc
```

<div align="center">

![VLESS](https://img.shields.io/badge/VLESS-Reality%20%7C%20Vision-3b82f6?style=flat-square)
![VMess](https://img.shields.io/badge/VMess-06b6d4?style=flat-square)
![Trojan](https://img.shields.io/badge/Trojan-8b5cf6?style=flat-square)
![Shadowsocks](https://img.shields.io/badge/Shadowsocks-64748b?style=flat-square)
![Hysteria2](https://img.shields.io/badge/Hysteria2-10b981?style=flat-square)
![TUIC](https://img.shields.io/badge/TUIC-0ea5e9?style=flat-square)
![AnyTLS](https://img.shields.io/badge/AnyTLS-6366f1?style=flat-square)
![HTTPS/SOCKS5](https://img.shields.io/badge/HTTPS%20%2F%20SOCKS5-f59e0b?style=flat-square)

</div>

每 2 小时自动跑一轮；机场池另有自动发现与注册，14 天冷却轮换。

---

## {README_EMO["map"]} 路线图

- [x] **百万海选流水线**：多源聚合、真实内核测活、实测速、家宽复核、机场自动注册
- [ ] **TG 增量扩源**：频道评分轮换与订阅链接跟随
- [ ] **更多地区家宽**：持续扩充稀缺地区原生住宅 IP

---

## {README_EMO["pray"]} 致谢

Concord 内核 · MyClash 配置模板 · IPPure · 所有公开节点来源

> [!IMPORTANT]
> 节点均来自公开来源，仅供学习交流使用；速度、延迟与家宽属性均为探测时点结果，不构成长期可用性承诺，使用风险自担。

---

## {README_EMO["doc"]} 许可协议（MITNC-1.1）

本项目原创部分采用 **[MIT + No Capture License (`MITNC-1.1`)](./LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`，Copyright (c) 2026 Krisxu）：

- 对普通个人、公司、研究及商业使用与二开均完全免费（`NC` 指 **No Capture**，非 CC 非商用）。
- 对利用公开数据训练通用 AI 模型且同时限制公开研究或以 VIP 机制封锁前沿模型的受控集团及其代理/爬虫保留全部权利（含 EU 2019/790 Art. 4(3) TDM 保留）。
- **第三方组件说明**：仓库内集成或引用的上游开源代码与配置模板（如 `airport/`、`collector/`、`config/myclash/`）保留其各自原有许可协议与版权归属，不受本许可变更影响。

<a id="maintainer"></a>

<details>
<summary><b>维护者文档</b> · 自动化链路 / 仓库结构 / Secret 配置 / Cloudflare 部署</summary>

## 🏗️ 自动化链路

| 模块 | 实现 |
| :--- | :--- |
| **真隧道测活** | GitHub Actions **{DEFAULT_SHARD_COUNT} 分片并发 `matrix`**（`prepare → probe-shard[0..{DEFAULT_SHARD_COUNT - 1}] → merge-export`），由 **Concord {CONCORD_VERSION} (Rust)** 按 **{BATCH_PROBES_SIZE} 节点/批** 在分片内**并行完成**多目标探测池真测活（默认 **{len(DEFAULT_LIVENESS_URLS)} 个 HTTPS 目标**，累计 **2 次不同目标成功**；单节点总时长上限 **{LIVENESS_MAX_TOTAL_SEC:g}s**，可用 `FREESUB_LIVENESS_MAX_TOTAL_SEC` 调整）、**全量无盲区 `IPPure` 复核**与独占网卡 {SPEED_PROBE_BYTES // 1_000_000} MB / {SPEED_PROBE_TIMEOUT:.1f}s（家宽 {RES_SPEED_PROBE_TIMEOUT:.1f}s 多源重试）实测速（无 Top N 截断，{SPEED_PROBE_WORKERS} 并发 / {speed_budget_desc}），导出配置仍 100% 兼容 Mihomo/Clash。 |
| **失败原因分类** | 探活失败按本轮 **{len(FAIL_REASON_KEYS)} 类**（{fail_reason_desc}）聚合写入 `sources_health.json` 与 `e2e_test_report.json`（仅本轮，不跨轮累计）。 |
| **严筛与排序** | 普通/机场要求真实吞吐 ≥ {MIN_SPEED_MBPS:g} Mbps、中位延迟 ≤ {MAX_LATENCY_MS}ms、`fraud < {MAX_FRAUD_SCORE}` 且信任 TLS；稀缺家宽独立门槛 ≥ {RES_MIN_SPEED_MBPS:g} Mbps、≤ {RES_MAX_LATENCY_MS}ms、`fraud < {RES_MAX_FRAUD_SCORE}`（已过端到端防 MITM 校验的自签证书节点保留并标 `⚠TLS` 排在可信 TLS 之后；同出口 IP 多入口测速后择优去重）；最终按可信 TLS、低风控、真实吞吐降序、中位延迟升序排列；评分纳入抖动 `jitter_ms`（≤ {JITTER_FREE_MS:g}ms 免罚，超出按 {JITTER_PENALTY_PER_MS:g} 分/ms 扣分、封顶 {JITTER_MAX_PENALTY:g} 分，可用 `FREESUB_JITTER_*` 环境变量调节，缺失数据中性不奖不罚）。 |
| **批内入池闸门** | 纯本轮零状态：同一 `server:port` 每轮最多 {PROBE_ENDPOINT_MAX_PER_ROUND} 个候选，低产出协议（`SS`/`SOCKS5`/`TUIC`/`AnyTLS`/`Hysteria2` 等）各 ≤ {PROBE_LOW_YIELD_PROTO_QUOTA}；历史家宽、上轮活池、机场专线、VPN Gate、多源热门、TG 新鲜与认证/TLS/多源 HTTPS·SOCKS5 等高优先层豁免。 |
| **CI 调度预算** | 分片数保持 **{DEFAULT_SHARD_COUNT}**；`prepare` job timeout 20m；`probe-shard` 分片预算 `FREESUB_SHARD_BUDGET_SEC=2100`（35m）、job 总预算 `FREESUB_SHARD_JOB_BUDGET_SEC=2400`（40m）、job timeout 45m；`merge-export` 预算 `FREESUB_MERGE_JOB_BUDGET_SEC=1620`（27m）、job timeout 35m；实际耗时以当轮预算为准。 |
| **住宅 IP 识别** | 以两段式 `my.ippure.com/v1/info` 经代理复核为唯一在线权威（按唯一出口 IP 去重，最多 {IPPURE_MAX_ATTEMPTS} 次重试：`countryCode`/`isResidential`/`fraudScore`/`isBroadcast` 一步到位）；离线预标与兜底结合 MaxMind GeoLite2、`OpenASN (openasn.mmdb)` 与 `residential-asn-dataset`（仅对连续 {IPPURE_MAX_ATTEMPTS} 次失败的极少数节点回退并叠加 `Scamalytics`：普通/机场剔除 `fraud ≥ {MAX_FRAUD_SCORE}`，家宽仅剔除 `fraud ≥ {RES_MAX_FRAUD_SCORE}`）。 |
| **机场订阅池** | 从公开渠道发现机场（默认抓取 `6` 页 TG 频道），支持多邮箱自动注册、301 跳转跟随、HTML 验证码清洗提取与每域名最多 8 条订阅限流（过滤仅公告空壳站）；不健康结果进入 14 天冷却。 |
| **多格式输出** | 同时生成 Clash YAML 与 Base64 TXT，分别发布到 jsDelivr CDN 与 GitHub Raw。 |
| **统一控制台** | SubHub 运行在 Cloudflare Pages，提供搜索、节点预览、二维码导入与受控订阅网关。 |

```mermaid
flowchart LR
    C["collector (.NET 10) 多源聚合"] -->|"Artifact 直传 .gz"| D["Concord {DEFAULT_SHARD_COUNT}分片真隧道测活"]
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

**家宽使用提醒**：本专区仅输出纯粹家宽落地节点（不含 `dialer-proxy` / 前置节点），如需链式代理请在代理软件中自行绑定前置节点。

**上游配置同步**：DNS / `hosts` / `tun` / `ntp` / `rule-providers` / `rules` 及直连变体、测速参数已改为读取仓库内 `config/myclash/*Lite.yaml` 快照，由 `.github/workflows/sync-myclash.yml` 每日自动检查 `AIsouler/MyClash` 更新，通过单测与规则目标校验后自动刷新。

{vpngate_note}
### 🔌 HTTPS / SOCKS5 代理订阅

单独汇总通过双 HTTPS 防 MITM 校验、公网 IP 与 `"null"` 假凭据拦截的 **HTTPS**（仅接收 `tls: true` 结构化节点与逐行/带凭据无路径 URI，不抓取自由文本普通网页链接）与 **SOCKS5** 代理，方便独立复制使用。主池节点遵循 ≥ {MIN_SPEED_MBPS:g} Mbps 严格标准；本专区额外保留已过端到端防 MITM 校验的自签代理（独立门槛 ≥ {SOCKS_HTTPS_MIN_SPEED_MBPS:g} Mbps、≤ {MAX_LATENCY_MS}ms、`fraud < {MAX_FRAUD_SCORE}`，标 `⚠TLS` 排在可信 TLS 之后，不进入全量主池）。当前存活导出 **`{sh_total}`** 个。检测池扩池与配额：HTTPS 候选配额 {MAX_HTTPS_CANDIDATES}（专项列表源 {len(HTTPS_PROXY_LIST_URLS)} 个）、SOCKS5 候选配额 {MAX_SOCKS5_CANDIDATES}；专区候选独立测速配额 {SOCKS_HTTPS_SPEED_MAX_NODES} 节点 / {SOCKS_HTTPS_SPEED_BUDGET_SEC}s 预算切片（不挤占主池测速）。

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
| `update.yml` | 每 2 小时第 10 分钟（UTC，由 `gh-cron-hub` 触发） | `collector` 增量聚合（Artifact 直传）→ {DEFAULT_SHARD_COUNT} 分片 Concord 测活/IPPure/实测速（prepare timeout 20m；probe-shard 预算 2100s / job 2400s / timeout 45m；merge-export 预算 1620s / timeout 35m，实际耗时以当轮预算为准）→ 严筛导出并更新 README |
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

</details>

<div align="center">

<img src="./assets/footer.svg" alt="FreeProxy-sub footer" width="100%" />

<p><a href="#top">↑ 回到顶部</a> · 如果觉得有用，欢迎点一个 Star</p>

</div>
"""
    _atomic_write_text(os.path.join(BASEDIR, "README.md"), readme.rstrip("\n") + "\n")
    print(f"[+] README.md 与 assets/hero.svg/stats.svg/subscribe.svg 更新完毕: 总节点 {total_count}, 家宽 {res_count}, 机场 {airport_count}")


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
            "obfs": outbound.get("obfs", {}),
            "plugin": outbound.get("plugin", ""),
            "plugin_opts": outbound.get("plugin_opts", ""),
            "alter_id": outbound.get("alter_id", 0),
            "security": outbound.get("security", ""),
            "congestion_control": outbound.get("congestion_control", ""),
            "udp_relay_mode": outbound.get("udp_relay_mode", ""),
            "ovpn_proto": outbound.get("proto", ""),
            "cipher": outbound.get("cipher", ""),
            "auth": outbound.get("auth", ""),
            "ca": outbound.get("ca", ""),
            "cert": outbound.get("cert", ""),
            "key": outbound.get("key", ""),
            "user": outbound.get("user", ""),
            "username": outbound.get("username", ""),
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
            _ue = data.get("unique_exported") if isinstance(data, dict) else None
            if isinstance(_ue, int) and not isinstance(_ue, bool) and _ue >= 0:
                return _ue
        except Exception:
            pass
    policy_path = os.path.join(output_dir, "filter_policy.json")
    if os.path.isfile(policy_path):
        try:
            with open(policy_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            _ue = data.get("unique_exported") if isinstance(data, dict) else None
            if isinstance(_ue, int) and not isinstance(_ue, bool) and _ue >= 0:
                return _ue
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
        _write_atomic_json(os.path.join(output_dir, "filter_policy.json"), payload)
    except Exception as e:
        print(f"[!] 写入 filter_policy.json 失败: {e}")


def check_shrink_guard(new_count: int, prev_count: int, policy_changed: bool = False) -> tuple[bool, str]:
    """若本轮存活较上轮暴跌超过阈值 (默认 <40% 且上轮 >=30), 返回 (True, reason)。
    A15: 策略版本切换不再无条件放行, 只把比例阈值放宽一半 (20%), 绝对下限守卫始终生效;
    确需放行时显式设置 FREESUB_ALLOW_SHRINK=1。"""
    if os.environ.get("FREESUB_ALLOW_SHRINK") == "1":
        return False, ""
    if policy_changed:
        ratio = MIN_SHRINK_RATIO * 0.5
        if prev_count >= MIN_SHRINK_FLOOR and new_count < prev_count * ratio:
            return True, (
                f"策略版本变更且本轮存活 {new_count} < 上轮 {prev_count} × {int(ratio * 100)}% "
                f"(最低阈值 {MIN_SHRINK_FLOOR})，拒绝覆盖以防雪崩；确需放行请设 FREESUB_ALLOW_SHRINK=1"
            )
        return False, ""
    if prev_count >= MIN_SHRINK_FLOOR and new_count < prev_count * MIN_SHRINK_RATIO:
        return True, (
            f"本轮存活 {new_count} < 上轮 {prev_count} × {int(MIN_SHRINK_RATIO * 100)}% "
            f"(最低阈值 {MIN_SHRINK_FLOOR})，拒绝覆盖以防雪崩"
        )
    return False, ""


def verify_output_artifacts(output_dir: str = OUTPUT_DIR) -> list[str]:
    """发布前产物一致性门禁 (借鉴 free-vpn-anti-rkn verify_configs.py)
    A14: 覆盖 by-country / residential-by-country / airport-by-country 三个子目录, 并校验 v2ray.txt 与 clash.yaml 节点数一致。"""
    errs = []
    linkable_types = {"vmess", "vless", "trojan", "ss", "shadowsocks", "hysteria2", "hy2", "tuic", "anytls", "http", "socks5"}

    def _check_uri_txt(path: str, label: str, allow_empty: bool = False):
        if not os.path.isfile(path):
            errs.append(f"missing {label}")
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
        except Exception as e:
            errs.append(f"unreadable URI list {label}: {e}")
            return None
        if not raw and allow_empty:
            return 0
        dec = b64_decode(raw) if raw else ""
        lines = [ln.strip() for ln in (dec or "").splitlines() if "://" in ln]
        if not lines:
            if allow_empty and not raw:
                return 0
            errs.append(f"{label} decodes to 0 valid URIs")
            return 0
        return len(lines)

    v2_uri_count = _check_uri_txt(os.path.join(output_dir, "v2ray.txt"), "output/v2ray.txt")

    def _check_clash_file(path: str):
        if not os.path.isfile(path):
            errs.append(f"missing {path}")
            return None, None, None
        try:
            with open(path, "r", encoding="utf-8") as f:
                cfg = yaml.safe_load(f)
        except Exception as e:
            errs.append(f"invalid YAML {path}: {e}")
            return None, None, None
        if not isinstance(cfg, dict):
            errs.append(f"invalid YAML root in {path}")
            return None, None, None
        raw_proxies = cfg.get("proxies")
        raw_groups = cfg.get("proxy-groups")
        if not isinstance(raw_proxies, list) or not raw_proxies or not isinstance(raw_groups, list) or not raw_groups:
            errs.append(f"empty proxies or proxy-groups in {path}")
            return None, None, cfg
        proxies = [p for p in raw_proxies if isinstance(p, dict)]
        groups = [g for g in raw_groups if isinstance(g, dict)]
        if not proxies or not groups:
            errs.append(f"invalid proxies or proxy-groups entries in {path}")
            return None, None, cfg
        for p in proxies:
            if not isinstance(p.get("name"), str) or not p.get("name"):
                errs.append(f"invalid proxy name in {path}: {p.get('name')!r}")
        for g in groups:
            if not isinstance(g.get("name"), str) or not g.get("name"):
                errs.append(f"invalid proxy-group name in {path}: {g.get('name')!r}")
        names = {p.get("name") for p in proxies if isinstance(p.get("name"), str) and p.get("name")} | {
            g.get("name") for g in groups if isinstance(g.get("name"), str) and g.get("name")
        } | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
        for g in groups:
            refs = g.get("proxies")
            if not isinstance(refs, list):
                errs.append(f"invalid proxies list in Clash group {path}: {g.get('name')}")
                continue
            for ref in refs:
                if not isinstance(ref, str):
                    errs.append(f"invalid Clash group ref in {path}: {g.get('name')} -> {ref!r}")
                    continue
                if ref not in names:
                    errs.append(f"dangling Clash group ref in {path}: {g.get('name')} -> {ref}")
        for p in proxies:
            dp = p.get("dialer-proxy")
            if dp is not None and not isinstance(dp, str):
                errs.append(f"invalid dialer-proxy ref in {path}: {p.get('name')} -> {dp!r}")
                continue
            if dp and dp not in names:
                errs.append(f"dangling dialer-proxy ref in {path}: {p.get('name')} -> {dp}")
        raw_rules = cfg.get("rules")
        sub_rules = cfg.get("sub-rules") if isinstance(cfg.get("sub-rules"), dict) else {}
        if isinstance(raw_rules, list):
            for rule in raw_rules:
                if not isinstance(rule, str):
                    continue
                # 按顶层逗号切分, 保留 AND/OR/NOT 复合规则括号内的嵌套条件
                parts, buf, depth = [], [], 0
                for ch in rule:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth = max(0, depth - 1)
                    if ch == "," and depth == 0:
                        parts.append("".join(buf).strip())
                        buf = []
                    else:
                        buf.append(ch)
                if buf:
                    parts.append("".join(buf).strip())
                while len(parts) > 1 and parts[-1].lower() in ("no-resolve", "src"):
                    parts.pop()
                if len(parts) < 2:
                    continue
                rtype = parts[0].upper()
                target = parts[-1]
                if rtype == "SUB-RULE":
                    if target not in sub_rules:
                        errs.append(f"dangling sub-rule target in {path}: {rule} -> {target}")
                    continue
                if target and target not in names:
                    errs.append(f"dangling rule target in {path}: {rule} -> {target}")
        real_count = sum(1 for p in proxies if str(p.get("type", "")).lower() != "direct")
        link_count = sum(1 for p in proxies if str(p.get("type", "")).lower() in linkable_types)
        return real_count, link_count, cfg

    clash_proxy_count, clash_link_count, _ = _check_clash_file(os.path.join(output_dir, "clash.yaml"))
    if not os.path.isfile(os.path.join(output_dir, "concord.yaml")):
        errs.append("missing output/concord.yaml")
    if isinstance(clash_link_count, int) and v2_uri_count is not None:
        # v2ray.txt 与 clash.yaml 同源导出; openvpn/ssh/snell 等无分享链接协议只进 Clash 不进 v2ray.txt,
        # 因此按可生成分享链接的协议数比较; 允许 max(10, 1%) 的 slack。
        slack = max(10, int(v2_uri_count * 0.01))
        if clash_link_count < v2_uri_count or clash_link_count > v2_uri_count + slack:
            errs.append(f"count mismatch: v2ray.txt has {v2_uri_count} URIs but clash.yaml has {clash_link_count} linkable proxies")
    opt_counts = {}
    for opt_name in ("concord.yaml", "residential-clash.yaml", "residential-mihomo.yaml", "residential-concord.yaml", "socks-https-clash.yaml", "socks-https-concord.yaml", "airport-clash.yaml", "airport-concord.yaml", "cn-clash.yaml", "cn-concord.yaml"):
        opt_path = os.path.join(output_dir, opt_name)
        if os.path.isfile(opt_path):
            cnt, link_cnt, ccfg = _check_clash_file(opt_path)
            if cnt is not None:
                opt_counts[opt_name] = (cnt, link_cnt)
            if opt_name.endswith("concord.yaml"):
                if not isinstance(ccfg, dict):
                    continue
                for bad_k in ("external-controller", "external-ui", "external-ui-url"):
                    if bad_k in ccfg:
                        errs.append(f"unsupported Concord key {bad_k} in {opt_path}")
                tun_d = ccfg.get("tun") if isinstance(ccfg.get("tun"), dict) else {}
                for bad_tk in ("auto-redirect", "stack"):
                    if bad_tk in tun_d:
                        errs.append(f"unsupported Concord tun.{bad_tk} in {opt_path}")
                rp_map = ccfg.get("rule-providers") if isinstance(ccfg.get("rule-providers"), dict) else {}
                for rp_name, rp_val in rp_map.items():
                    if isinstance(rp_val, dict) and "path-in-bundle" in rp_val:
                        errs.append(f"unsupported Concord path-in-bundle in {opt_path}: {rp_name}")

    # residential.txt / airport.txt 存在性、可解码与数量一致性 (空分区合法; 非空 TXT 必须有对应 YAML)
    for txt_name, yaml_names in (
        ("residential.txt", ("residential-clash.yaml", "residential-mihomo.yaml", "residential-concord.yaml")),
        ("airport.txt", ("airport-clash.yaml", "airport-concord.yaml")),
    ):
        yaml_present = [yn for yn in yaml_names if os.path.isfile(os.path.join(output_dir, yn))]
        txt_path = os.path.join(output_dir, txt_name)
        if not yaml_present and not os.path.isfile(txt_path):
            errs.append(f"missing output/{txt_name}")
            continue
        txt_count = _check_uri_txt(txt_path, f"output/{txt_name}", allow_empty=True)
        if txt_count is None:
            continue
        if txt_count > 0 and not yaml_present:
            errs.append(f"missing {yaml_names[0]} (required when {txt_name} has {txt_count} URIs)")
            continue
        for ref_name in yaml_present:
            ref_pair = opt_counts.get(ref_name)
            ref_link = ref_pair[1] if isinstance(ref_pair, tuple) else None
            if isinstance(ref_link, int):
                slack = max(10, int(txt_count * 0.01))
                if ref_link < txt_count or ref_link > txt_count + slack:
                    errs.append(f"count mismatch: {txt_name} has {txt_count} URIs but {ref_name} has {ref_link} linkable proxies")

    # 三个按国家子目录逐文件校验 (YAML 结构与悬空引用; TXT 必须能解码出至少 1 条 URI; txt/yaml 成对且数量一致)
    for sub_name in ("by-country", "residential-by-country", "airport-by-country"):
        sub_dir = os.path.join(output_dir, sub_name)
        if not os.path.isdir(sub_dir):
            errs.append(f"missing output/{sub_name}/")
            continue
        txt_counts = {}
        yaml_counts = {}
        for fn in sorted(os.listdir(sub_dir)):
            fp = os.path.join(sub_dir, fn)
            if not os.path.isfile(fp):
                continue
            if fn.endswith(".yaml"):
                cnt, link_cnt, _ = _check_clash_file(fp)
                if fn.startswith("clash-"):
                    yaml_counts[fn[len("clash-"):-len(".yaml")]] = link_cnt
            elif fn.endswith(".txt"):
                txt_counts[fn[:-4]] = _check_uri_txt(fp, fp)
        for cc, tcnt in txt_counts.items():
            if cc not in yaml_counts:
                errs.append(f"missing clash-{cc}.yaml in {sub_dir}")
                continue
            ycnt = yaml_counts[cc]
            if isinstance(tcnt, int) and isinstance(ycnt, int):
                slack = max(2, int(tcnt * 0.1))
                if ycnt < tcnt or ycnt > tcnt + slack:
                    errs.append(f"count mismatch in {sub_dir}/{cc}: txt={tcnt} yaml={ycnt}")
        for cc in yaml_counts:
            if cc not in txt_counts:
                errs.append(f"missing {cc}.txt in {sub_dir}")

    # 可选 cn-* / socks-https-* 产物一致性校验 (无对应产物时跳过，兼容历史快照)
    # 当 README 已声明 HTTPS / SOCKS5 专栏时，socks-https.txt 必须存在，避免空契约静默通过
    readme_has_socks_https = False
    try:
        readme_path = os.path.join(os.path.dirname(os.path.abspath(output_dir)), "README.md")
        if os.path.isfile(readme_path):
            with open(readme_path, "r", encoding="utf-8") as rf:
                readme_has_socks_https = "HTTPS / SOCKS5" in rf.read() or "socks-https-clash.yaml" in rf.read()
    except Exception:
        readme_has_socks_https = False
    for opt_txt_name, opt_yaml_names in (
        ("cn-v2ray.txt", ("cn-clash.yaml", "cn-concord.yaml")),
        ("socks-https.txt", ("socks-https-clash.yaml", "socks-https-concord.yaml")),
    ):
        opt_yaml_present = [yn for yn in opt_yaml_names if os.path.isfile(os.path.join(output_dir, yn))]
        opt_txt_path = os.path.join(output_dir, opt_txt_name)
        if (
            opt_txt_name == "socks-https.txt"
            and readme_has_socks_https
            and not os.path.isfile(opt_txt_path)
            and not opt_yaml_present
        ):
            errs.append("missing output/socks-https.txt (README declares HTTPS / SOCKS5 section)")
            continue
        if os.path.isfile(opt_txt_path) or opt_yaml_present:
            opt_txt_cnt = _check_uri_txt(opt_txt_path, f"output/{opt_txt_name}", allow_empty=True)
            if isinstance(opt_txt_cnt, int) and opt_txt_cnt > 0 and not opt_yaml_present:
                errs.append(f"missing {opt_yaml_names[0]} (required when {opt_txt_name} has {opt_txt_cnt} URIs)")
            elif isinstance(opt_txt_cnt, int) and opt_yaml_present:
                for ref_name in opt_yaml_present:
                    ref_pair = opt_counts.get(ref_name)
                    ref_link = ref_pair[1] if isinstance(ref_pair, tuple) else None
                    if isinstance(ref_link, int):
                        slack = max(10, int(opt_txt_cnt * 0.01))
                        if ref_link < opt_txt_cnt or ref_link > opt_txt_cnt + slack:
                            errs.append(f"count mismatch: {opt_txt_name} has {opt_txt_cnt} URIs but {ref_name} has {ref_link} linkable proxies")

    # 可选机读索引 manifest.json 校验
    manifest_path = os.path.join(output_dir, "manifest.json")
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as mf:
                m_obj = json.load(mf)
            if not isinstance(m_obj, dict) or not isinstance(m_obj.get("counts"), dict):
                errs.append("invalid output/manifest.json structure")
            else:
                tot = m_obj["counts"].get("total")
                if isinstance(tot, bool) or not isinstance(tot, int) or tot < 0:
                    errs.append(f"invalid output/manifest.json counts.total: {tot!r}")
                elif v2_uri_count is not None and tot != v2_uri_count:
                    errs.append(f"manifest counts.total mismatch: manifest={tot} vs v2ray.txt={v2_uri_count}")
                m_files = m_obj.get("files")
                if isinstance(m_files, dict):
                    for mf_name in m_files:
                        if not isinstance(mf_name, str) or not mf_name or os.path.basename(mf_name) != mf_name:
                            errs.append(f"invalid output/manifest.json file entry: {mf_name!r}")
                            continue
                        if not os.path.isfile(os.path.join(output_dir, mf_name)):
                            errs.append(f"missing file listed in manifest.json: output/{mf_name}")
        except Exception as e:
            errs.append(f"invalid JSON output/manifest.json: {e}")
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
        out = {}

        def _state_int(val):
            if val is None or val == "":
                val = 0
            try:
                f = float(str(val).strip())
            except (TypeError, ValueError, OverflowError):
                return None
            if not math.isfinite(f):
                return None
            try:
                return int(f)
            except (ValueError, OverflowError):
                return None

        for k, v in raw.items():
            if not isinstance(v, dict):
                continue
            last_seen = _state_int(v.get("last_seen"))
            fail_streak = _state_int(v.get("fail_streak"))
            alive_count = _state_int(v.get("alive_count"))
            if last_seen is None or fail_streak is None or alive_count is None:
                continue
            if last_seen >= cutoff and fail_streak < 6 and alive_count >= 0:
                out[k] = v
        return out
    except Exception:
        return {}


def update_residential_state(state_path: str, residential_nodes: list, ttl_days: int = RESIDENTIAL_STATE_TTL_DAYS) -> int:
    """原子更新跨轮真家宽记忆池: 本轮通过 IPPure 的家宽累加 alive_count 并清零 fail_streak，失联条目递增 fail_streak。"""
    now = int(time.time())
    cutoff = now - ttl_days * 86400
    state = load_residential_state(state_path, ttl_days=ttl_days)
    alive_meta = {}
    for n in residential_nodes:
        if not isinstance(n, dict):
            continue
        ob = n.get("outbound")
        if not isinstance(ob, dict):
            continue
        k = f"{(n.get('server') or '').lower()}|{n.get('port')}|{n.get('proto')}|{cred_fingerprint(ob, n.get('proto', ''))}"
        if k not in alive_meta:
            alive_meta[k] = n
    alive_keys = set(alive_meta.keys())
    for k, n in alive_meta.items():
        prev = state.get(k) or {}
        prev_alive = _safe_int_field(prev.get("alive_count"), 0)
        state[k] = {
            "exit_ip": n.get("exit_ip") or prev.get("exit_ip") or "",
            "country": n.get("country") or prev.get("country") or "",
            "is_native": n.get("is_native"),
            "alive_count": prev_alive + 1,
            "fail_streak": 0,
            "last_seen": now,
        }
    cleaned = {}
    for k, v in state.items():
        if k not in alive_keys:
            fs = _safe_int_field(v.get("fail_streak"), 0) + 1
            if fs >= 6 or _safe_int_field(v.get("last_seen"), 0) < cutoff:
                continue
            v = dict(v)
            v["fail_streak"] = fs
        cleaned[k] = v
    tmp = f"{state_path}.tmp.{os.getpid()}"
    try:
        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_path)
    except Exception as e:
        print(f"[!] 写入 residential_state.json 失败: {e}")
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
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
        if isinstance(r, dict) and r.get("alive") and not r.get("is_stalled"):
            _bump(r.get("raw") or "", "alive")
    for n in exported_nodes:
        if isinstance(n, dict):
            _bump(n.get("raw") or "", "exported")
    for n in residential_nodes:
        if isinstance(n, dict):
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

    def _is_auth_proxy(it) -> bool:
        ob = it[1] if len(it) > 1 and isinstance(it[1], dict) else {}
        u, p = ob.get("username"), ob.get("password")
        if isinstance(u, bool) or isinstance(p, bool):
            return False
        return bool(u and p)

    def _is_tls_proxy(it) -> bool:
        ob = it[1] if len(it) > 1 and isinstance(it[1], dict) else {}
        tls = ob.get("tls")
        if isinstance(tls, dict):
            return bool(tls.get("enabled"))
        return bool(tls)

    tier_res_prev, tier_live, tier_airport, tier_vpngate, tier_hot, tier_tg_fresh = [], [], [], [], [], []
    tier_https, tier_socks5, tier_rest = [], [], []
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
        elif it[4] == "http":
            tier_https.append(it)
        elif it[4] == "socks5":
            tier_socks5.append(it)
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

    # HTTPS 独立配额: 优先认证与多源，全量保留稀缺节点
    https_raw_cnt = len(tier_https)
    if tier_https:
        tier_https.sort(key=lambda it: (
            0 if _is_auth_proxy(it) else 1,
            -len(seen_map.get(key_by_raw.get(it[0]), ())),
        ))
        if MAX_HTTPS_CANDIDATES > 0 and len(tier_https) > MAX_HTTPS_CANDIDATES:
            tier_https = tier_https[:MAX_HTTPS_CANDIDATES]

    # SOCKS5 独立配额: 认证 → TLS → 多源热度 优先保留，剩余开放节点按小时轮转切片
    s5_raw_cnt = len(tier_socks5)
    s5_auth_kept = s5_tls_kept = s5_multi_kept = 0
    s5_hi_kept, s5_open_kept = [], []
    if tier_socks5:
        s5_hi, s5_open = [], []
        for it in tier_socks5:
            k = key_by_raw.get(it[0])
            if _is_auth_proxy(it) or _is_tls_proxy(it) or len(seen_map.get(k, ())) >= 2:
                s5_hi.append(it)
            else:
                s5_open.append(it)
        s5_hi.sort(key=lambda it: (
            0 if _is_auth_proxy(it) else 1,
            0 if _is_tls_proxy(it) else 1,
            -len(seen_map.get(key_by_raw.get(it[0]), ())),
        ))
        if len(s5_open) > 1:
            s5_shift = (datetime.now(timezone.utc).hour * 10000) % len(s5_open)
            s5_open = s5_open[s5_shift:] + s5_open[:s5_shift]
        tier_socks5 = s5_hi + s5_open
        if MAX_SOCKS5_CANDIDATES > 0 and len(tier_socks5) > MAX_SOCKS5_CANDIDATES:
            tier_socks5 = tier_socks5[:MAX_SOCKS5_CANDIDATES]
        s5_hi_set = {id(it) for it in s5_hi}
        s5_hi_kept = [it for it in tier_socks5 if id(it) in s5_hi_set]
        s5_open_kept = [it for it in tier_socks5 if id(it) not in s5_hi_set]
        s5_auth_kept = sum(1 for it in tier_socks5 if _is_auth_proxy(it))
        s5_tls_kept = sum(1 for it in tier_socks5 if _is_tls_proxy(it))
        s5_multi_kept = sum(1 for it in tier_socks5 if len(seen_map.get(key_by_raw.get(it[0]), ())) >= 2)

    if https_raw_cnt or s5_raw_cnt:
        dropped_sh = (https_raw_cnt - len(tier_https)) + (s5_raw_cnt - len(tier_socks5))
        print(
            f"[*] HTTPS/SOCKS5 预算保护: HTTPS 保留 {len(tier_https)}/{https_raw_cnt}, "
            f"SOCKS5 保留 {len(tier_socks5)}/{s5_raw_cnt} "
            f"(认证 {s5_auth_kept}, TLS {s5_tls_kept}, 多源 {s5_multi_kept}), 丢弃超出上限 {dropped_sh} 条"
        )

    # 高价值 HTTPS/SOCKS5 (认证/TLS/多源) 并入优先层，避免与开放 SOCKS5 一样被快速探测误杀
    sh_priority = [
        it for it in tier_https
        if _is_auth_proxy(it) or _is_tls_proxy(it) or len(seen_map.get(key_by_raw.get(it[0]), ())) >= 2
    ] + s5_hi_kept
    priority_raws = {
        it[0] for it in (
            tier_res_prev + tier_live + tier_airport + tier_vpngate + tier_hot + tier_tg_fresh + sh_priority
        )
    }
    ordered = tier_res_prev + tier_live + tier_airport + tier_vpngate + tier_hot + tier_tg_fresh + tier_https + s5_hi_kept + tier_rest + s5_open_kept
    print(f"[*] 探测队列编排: 历史家宽 {len(tier_res_prev)} → 上轮活池 {len(tier_live)} → 机场专线 {len(tier_airport)} → VPN Gate {len(tier_vpngate)} → 多源热门 {len(tier_hot)} → TG新鲜 {len(tier_tg_fresh)} → HTTPS {len(tier_https)} → 轮转增量 {len(tier_rest)} → SOCKS5 {len(tier_socks5)}")

    # A4 批内入池闸门 (纯本轮零状态): 同端点上限 + 低产出协议配额, 仅约束新增/普通层,
    # 高优先层 (历史家宽/上轮活池/机场专线/VPN Gate/多源热门/TG新鲜/认证或TLS或多元 HTTPS/SOCKS5) 全部豁免。
    ep_cap = PROBE_ENDPOINT_MAX_PER_ROUND
    proto_cap = PROBE_LOW_YIELD_PROTO_QUOTA
    if ep_cap > 0 or proto_cap > 0:
        ep_counts = {}
        proto_counts = {}
        gate_kept = []
        dropped_ep = {}
        dropped_proto = {}
        for it in ordered:
            if it[0] in priority_raws:
                gate_kept.append(it)
                continue
            ep_key = (str(it[2] or "").strip().lower(), it[3])
            proto = str(it[4] or "").strip().lower()
            if ep_cap > 0 and ep_counts.get(ep_key, 0) >= ep_cap:
                dropped_ep[proto] = dropped_ep.get(proto, 0) + 1
                continue
            if proto_cap > 0 and proto in LOW_YIELD_PROTOCOLS and proto_counts.get(proto, 0) >= proto_cap:
                dropped_proto[proto] = dropped_proto.get(proto, 0) + 1
                continue
            if ep_cap > 0:
                ep_counts[ep_key] = ep_counts.get(ep_key, 0) + 1
            if proto_cap > 0 and proto in LOW_YIELD_PROTOCOLS:
                proto_counts[proto] = proto_counts.get(proto, 0) + 1
            gate_kept.append(it)
        dropped_ep_total = sum(dropped_ep.values())
        dropped_proto_total = sum(dropped_proto.values())
        if dropped_ep_total or dropped_proto_total:
            print(
                f"[*] 批内入池闸门: 同端点上限 {ep_cap or '不限'} 裁掉 {dropped_ep_total} 条 {dropped_ep} | "
                f"低产出协议配额 {proto_cap or '不限'} 裁掉 {dropped_proto_total} 条 {dropped_proto}"
            )
            _funnel_update({
                "gate_endpoint_dropped": dropped_ep_total,
                "gate_protocol_dropped": dropped_proto_total,
            })
        ordered = gate_kept
    return ordered, priority_raws


def _read_run_status_file() -> dict:
    try:
        with open(os.path.join(OUTPUT_DIR, "last_run_status.json"), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


_MAIN_STATUS_STATE = {"terminal_written": False, "degraded_terminal": False}


def _write_main_terminal(status: str, reason: str = "", exported: int = 0, residential: int = 0) -> bool:
    if _write_run_status_file(status, reason, exported, residential, phase="main"):
        _MAIN_STATUS_STATE["degraded_terminal"] = False
        return True
    _MAIN_STATUS_STATE["degraded_terminal"] = True
    _write_run_status_file("failed", f"写入终态 {status} 失败", exported, residential, phase="main")
    return False


def main():
    _MAIN_STATUS_STATE["terminal_written"] = False
    _MAIN_STATUS_STATE["degraded_terminal"] = False
    try:
        _main_impl()
    except Exception as e:
        if not _MAIN_STATUS_STATE.get("terminal_written"):
            _write_run_status_file("failed", f"{type(e).__name__}: {str(e)[:160]}", phase="main")
        raise
    if not _MAIN_STATUS_STATE.get("terminal_written") or _MAIN_STATUS_STATE.get("degraded_terminal"):
        if not _MAIN_STATUS_STATE.get("degraded_terminal"):
            _write_run_status_file("failed", "主流程结束但终态状态写入失败", phase="main")
        raise RuntimeError("主流程终态状态写入失败 — last_run_status.json 停留在 running 或 degraded")


def _main_impl():
    global RES_HINT_RAWS, FUNNEL_STATS
    _MAIN_STATUS_STATE["terminal_written"] = False
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    _reset_fail_reasons()
    t_start = time.time()
    print(f"==== 免费节点测活订阅池 v2 · 启动于 {datetime.now(timezone.utc).isoformat()} ====")
    _write_run_status_file("running", "main started", phase="main")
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
        if BLACKLIST_NAME_HINTS.search(_extract_node_name(uri)):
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
        _write_main_terminal("aborted_no_candidates", "无可测节点 (订阅源全部失效?)")
        return

    # 2.6 ★ 跨轮家宽记忆池 + 上一轮活池 + 机场专线 + 多源热度 + 其余轮转切片
    res_state = load_residential_state(RESIDENTIAL_STATE_PATH)
    res_state_keys = set()
    for sk in res_state.keys():
        parts = sk.split("|", 3)
        if len(parts) == 4:
            res_state_keys.add((parts[0], _safe_int_field(parts[1], 0), parts[2], parts[3]))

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
    test_results = chain_retest(test_results, deadline_ts=deadline_ts)

    # 6. 分类 + 导出 (无真活节点或触发反雪崩收缩保护时保留上次 output, 不覆盖线上数据)
    if not test_results:
        print("[!] 全部节点测活失败 — 保留上次 output, 不覆盖订阅文件")
        _write_main_terminal("aborted_all_failed", "全部节点测活失败")
        return
    prev_export_count = load_previous_export_count(OUTPUT_DIR)
    prev_policy = load_filter_policy(OUTPUT_DIR)
    policy_changed = prev_policy.get("policy_version") != FILTER_POLICY_VERSION
    sh_extra_nodes = []
    unique_nodes, residential, non_residential = classify_and_export(
        test_results, deadline_ts=deadline_ts, sh_extra_out=sh_extra_nodes
    )
    if not unique_nodes:
        print("[!] 分类后无存活节点 — 保留上次 output")
        _write_main_terminal("aborted_no_alive", "分类后无存活节点")
        return
    if policy_changed:
        print(f"[*] 筛选策略版本变更 ({prev_policy.get('policy_version') or 'legacy'} → {FILTER_POLICY_VERSION})，缩水守卫阈值放宽至 {int(MIN_SHRINK_RATIO * 50)}% ({prev_export_count} → {len(unique_nodes)})")
    shrink_hit, shrink_msg = check_shrink_guard(len(unique_nodes), prev_export_count, policy_changed=policy_changed)
    if shrink_hit:
        print(f"[!] 反雪崩保护触发: {shrink_msg}")
        _write_main_terminal("aborted_shrink_guard", shrink_msg, len(unique_nodes), len(residential))
        return
    probe_nodes_cn_delay(unique_nodes, deadline_ts=deadline_ts)
    total, res, airport_cnt = export_all(unique_nodes, residential, non_residential, sh_extra_nodes=sh_extra_nodes)
    verify_errs = verify_output_artifacts(OUTPUT_DIR)
    if verify_errs:
        _write_main_terminal("aborted_verify_failed", "; ".join(verify_errs[:3]), total, res)
        raise RuntimeError(f"产物一致性门禁失败 ({len(verify_errs)} 项): {verify_errs[:3]}")
    print("[+] 产物一致性门禁通过 ✅")
    save_filter_policy(OUTPUT_DIR, exported_count=len(unique_nodes))
    res_pool_size = update_residential_state(RESIDENTIAL_STATE_PATH, residential)
    source_yield = _compute_source_yield(raw_nodes, test_results, unique_nodes, residential)
    _funnel_set("res_state_pool_size", res_pool_size)
    try:
        update_readme(total, res, airport_cnt)
    except Exception as e:
        _write_main_terminal("failed", f"update_readme: {type(e).__name__}: {str(e)[:120]}", total, res)
        raise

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
        by_country[n.get("country") or "OTHER"] = by_country.get(n.get("country") or "OTHER", 0) + 1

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
        "fail_reasons": FUNNEL_STATS.get("fail_reasons", _fail_reason_snapshot()),
        "source_yield": source_yield[:40],
    }
    try:
        _write_atomic_json(os.path.join(OUTPUT_DIR, "e2e_test_report.json"), report)
    except Exception as e:
        _write_main_terminal("failed", f"写入 e2e_test_report.json 失败: {type(e).__name__}: {str(e)[:120]}", total, res)
        raise
    _write_main_terminal("ok", "", total, res)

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
        if BLACKLIST_NAME_HINTS.search(_extract_node_name(uri)):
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
            res_state_keys.add((parts[0], _safe_int_field(parts[1], 0), parts[2], parts[3]))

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
    try:
        with gzip.open(tmp, "wt", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


# R5: meta.json.gz 含全部重复节点 URI (百万级节点时解压约 40-60MB), 64MiB 会误杀正常产物
MAX_JSON_GZ_BYTES = 128 * 1024 * 1024


def _read_json_gz(path: str):
    buf = bytearray()
    with gzip.open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > MAX_JSON_GZ_BYTES:
                raise ValueError(f"gzip JSON 解压体积超限: >{MAX_JSON_GZ_BYTES} bytes")
    return json.loads(buf.decode("utf-8"))


def _write_run_status_file(status: str, reason: str = "", exported: int = 0, residential: int = 0,
                           phase: str = "", extra: dict = None) -> bool:
    """原子写入 output/last_run_status.json (prepare/probe/merge 各阶段都会调用, 不再只有 merge 写)。"""
    tmp = None
    ok = False
    try:
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        payload = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "reason": reason,
            "exported": exported,
            "residential": residential,
        }
        if phase:
            payload["phase"] = phase
        if extra:
            payload.update(extra)
        path = os.path.join(OUTPUT_DIR, "last_run_status.json")
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as sf:
            json.dump(payload, sf, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        ok = True
    except OSError as e:
        print(f"[!] 写入 last_run_status.json 失败: {e}")
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    if ok and phase == "main" and status != "running":
        _MAIN_STATUS_STATE["terminal_written"] = True
    return ok


def run_stage_prepare(shard_count: int, shard_dir: str) -> None:
    """阶段1 (CI prepare): 统一抓取、严格去重、分层编排并轮询切分为 N 片 gzip 分片。"""
    global RES_HINT_RAWS, FUNNEL_STATS
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    _reset_fail_reasons()
    t_start = time.time()
    shard_count = max(1, int(shard_count))
    print(f"==== 分片准备阶段 prepare · {shard_count} 片 · {datetime.now(timezone.utc).isoformat()} ====")
    _write_run_status_file("running", "prepare started", phase="prepare")

    status_final = False
    try:
        ensure_directories()
        os.makedirs(shard_dir, exist_ok=True)
        raw_nodes, candidates, seen_keys, key_by_raw, priority_raws, parse_fail = _prepare_candidates_pipeline()
        if not candidates:
            status_final = _write_run_status_file("aborted_no_candidates", "无可测节点 (订阅源全部失效?)", phase="prepare")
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

        for _fn in os.listdir(shard_dir):
            if _fn == "meta.json.gz" or (_fn.startswith("shard-") and _fn.endswith(".json.gz")):
                _p = os.path.join(shard_dir, _fn)
                if os.path.isfile(_p):
                    try:
                        os.remove(_p)
                    except OSError:
                        pass

        for si, items in enumerate(shards):
            _write_json_gz(os.path.join(shard_dir, f"shard-{si}.json.gz"), items)

        # 仅存储有重复的 extra URI，供 merge 阶段精确回填 (避免冗余体积)
        # R4-14/R5: 每个 extra URI 的来源 src_id 以等长整数数组存放, 不再重复存一份 URI 键
        # (旧 extra_src_map 会把 meta 体积翻倍并突破解压上限)
        dedup_extra = {}
        dedup_extra_src = {}
        for k, uris in seen_keys.items():
            if len(uris) > 1:
                ks = _key_to_str(k)
                extra_uris = uris[1:]
                dedup_extra[ks] = extra_uris
                dedup_extra_src[ks] = [_src_id(eu) for eu in extra_uris]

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
            "dedup_extra_src": dedup_extra_src,
            "prepare_elapsed_sec": round(time.time() - t_start, 2),
        }
        _write_json_gz(os.path.join(shard_dir, "meta.json.gz"), meta)
        status_final = _write_run_status_file("prepare_done", phase="prepare")
        if not status_final:
            raise RuntimeError("写入 prepare 终态状态失败")
        print(f"[+] prepare 完成 ({meta['prepare_elapsed_sec']}s): {len(candidates)} 唯一节点已均分至 {shard_count} 片 (均 {len(candidates) / shard_count:.1f} 条/片)")
    except Exception as e:
        if not status_final:
            _write_run_status_file("failed", f"{type(e).__name__}: {str(e)[:160]}", phase="prepare")
        raise


def _enrich_shard_alive(alive_out: list, shard_index: int, deadline_ts: float = None) -> dict:
    """在 probe-shard 内就地完成全量 IPPure 复核（零漏检）+ 独占网卡 30MB 实测速。
    deadline_ts: 分片 job 级总截止时间 (A1) — IPPure 与测速都受它约束, 防止在 enrich 阶段被 GitHub 强杀。"""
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
            if not isinstance(r, dict):
                continue
            _normalize_node_fields(r)
            eip = r.get("exit_ip")
            cc = r.get("exit_country_online")
            asn = r.get("exit_asn_online")
            org = r.get("exit_asn_org_online")
            if isinstance(asn, str):
                m = re.match(r"AS(\d+)", asn)
                if m:
                    try:
                        asn = int(m.group(1))
                    except (ValueError, OverflowError):
                        asn = None
                else:
                    asn = None
            if country_reader and eip and (not cc or not asn):
                off_c, off_asn, off_org = offline_ip_lookup(eip, country_reader, asn_reader)
                cc = cc or off_c
                asn = asn or off_asn
                org = org or off_org
            r["country"] = _normalize_country_code(cc)
            r["asn"] = asn
            r["org"] = org or ""
            r["fraud_score"] = -1
            # 仅做 O(1) CDN 段、OpenASN 与 ASN 黑白名单初标 (不跑慢速 rDNS，真实类型由随后 IPPure 唯一权威裁决)
            net_t, conf = "unknown", 30
            if eip:
                try:
                    ip_obj = ipaddress.ip_address(str(eip).strip().strip("[]"))
                    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                        ip_obj = ip_obj.ipv4_mapped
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
        if not isinstance(r, dict):
            continue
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
        lat = _safe_latency_ms(r)
        if not (0 <= lat <= max(RES_MAX_LATENCY_MS, MAX_LATENCY_MS)):
            continue
        ippure_targets.append(r)

    if ippure_targets:
        probe_nodes_ippure(
            ippure_targets,
            label=f"shard-{shard_index} IPPure(全量无盲区)",
            deadline_ts=_cap_deadline(_budget_deadline(IPPURE_BUDGET_SEC), deadline_ts, 0.5),
        )
        # A12: 不再无条件批量标 ippure_attempted — 由 probe_nodes_ippure 对实际发起过请求的组标记,
        # 预算耗尽被跳过的节点留给 merge 二段复核

    # 2) 按 IPPure 最新结论划分家宽/普通，剔除明显不达标节点后在本分片独占带宽实测速
    res_cands, non_res_cands = [], []
    for r in ippure_targets:
        is_res = (r.get("net_type") in ("residential", "mobile") and _safe_int_field(r.get("confidence"), 0) >= 60)
        lat = _safe_latency_ms(r)
        fs = _safe_int_field(r.get("fraud_score"), -1)
        if is_res:
            if not (0 <= lat <= RES_MAX_LATENCY_MS) or (0 <= fs >= RES_MAX_FRAUD_SCORE):
                continue
            res_cands.append(r)
        else:
            is_sh_allow_insec = (
                SOCKS_HTTPS_ALLOW_INSECURE_TLS
                and r.get("proto") in ("http", "socks5")
                and r.get("mitm_verified") is True
            )
            if r.get("insecure_tls") and not is_sh_allow_insec:
                continue
            if not (0 <= lat <= MAX_LATENCY_MS) or (0 <= fs >= MAX_FRAUD_SCORE):
                continue
            non_res_cands.append(r)

    if res_cands or non_res_cands:
        probe_top_nodes_speed(
            res_cands,
            non_res_cands,
            deadline_ts=_budget_deadline(SPEED_PROBE_BUDGET_SEC) if not deadline_ts else (
                min(_budget_deadline(SPEED_PROBE_BUDGET_SEC), deadline_ts) if SPEED_PROBE_BUDGET_SEC > 0 else deadline_ts
            ),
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
    _reset_fail_reasons()
    t_start = time.time()
    print(f"==== 分片测活阶段 probe · shard {shard_index} · {datetime.now(timezone.utc).isoformat()} ====")
    _write_run_status_file("running", f"probe shard {shard_index} started", phase="probe")
    status_final = False
    try:
        ensure_directories()
        shard_path = os.path.join(shard_dir, f"shard-{shard_index}.json.gz")
        if not os.path.isfile(shard_path):
            raise FileNotFoundError(f"分片文件不存在: {shard_path}")
        setup_environment()

        raw_items = _read_json_gz(shard_path)
        if not isinstance(raw_items, list):
            raise ValueError("分片内容不是列表")
        candidates = []
        priority_raws = set()
        meta_by_raw = {}
        for row in raw_items:
            if not isinstance(row, (list, tuple)) or len(row) < 9:
                continue
            uri, ob, srv, pt, pr, is_rh, is_pri, is_air, src_id = row[:9]
            if not isinstance(ob, dict):
                continue
            uri = str(uri or "")
            if not uri:
                continue
            srv = str(srv or "")
            pr = str(pr or "")
            port = _safe_port_field(pt)
            if port is None:
                continue
            sid = _safe_int_field(src_id, -1)
            candidates.append((uri, ob, srv, port, pr))
            if is_rh:
                RES_HINT_RAWS.add(uri)
            if is_pri:
                priority_raws.add(uri)
            meta_by_raw[uri] = (bool(is_air), sid)

        candidates = prefilter_candidates(candidates, priority_raws=priority_raws)
        shard_budget_sec = _env_int("FREESUB_SHARD_BUDGET_SEC", 25 * 60, min_value=0)
        deadline_ts = _budget_deadline(shard_budget_sec, t_start)  # 测活阶段预算
        if SHARD_JOB_BUDGET_SEC > 0:
            job_deadline_ts = _budget_deadline(max(1, SHARD_JOB_BUDGET_SEC - SHARD_POST_RESERVE_SEC), t_start)  # job 级总预算 (含 enrich, 预留后处理)
        else:
            job_deadline_ts = None
        if job_deadline_ts:
            deadline_ts = min(deadline_ts, job_deadline_ts) if deadline_ts else job_deadline_ts
        results = run_liveness_test(candidates, deadline_ts=deadline_ts, priority_raws=priority_raws)

        alive_out = []
        for r in results:
            if not (r.get("alive") and not r.get("is_stalled") and not r.get("mitm_risk")):
                continue
            uri = r.get("raw") or ""
            is_air, src_id = meta_by_raw.get(uri, (False, -1))
            rec = dict(r)
            rec["is_airport"] = is_air
            rec["src_id"] = src_id
            rec["is_res_hint"] = (uri in RES_HINT_RAWS)
            alive_out.append(rec)

        enrich_stats = _enrich_shard_alive(alive_out, shard_index, deadline_ts=job_deadline_ts)
        _funnel_update(enrich_stats)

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
        _write_atomic_json(meta_out, shard_meta)
        status_final = _write_run_status_file("probe_done", f"shard {shard_index}", phase="probe")
        if not status_final:
            raise RuntimeError("写入 probe 终态状态失败")
        print(f"[+] shard {shard_index} 完成 ({shard_meta['elapsed_sec']}s): 输入 {len(raw_items)} → 预检 {len(candidates)} → 真活 {len(alive_out)} (bisect={FUNNEL_STATS.get('batch_bisect_fallbacks', 0)})")
    except Exception as e:
        if not status_final:
            _write_run_status_file("failed", f"{type(e).__name__}: {str(e)[:160]}", phase="probe")
        raise


def run_stage_merge(shard_dir: str, results_dir: str) -> None:
    """阶段3 (CI merge-export): 合并全部分片真活节点，执行回填/链式复测/IPPure/全量测速/导出。"""
    global AIRPORT_RAW_URIS, AIRPORT_KEYS, RAW_SOURCE_MAP, RES_HINT_RAWS, FUNNEL_STATS
    AIRPORT_RAW_URIS = set()
    AIRPORT_KEYS = set()
    RAW_SOURCE_MAP = {}
    RES_HINT_RAWS = set()
    FUNNEL_STATS = {}
    _reset_fail_reasons()
    t_start = time.time()
    print(f"==== 分片汇总导出阶段 merge · {datetime.now(timezone.utc).isoformat()} ====")

    partial_shards = False
    corrupt_shards = 0
    status_state = {"last": None}

    def _write_run_status(status: str, reason: str = "", exported: int = 0, residential: int = 0):
        ok = _write_run_status_file(
            status, reason, exported, residential, phase="merge",
            extra={"partial_shards": partial_shards, "corrupt_shards": corrupt_shards},
        )
        if ok:
            status_state["last"] = status
        return ok

    _write_run_status("running", "merge started")
    try:
        ensure_directories()
        setup_environment()
        meta_path = os.path.join(shard_dir, "meta.json.gz")
        if not os.path.isfile(meta_path):
            _write_run_status("aborted_missing_meta", f"缺少 prepare 元数据: {meta_path}")
            raise FileNotFoundError(f"缺少 prepare 元数据: {meta_path}")
        try:
            meta = _read_json_gz(meta_path)
            if not isinstance(meta, dict):
                raise ValueError("meta 不是 JSON 对象")

            def _meta_int(key: str, default: int = 0, min_value: int = 0, max_value: int = None) -> int:
                v = meta.get(key, default)
                if v is None:
                    v = default
                if isinstance(v, bool) or not isinstance(v, int):
                    raise ValueError(f"meta.{key} 非整数: {v!r}")
                if v < min_value:
                    raise ValueError(f"meta.{key} 小于下限 {min_value}: {v}")
                if max_value is not None and v > max_value:
                    raise ValueError(f"meta.{key} 超过上限 {max_value}: {v}")
                return v

            raw_count = _meta_int("raw_count")
            parse_fail = _meta_int("parse_fail")
            deduped_count = _meta_int("deduped_count")
            expected_shards = _meta_int("shard_count", min_value=1, max_value=1000)
            src_list = meta.get("sources")
            if src_list is None:
                src_list = []
            if not isinstance(src_list, list) or any(not isinstance(x, str) for x in src_list):
                raise ValueError("meta.sources 非字符串列表")
            dedup_extra = meta.get("dedup_extra")
            if dedup_extra is None:
                dedup_extra = {}
            if not isinstance(dedup_extra, dict):
                raise ValueError("meta.dedup_extra 非对象")
            for k, v in dedup_extra.items():
                if not isinstance(k, str) or not isinstance(v, list) or any(not isinstance(x, str) for x in v):
                    raise ValueError("meta.dedup_extra 条目非法")
            dedup_extra_src = meta.get("dedup_extra_src")
            if dedup_extra_src is None:
                dedup_extra_src = {}
            if not isinstance(dedup_extra_src, dict):
                raise ValueError("meta.dedup_extra_src 非对象")
            for k, v in dedup_extra_src.items():
                if (not isinstance(k, str) or not isinstance(v, list)
                        or any(isinstance(x, bool) or not isinstance(x, int) for x in v)):
                    raise ValueError("meta.dedup_extra_src 条目非法")
                if k in dedup_extra and len(v) != len(dedup_extra[k]):
                    raise ValueError("meta.dedup_extra_src 长度与 dedup_extra 不一致")
            raw_source_counts = meta.get("raw_source_counts")
            if raw_source_counts is None:
                raw_source_counts = {}
            if not isinstance(raw_source_counts, dict):
                raise ValueError("meta.raw_source_counts 非对象")
            for k, v in raw_source_counts.items():
                if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError("meta.raw_source_counts 条目非法")
                try:
                    fv = float(v)
                except (TypeError, ValueError, OverflowError):
                    raise ValueError("meta.raw_source_counts 条目非法")
                if not math.isfinite(fv) or fv < 0 or not fv.is_integer():
                    raise ValueError("meta.raw_source_counts 条目非法")
            raw_source_counts = {k: int(v) for k, v in raw_source_counts.items()}
        except Exception as e:
            _write_run_status("aborted_corrupt_meta", f"prepare 元数据损坏: {e}")
            raise RuntimeError(f"prepare 元数据损坏: {meta_path}: {e}")

        import glob as _glob

        def _shard_sort_key(path: str) -> int:
            m_num = re.search(r"result-(\d+)\.json\.gz(?:\.meta\.json)?$", path.replace("\\", "/"))
            return int(m_num.group(1)) if m_num else 0

        res_by_idx = {}
        for _rp in sorted(_glob.glob(os.path.join(results_dir, "**", "result-*.json.gz"), recursive=True), key=_shard_sort_key):
            res_by_idx.setdefault(_shard_sort_key(_rp), _rp)
        res_files = [res_by_idx[k] for k in sorted(res_by_idx)]
        meta_by_idx = {}
        for _mp in sorted(_glob.glob(os.path.join(results_dir, "**", "result-*.json.gz.meta.json"), recursive=True), key=_shard_sort_key):
            meta_by_idx.setdefault(_shard_sort_key(_mp), _mp)
        # 按分片索引对齐 result 与 meta, 防止孤立 meta 掩盖缺失
        missing_meta_idx = sorted(set(res_by_idx) - set(meta_by_idx))
        orphan_meta_idx = sorted(set(meta_by_idx) - set(res_by_idx))
        meta_files = [meta_by_idx[k] for k in sorted(set(res_by_idx) & set(meta_by_idx))]
        print(f"[*] 发现 {len(res_files)} 个分片结果文件 (期望 {expected_shards})")
        if not res_files:
            _write_run_status("aborted_no_shards", "未发现任何分片结果文件")
            raise RuntimeError("未发现任何分片结果文件 — 中止合并并保留上次 output")
        partial_shards = expected_shards > 0 and len(res_files) < expected_shards
        if partial_shards and len(res_files) < max(1, math.ceil(expected_shards * MIN_SHARD_SUCCESS_RATIO)):
            _write_run_status("aborted_missing_shards", f"分片严重残缺 ({len(res_files)}/{expected_shards})")
            raise RuntimeError(f"分片严重残缺 ({len(res_files)}/{expected_shards} < {MIN_SHARD_SUCCESS_RATIO:.0%}) — 中止合并并保留上次 output")
        if partial_shards:
            print(f"[!] 告警: 部分分片缺失 ({len(res_files)}/{expected_shards})，继续汇总并在报告中标注 partial_shards=true")

        test_results = []
        agg_prefilter = {"prefilter_total": 0, "prefilter_passed": 0, "prefilter_dropped": 0,
                         "prefilter_blocked": 0,
                         "prefilter_res_hint_total": 0, "prefilter_res_hint_passed": 0, "prefilter_res_hint_dropped": 0,
                         "batch_bisect_fallbacks": 0, "concord_skipped_ports": 0,
                         "shard_ippure_targets": 0, "shard_speed_targets": 0, "shard_speed_ok": 0}
        shard_mitm = 0
        shard_stalled = 0
        corrupt_metas = 0
        agg_fail_reasons = {}
        for mp in meta_files:
            try:
                with open(mp, "r", encoding="utf-8") as mf:
                    sm = json.load(mf)
                if not isinstance(sm, dict):
                    raise ValueError(f"meta 不是对象: {type(sm).__name__}")
                # S4: 先完整校验/解析到局部变量, 全部成功后再合并, 避免半截 meta 污染已累加统计
                m_mitm = sm.get("mitm_dropped") or 0
                m_stalled = sm.get("stalled_dropped") or 0
                if isinstance(m_mitm, bool) or not isinstance(m_mitm, (int, float)):
                    raise ValueError("meta.mitm_dropped 非数值")
                if isinstance(m_stalled, bool) or not isinstance(m_stalled, (int, float)):
                    raise ValueError("meta.stalled_dropped 非数值")
                m_mitm = int(m_mitm)
                m_stalled = int(m_stalled)
                fs = sm.get("funnel_stats") or {}
                if not isinstance(fs, dict):
                    raise ValueError("meta.funnel_stats 非对象")
                m_prefilter = {}
                for k in agg_prefilter:
                    v = fs.get(k)
                    if v is None:
                        v = 0
                    if isinstance(v, bool) or not isinstance(v, (int, float)):
                        raise ValueError(f"meta.funnel_stats.{k} 非数值")
                    m_prefilter[k] = int(v)
                # A2: 汇总各分片本轮失败原因分布 (缺失/损坏字段静默忽略, 不影响分片合并)
                m_fail_reasons = {}
                fr = fs.get("fail_reasons")
                if isinstance(fr, dict):
                    for fk, fv in fr.items():
                        if isinstance(fk, str) and not isinstance(fv, bool) and isinstance(fv, (int, float)):
                            m_fail_reasons[fk] = int(fv)
            except Exception as exc:
                # R4-21: 不再静默吞掉损坏的 meta, 明确告警并计入损坏统计
                corrupt_metas += 1
                print(f"[!] 读取分片 meta 失败 {mp}: {type(exc).__name__}: {str(exc)[:80]}")
                continue
            shard_mitm += m_mitm
            shard_stalled += m_stalled
            for k, v in m_prefilter.items():
                agg_prefilter[k] += v
            for fk, fv in m_fail_reasons.items():
                agg_fail_reasons[fk] = agg_fail_reasons.get(fk, 0) + fv
        missing_metas = len(missing_meta_idx)
        if missing_metas:
            print(f"[!] 告警: {missing_metas} 个分片缺少 meta 文件 (索引 {missing_meta_idx})，漏斗统计不完整")
        if orphan_meta_idx:
            print(f"[!] 告警: {len(orphan_meta_idx)} 个孤立 meta 无对应分片结果 (索引 {orphan_meta_idx})，已忽略")
            _funnel_set("orphan_metas", len(orphan_meta_idx))
        _funnel_update(agg_prefilter)
        _funnel_set("fail_reasons", dict(sorted(agg_fail_reasons.items(), key=lambda kv: (-kv[1], kv[0]))))
        _update_sources_health_fail_reasons(agg_fail_reasons)
        _funnel_update({
            "shards_merged": len(res_files),
            "shards_expected": expected_shards,
        })
        if missing_metas:
            _funnel_set("missing_metas", missing_metas)
            partial_shards = True
        if corrupt_metas:
            _funnel_set("corrupt_metas", corrupt_metas)
            partial_shards = True
            if expected_shards > 0:
                valid_metas = len(meta_files) - corrupt_metas
                if valid_metas < max(1, math.ceil(expected_shards * MIN_SHARD_SUCCESS_RATIO)):
                    _write_run_status("aborted_corrupt_metas", f"分片 meta 损坏过多 (有效 {valid_metas}/{expected_shards}, 损坏 {corrupt_metas})")
                    raise RuntimeError(f"分片 meta 损坏过多 ({valid_metas}/{expected_shards}, 损坏 {corrupt_metas} < {MIN_SHARD_SUCCESS_RATIO:.0%}) — 中止合并并保留上次 output")

        corrupt_shards = 0
        for rf in res_files:
            try:
                items = _read_json_gz(rf)
                if not isinstance(items, list):
                    raise ValueError(f"分片内容不是列表: {type(items).__name__}")
            except Exception as e:
                corrupt_shards += 1
                print(f"[!] 读取分片失败 {rf}: {e}")
                continue
            for r in items:
                if not isinstance(r, dict):
                    continue
                _normalize_node_fields(r)
                uri = r.get("raw") or ""
                sid = _safe_int_field(r.get("src_id"), -1)
                if 0 <= sid < len(src_list):
                    RAW_SOURCE_MAP.setdefault(uri, src_list[sid])
                if r.get("is_airport"):
                    AIRPORT_RAW_URIS.add(uri)
                    ob = r.get("outbound")
                    if isinstance(ob, dict):
                        AIRPORT_KEYS.add(((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(ob, r.get("proto", ""))))
                if r.get("is_res_hint"):
                    RES_HINT_RAWS.add(uri)
                if not r.get("alive") or r.get("is_stalled"):
                    continue
                test_results.append(r)
        valid_shards = len(res_files) - corrupt_shards
        partial_shards = partial_shards or corrupt_shards > 0
        _funnel_update({
            "shards_merged": valid_shards,
            "corrupt_shards": corrupt_shards,
        })
        if corrupt_shards and expected_shards > 0 and valid_shards < max(1, math.ceil(expected_shards * MIN_SHARD_SUCCESS_RATIO)):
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
                src_ids = dedup_extra_src.get(ks) or []
                for idx, eu in enumerate(extra_uris):
                    clone = dict(r)
                    clone["raw"] = eu
                    _normalize_node_fields(clone)
                    expanded.append(clone)
                    # R4-14: 回填 URI 也登记来源, 使 source_yield 与单机口径一致
                    esid = src_ids[idx] if idx < len(src_ids) else -1
                    if isinstance(esid, int) and 0 <= esid < len(src_list):
                        RAW_SOURCE_MAP.setdefault(eu, src_list[esid])
                    backfilled += 1
            if backfilled:
                print(f"[+] 重复节点回填: +{backfilled} (精确指纹继承)")
            test_results = expanded

        if not test_results:
            _write_run_status("aborted_all_failed", "全部节点测活失败")
            raise RuntimeError("全部节点测活失败 — 保留上次 output")

        merge_budget_sec = MERGE_JOB_BUDGET_SEC
        if TOTAL_TIME_BUDGET_SEC > 0 and (merge_budget_sec <= 0 or TOTAL_TIME_BUDGET_SEC < merge_budget_sec):
            merge_budget_sec = TOTAL_TIME_BUDGET_SEC
        merge_deadline_ts = _budget_deadline(max(1, merge_budget_sec - MERGE_POST_RESERVE_SEC), t_start) if merge_budget_sec > 0 else None  # A1: 不超过 merge job 超时并预留后处理
        test_results = chain_retest(test_results, deadline_ts=merge_deadline_ts)
        prev_export_count = load_previous_export_count(OUTPUT_DIR)
        prev_policy = load_filter_policy(OUTPUT_DIR)
        policy_changed = prev_policy.get("policy_version") != FILTER_POLICY_VERSION
        sh_extra_nodes = []
        unique_nodes, residential, non_residential = classify_and_export(
            test_results, deadline_ts=merge_deadline_ts, sh_extra_out=sh_extra_nodes
        )
        if not unique_nodes:
            _write_run_status("aborted_no_alive", "分类后无存活节点")
            raise RuntimeError("分类后无存活节点 — 保留上次 output")
        if policy_changed:
            print(f"[*] 筛选策略版本变更 ({prev_policy.get('policy_version') or 'legacy'} → {FILTER_POLICY_VERSION})，缩水守卫阈值放宽至 {int(MIN_SHRINK_RATIO * 50)}% ({prev_export_count} → {len(unique_nodes)})")
        shrink_ratio = round(len(unique_nodes) / prev_export_count, 3) if prev_export_count > 0 else 1.0
        _funnel_update({
            "shrink_ratio": shrink_ratio,
            "partial_shards": partial_shards,
        })
        shrink_hit, shrink_msg = check_shrink_guard(len(unique_nodes), prev_export_count, policy_changed=policy_changed)
        if shrink_hit:
            _write_run_status("aborted_shrink_guard", shrink_msg, len(unique_nodes), len(residential))
            raise RuntimeError(f"反雪崩保护触发: {shrink_msg}")
        probe_nodes_cn_delay(unique_nodes, deadline_ts=merge_deadline_ts)
        total, res, airport_cnt = export_all(unique_nodes, residential, non_residential, sh_extra_nodes=sh_extra_nodes)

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
                    tg_fresh_stats[fld] += _safe_int_field(s_row.get(fld), 0)

        verify_errs = verify_output_artifacts(OUTPUT_DIR)
        if verify_errs:
            _write_run_status("aborted_verify_failed", "; ".join(verify_errs[:3]), total, res)
            raise RuntimeError(f"产物一致性门禁失败 ({len(verify_errs)} 项): {verify_errs[:3]}")
        print("[+] 产物一致性门禁通过 ✅")
        save_filter_policy(OUTPUT_DIR, exported_count=len(unique_nodes))
        _funnel_set("res_state_pool_size", update_residential_state(RESIDENTIAL_STATE_PATH, residential))
        try:
            update_readme(total, res, airport_cnt)
        except Exception as e:
            _write_run_status("failed", f"update_readme: {type(e).__name__}: {str(e)[:120]}", total, res)
            raise

        elapsed = time.time() - t_start
        by_type, by_proto, by_country = {}, {}, {}
        for n in unique_nodes:
            by_type[n["net_type"]] = by_type.get(n["net_type"], 0) + 1
            by_proto[n["proto"]] = by_proto.get(n["proto"], 0) + 1
            by_country[n.get("country") or "OTHER"] = by_country.get(n.get("country") or "OTHER", 0) + 1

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
            "fail_reasons": FUNNEL_STATS.get("fail_reasons", _fail_reason_snapshot()),
            "tg_fresh_stats": tg_fresh_stats,
            "source_yield": source_yield[:40],
        }
        try:
            _write_atomic_json(os.path.join(OUTPUT_DIR, "e2e_test_report.json"), report)
        except Exception as e:
            _write_run_status("failed", f"写入 e2e_test_report.json 失败: {type(e).__name__}: {str(e)[:120]}", total, res)
            raise
        if not _write_run_status("ok", "", total, res):
            raise RuntimeError("写入 merge 终态状态失败")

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


    except Exception as e:
        if status_state["last"] in (None, "running"):
            _write_run_status("failed", f"{type(e).__name__}: {str(e)[:160]}")
        raise

if __name__ == "__main__":
    if any(a == "--verify-output" or a.startswith("--verify-output=") for a in sys.argv):
        v_dir = OUTPUT_DIR
        for a in sys.argv[1:]:
            if a.startswith("--verify-output="):
                v_dir = a.split("=", 1)[1] or OUTPUT_DIR
                break
        v_errs = verify_output_artifacts(v_dir)
        if v_errs:
            for e in v_errs:
                print(f"[!] {e}")
            sys.exit(1)
        print("[+] output 产物一致性校验通过 ✅")
        sys.exit(0)
    if any(a == "--stage" or a.startswith("--stage=") for a in sys.argv):
        import argparse as _ap
        p = _ap.ArgumentParser()
        p.add_argument("--stage", required=True, choices=["prepare", "probe", "merge"])
        p.add_argument("--shards", type=int, default=DEFAULT_SHARD_COUNT)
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
