#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VPN Gate OpenVPN 数据源抓取、安全消毒解析与跨轮养池状态管理。

融合特性:
  - 抓取容错 (来自 krisxu23/gate): 官方 API + GitHub 镜像双路回退
  - 安全消毒 (来自 erick-hj010/vpngate-auto-sub): 仅白名单提取 OpenVPN 字段，
    彻底剥离 up/down/script-security 等可执行指令，并精确匹配 data-ciphers
  - 质量过滤: 剔除 public-vpn-* 共享大学中继，结合跨轮 alive_count 养池排序
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse

import requests

VPNGATE_API_URLS = (
    "https://www.vpngate.net/api/iphone/",
)
VPNGATE_MIRROR_URL = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)

DEFAULT_TARGET_COUNTRIES = ("JP", "KR", "TW", "HK", "SG", "US", "GB", "DE", "TH", "CA")
DEFAULT_MAX_CANDIDATES = 120

_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_STATE_LOCK = threading.Lock()
_REGISTRY_LOCK = threading.Lock()
_VPNGATE_REGISTRY: dict[str, dict] = {}
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, bool]] = {}
_DNS_CACHE_TTL = 300.0
MAX_VPNGATE_RESPONSE_BYTES = 8 * 1024 * 1024


def safe_token(val: str) -> bool:
    """仅允许安全标量字符进入 YAML，拒绝换行/引号/控制字符注入。"""
    return bool(val) and bool(_TOKEN_RE.fullmatch(str(val)))


def _resolve_public_host(host: str, timeout: float = 3.0, deadline: float | None = None) -> bool:
    h = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return False
    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        ent = _DNS_CACHE.get(h)
        if ent and ent[0] > now:
            return ent[1]
    if deadline is not None:
        remaining = deadline - time.time()
        if remaining <= 0:
            return False
        timeout = min(float(timeout), remaining)
    if timeout <= 0:
        return False
    result = {"ok": False, "done": False}

    def _run():
        try:
            infos = socket.getaddrinfo(h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            ok = bool(infos)
            for info in infos:
                addr = str(info[4][0]).split("%", 1)[0]
                try:
                    ip_obj = ipaddress.ip_address(addr)
                except ValueError:
                    ok = False
                    break
                if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                    ip_obj = ip_obj.ipv4_mapped
                if not (bool(ip_obj.is_global) and not (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_reserved
                    or ip_obj.is_unspecified
                )):
                    ok = False
                    break
            result["ok"] = ok
        except Exception:
            result["ok"] = False
        finally:
            result["done"] = True

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        with _DNS_CACHE_LOCK:
            _DNS_CACHE[h] = (now + min(_DNS_CACHE_TTL, 30.0), False)
        return False
    ok = bool(result["done"] and result["ok"])
    with _DNS_CACHE_LOCK:
        _DNS_CACHE[h] = (now + _DNS_CACHE_TTL, ok)
        if len(_DNS_CACHE) > 1024:
            for k in [k for k, v in _DNS_CACHE.items() if v[0] <= now]:
                _DNS_CACHE.pop(k, None)
            while len(_DNS_CACHE) > 1024:
                _DNS_CACHE.pop(next(iter(_DNS_CACHE)))
    return ok


def _is_public_server(server: str) -> bool:
    """只接受公网 IP 字面量，拒绝私有/回环/链路本地/未指定/多播/保留地址与所有域名。"""
    host = str(server or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(
        (".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan")
    ):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_global) and not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def parse_ovpn_safe(b64_text: str) -> dict | None:
    """从 Base64 .ovpn 文本白名单提取连接字段与 PEM 证书块，丢弃其余一切指令。"""
    if not b64_text:
        return None
    try:
        cfg = base64.b64decode(b64_text, validate=False).decode("utf-8", errors="replace")
    except Exception:
        return None

    def _block(tag: str) -> str | None:
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
        if not m:
            return None
        body = m.group(1).strip()
        if "-----BEGIN " not in body or "-----END " not in body:
            return None
        return body

    server = ""
    port = 0
    for remote in re.finditer(r"^\s*remote\s+(\S+)\s+(\d{1,5})(?=\s|$)", cfg, re.M):
        cand_server = remote.group(1).strip()
        if cand_server.startswith("[") and cand_server.endswith("]"):
            cand_server = cand_server[1:-1]
        try:
            cand_port = int(remote.group(2))
        except (TypeError, ValueError, OverflowError):
            continue
        if (1 <= cand_port <= 65535) and safe_token(cand_server) and _is_public_server(cand_server):
            server, port = cand_server, cand_port
            break
    if not server:
        return None

    proto_m = re.search(r"^\s*proto\s+(\w+)", cfg, re.M)
    proto = proto_m.group(1).lower() if proto_m else "udp"
    if proto.startswith("tcp"):
        proto = "tcp"
    elif proto.startswith("udp"):
        proto = "udp"
    else:
        return None

    cipher_m = re.search(r"^\s*cipher\s+(\S+)", cfg, re.M)
    auth_m = re.search(r"^\s*auth\s+(\S+)", cfg, re.M)
    if cipher_m:
        cipher = cipher_m.group(1).strip()
    else:
        cipher = "AES-128-CBC"
        dc_m = re.search(r"^\s*data-ciphers\s+([^\r\n#;]+)", cfg, re.M)
        if dc_m:
            for tok in dc_m.group(1).strip().strip("'\"").split(":"):
                tok = tok.strip()
                if safe_token(tok):
                    cipher = tok
                    break
    auth = auth_m.group(1).strip().upper() if auth_m else "SHA1"
    if not safe_token(cipher) or not safe_token(auth):
        return None

    ca = _block("ca")
    if not ca:
        return None

    return {
        "server": server,
        "port": port,
        "proto": proto,
        "cipher": cipher,
        "auth": auth,
        "ca": ca,
        "cert": _block("cert"),
        "key": _block("key"),
    }


def _as_str(val) -> str:
    return val.strip() if isinstance(val, str) else ""


def _pick(row: dict, *keys):
    for k in keys:
        if k in row and row[k] is not None:
            v = row[k]
            if isinstance(v, str) and not v.strip():
                continue
            return v
    return None


def _pick_int(row: dict, *keys, default: int) -> int:
    for k in keys:
        if k not in row:
            continue
        v = row[k]
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        try:
            return int(v)
        except (TypeError, ValueError, OverflowError):
            continue
    return default


def _pick_str(row: dict, *keys) -> str:
    for k in keys:
        if k in row:
            v = row[k]
            if isinstance(v, str) and v.strip():
                return v.strip()
    return ""


def _parse_csv_rows(text: str) -> list[dict]:
    lines = []
    for ln in text.splitlines():
        ln = ln.lstrip("\ufeff").strip()
        if ln and not ln.startswith("*"):
            lines.append(ln)
    if not lines:
        return []
    if lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    try:
        cur_limit = csv.field_size_limit()
        target_limit = min(max(cur_limit, MAX_VPNGATE_RESPONSE_BYTES), 2**31 - 1)
        if target_limit > cur_limit:
            csv.field_size_limit(target_limit)
    except Exception:
        pass
    rows = []
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    while True:
        try:
            r = next(reader)
        except StopIteration:
            break
        except csv.Error:
            continue
        b64 = _as_str(r.get("OpenVPN_ConfigData_Base64"))
        ip = _as_str(r.get("IP"))
        if not b64 or not ip:
            continue
        rows.append({
            "host": _as_str(r.get("HostName")),
            "ip": ip,
            "score": _to_int(r.get("Score"), 0),
            "ping": _to_int(r.get("Ping"), 9999),
            "speed": _to_int(r.get("Speed"), 0),
            "country_short": _as_str(r.get("CountryShort")).upper(),
            "config_b64": b64,
        })
    return rows


def _parse_mirror_json(data) -> list[dict]:
    items = data if isinstance(data, list) else (data.get("data") if isinstance(data, dict) else [])
    rows = []
    for r in items or []:
        if not isinstance(r, dict):
            continue
        b64 = _pick_str(r, "OpenVPN_ConfigData_Base64", "config_b64")
        ip = _pick_str(r, "IP", "ip")
        if not b64 or not ip:
            continue
        rows.append({
            "host": _pick_str(r, "HostName", "host"),
            "ip": ip,
            "score": _pick_int(r, "Score", "score", default=0),
            "ping": _pick_int(r, "Ping", "ping", default=9999),
            "speed": _pick_int(r, "Speed", "speed", default=0),
            "country_short": _pick_str(r, "CountryShort", "country_short").upper(),
            "config_b64": b64,
        })
    return rows


def _to_int(val, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _set_response_socket_timeout(r, timeout: float) -> None:
    try:
        raw = getattr(r, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = getattr(conn, "sock", None) if conn is not None else None
        if sock is None:
            fp = getattr(raw, "_fp", None)
            inner = getattr(fp, "fp", None)
            raw_sock = getattr(inner, "raw", None)
            sock = getattr(raw_sock, "_sock", None)
        if sock is not None:
            sock.settimeout(max(0.001, float(timeout)))
    except Exception:
        pass


def _read_response_text_limited(r, max_bytes: int = MAX_VPNGATE_RESPONSE_BYTES,
                                deadline: float | None = None) -> str:
    headers = getattr(r, "headers", None) or {}
    cl = headers.get("Content-Length") if hasattr(headers, "get") else None
    if cl is not None:
        try:
            cl_int = int(str(cl).strip())
        except (TypeError, ValueError, OverflowError):
            cl_int = None
        if cl_int is not None and cl_int > max_bytes:
            raise ValueError("VPN Gate response too large")
    iter_content = getattr(r, "iter_content", None)
    if callable(iter_content):
        if deadline is not None:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError("VPN Gate response deadline exceeded")
            _set_response_socket_timeout(r, remaining)
        buf = bytearray()
        for chunk in iter_content(chunk_size=65536):
            if deadline is not None:
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise TimeoutError("VPN Gate response deadline exceeded")
                _set_response_socket_timeout(r, remaining)
            if not chunk:
                continue
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError("VPN Gate response too large")
        return bytes(buf).decode("utf-8", errors="replace")
    text = getattr(r, "text", "")
    if not isinstance(text, str):
        text = str(text or "")
    if len(text.encode("utf-8", errors="ignore")) > max_bytes:
        raise ValueError("VPN Gate response too large")
    return text


def _read_response_json_limited(r, max_bytes: int = MAX_VPNGATE_RESPONSE_BYTES,
                                deadline: float | None = None):
    if callable(getattr(r, "iter_content", None)):
        return json.loads(_read_response_text_limited(r, max_bytes, deadline=deadline))
    if deadline is not None and time.time() >= deadline:
        raise TimeoutError("VPN Gate response deadline exceeded")
    raw = getattr(r, "raw", None)
    read = getattr(raw, "read", None)
    if callable(read):
        data = read(max_bytes + 1)
        if isinstance(data, str):
            data = data.encode("utf-8")
        if len(data) > max_bytes:
            raise ValueError("VPN Gate response too large")
        return json.loads(bytes(data).decode("utf-8", errors="replace"))
    text = getattr(r, "text", "")
    if not isinstance(text, str):
        text = str(text or "")
    if len(text.encode("utf-8", errors="ignore")) > max_bytes:
        raise ValueError("VPN Gate response too large")
    return json.loads(text)


def fetch_vpngate_rows(session: requests.Session | None = None, timeout: int = 20,
                       deadline: float | None = None) -> tuple[list[dict], str]:
    """优先拉取 VPN Gate 官方 API，失败时回退 GitHub 镜像；deadline 为绝对截止时间戳。"""
    own_session = session is None
    sess = session or requests.Session()
    headers = {"User-Agent": "Mozilla/5.0"}

    def _req_timeout() -> float | None:
        if deadline is None:
            return float(timeout)
        rem = deadline - time.time()
        if rem <= 0.05:
            return None
        return max(0.05, min(float(timeout), rem))

    try:
        for url in VPNGATE_API_URLS:
            rt = _req_timeout()
            if rt is None:
                return [], "none"
            try:
                r = sess.get(url, headers=headers, timeout=rt, stream=True)
                try:
                    if r.status_code == 200:
                        text = _read_response_text_limited(r, deadline=deadline)
                        if "OpenVPN_ConfigData_Base64" in text:
                            rows = _parse_csv_rows(text)
                            if rows:
                                return rows, url
                finally:
                    close = getattr(r, "close", None)
                    if callable(close):
                        close()
            except Exception as e:
                print(f"[!] VPN Gate API 请求失败 ({url}): {type(e).__name__}")
                continue

        rt = _req_timeout()
        if rt is None:
            return [], "none"
        try:
            r = sess.get(VPNGATE_MIRROR_URL, headers=headers, timeout=rt, stream=True)
            try:
                if r.status_code == 200:
                    rows = _parse_mirror_json(_read_response_json_limited(r, deadline=deadline))
                    if rows:
                        return rows, VPNGATE_MIRROR_URL
            finally:
                close = getattr(r, "close", None)
                if callable(close):
                    close()
        except Exception as e:
            print(f"[!] VPN Gate 镜像回退失败 ({VPNGATE_MIRROR_URL}): {type(e).__name__}")
        return [], "none"
    finally:
        if own_session:
            try:
                sess.close()
            except Exception:
                pass


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def load_vpngate_state(state_path: str) -> dict:
    with _STATE_LOCK:
        if not os.path.isfile(state_path):
            return {}
        try:
            with open(state_path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}
        cleaned = {}
        for k, v in data.items():
            if isinstance(k, str) and isinstance(v, dict):
                cleaned[k] = {
                    "alive_count": _safe_int(v.get("alive_count", 0)),
                    "last_seen": _safe_int(v.get("last_seen", 0)),
                }
        return cleaned


def update_vpngate_state(state_path: str, alive_keys: list[str], ttl_days: int = 14) -> None:
    """跨轮养池: 累加存活次数并清理长期失活记录。"""
    now = int(time.time())
    cutoff = now - ttl_days * 86400
    with _STATE_LOCK:
        state = {}
        if os.path.isfile(state_path):
            try:
                with open(state_path, "r", encoding="utf-8-sig") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    state = raw
            except Exception:
                state = {}

        # 淘汰过期条目
        cleaned = {
            k: v for k, v in state.items()
            if isinstance(v, dict) and _safe_int(v.get("last_seen", 0)) >= cutoff
        }
        alive_set = set(alive_keys)
        # 本轮未存活的旧条目逐轮衰减 (0 存活时同样推进), 防止历史高分节点长期霸榜
        for k in list(cleaned.keys()):
            if k in alive_set:
                continue
            ent = cleaned[k]
            if isinstance(ent, dict):
                ent["alive_count"] = max(0, _safe_int(ent.get("alive_count", 0)) - 1)
        for k in alive_set:
            prev = cleaned.get(k) or {}
            cleaned[k] = {
                "alive_count": _safe_int(prev.get("alive_count", 0)) + 1,
                "last_seen": now,
            }

        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        tmp = f"{state_path}.tmp.{os.getpid()}"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cleaned, f, ensure_ascii=False, indent=2)
            os.replace(tmp, state_path)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            raise


def make_vpngate_uri(ovpn: dict, country_hint: str = "") -> str:
    """生成稳定唯一 URI 并注册解析后的安全 OpenVPN outbound。"""
    digest_src = "\x00".join(str(ovpn.get(k) or "") for k in ("server", "port", "proto", "cipher", "auth", "ca", "cert", "key"))
    digest = hashlib.sha1(digest_src.encode("utf-8")).hexdigest()[:12]
    server = str(ovpn["server"])
    server_uri = f"[{server}]" if ":" in server and not server.startswith("[") else server
    uri = (
        f"vpngate://{server_uri}:{ovpn['port']}"
        f"?proto={ovpn['proto']}&cc={urllib.parse.quote(country_hint)}&id={digest}"
    )
    outbound = {
        "type": "openvpn",
        "tag": "node",
        "server": ovpn["server"],
        "server_port": int(ovpn["port"]),
        "proto": ovpn["proto"],
        "cipher": ovpn.get("cipher") or "",
        "auth": ovpn.get("auth") or "",
        "ca": ovpn.get("ca") or "",
        "cert": ovpn.get("cert"),
        "key": ovpn.get("key"),
        "country_hint": country_hint,
    }
    with _REGISTRY_LOCK:
        _VPNGATE_REGISTRY[uri] = outbound
        if len(_VPNGATE_REGISTRY) > 5000:
            for old_k in list(_VPNGATE_REGISTRY.keys())[:len(_VPNGATE_REGISTRY) - 4000]:
                _VPNGATE_REGISTRY.pop(old_k, None)
    return uri


def parse_vpngate_uri(uri: str) -> dict | None:
    """从内存注册表还原 OpenVPN outbound 字典。"""
    if not uri or not uri.startswith("vpngate://"):
        return None
    with _REGISTRY_LOCK:
        ob = _VPNGATE_REGISTRY.get(uri)
        return dict(ob) if ob else None


def fetch_vpngate_uris(
    session: requests.Session | None = None,
    state_path: str | None = None,
    target_countries: tuple[str, ...] = DEFAULT_TARGET_COUNTRIES,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
    timeout: int = 20,
    deadline: float | None = None,
) -> tuple[list[str], str]:
    """拉取并筛选 VPN Gate 非共享志愿节点，返回 (vpngate:// URI 列表, 数据源 URL)。"""
    rows, source_url = fetch_vpngate_rows(session=session, timeout=timeout, deadline=deadline)
    if not rows:
        return [], source_url

    state = load_vpngate_state(state_path) if state_path else {}
    country_rank = {cc: idx for idx, cc in enumerate(target_countries)}

    parsed_items = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        host = str(row.get("host") or "").lower()
        # 跳过筑波大学高风控共享中继段
        if host.startswith("public-vpn"):
            continue
        cc = str(row.get("country_short") or "").upper()
        if target_countries and cc not in country_rank:
            continue
        try:
            ovpn = parse_ovpn_safe(row.get("config_b64", ""))
        except Exception:
            ovpn = None
        if not ovpn:
            continue
        dedup_k = (ovpn["server"], ovpn["port"], ovpn["proto"])
        if dedup_k in seen:
            continue
        seen.add(dedup_k)

        state_key = f"{ovpn['server']}:{ovpn['port']}:{ovpn['proto']}"
        st_ent = state.get(state_key)
        alive_count = _safe_int(st_ent.get("alive_count", 0)) if isinstance(st_ent, dict) else 0
        ping_val = row.get("ping")
        ping_val = 9999 if ping_val is None else _to_int(ping_val, 9999)
        parsed_items.append((
            -alive_count,
            country_rank.get(cc, 999),
            -_to_int(row.get("score"), 0),
            ping_val,
            ovpn,
            cc,
        ))

    parsed_items.sort(key=lambda x: x[:4])
    uris = [make_vpngate_uri(item[4], country_hint=item[5]) for item in parsed_items[:max_candidates]]
    return uris, source_url
