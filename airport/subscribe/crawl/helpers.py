# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import string
import threading
import time
import zlib
import urllib
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPResponse

import airport
import utils
from config.models import StorageItem
from crawl.channels.page import PageChannel
from crawl.models import ChannelResult, CrawlContext
from logger import logger
from origin import Origin
from push import PushTo

SEPARATOR = "-"


_REJECT_CONTENT_TYPE_PREFIXES = (
    "video/",
    "audio/",
    "image/",
    "font/",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/zip",
    "application/x-zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-rar",
    "application/pdf",
    "application/x-msdownload",
    "application/vnd.",
)

_REJECT_DISPOSITION_EXT = (
    ".zip",
    ".iso",
    ".exe",
    ".mp4",
    ".mkv",
    ".avi",
    ".tar",
    ".tgz",
    ".gz",
    ".7z",
    ".rar",
    ".bin",
    ".img",
    ".dmg",
    ".apk",
    ".msi",
    ".pdf",
    ".torrent",
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".woff",
    ".woff2",
    ".ico",
)

_VALIDATE_UNIDENTIFIED_BYTES = 64 * 1024
_VALIDATE_CHUNK_SIZE = 8 * 1024
_VALIDATE_SNIFF_DEADLINE = 8
_VALIDATE_DEADLINE = 12
_VALIDATE_CONNECT_TIMEOUT = 10


def merge_results(results: list[ChannelResult | None]) -> ChannelResult:
    merged = ChannelResult()
    for item in results or []:
        merged.merge(item)
    return merged


def fetch_jobs(jobs: list[PageChannel] | None, ctx: CrawlContext) -> ChannelResult:
    if not isinstance(ctx, CrawlContext):
        return ChannelResult()
    if isinstance(jobs, PageChannel):
        jobs = [jobs]
    elif not isinstance(jobs, (list, tuple)):
        jobs = []
    jobs = [job for job in (jobs or []) if isinstance(job, PageChannel)]
    if not jobs:
        return ChannelResult()
    if len(jobs) == 1:
        return jobs[0].fetch(ctx)
    results = utils.multi_thread_run(
        func=_fetch_job,
        tasks=[[job, ctx] for job in jobs],
        num_threads=ctx.num_threads,
        show_progress=ctx.display,
    )
    return merge_results(results)


def _fetch_job(job: PageChannel, ctx: CrawlContext) -> ChannelResult:
    if not isinstance(job, PageChannel) or not isinstance(ctx, CrawlContext):
        return ChannelResult()
    return job.fetch(ctx)


def is_reachable(url: str, timeout: float = 5, retry: int = 2) -> bool:
    url = utils.trim(url)
    if not url:
        return False
    timeout = max(1.0, float(timeout))
    retry = max(1, int(retry))
    headers = utils.DEFAULT_HTTP_HEADERS
    for attempt in range(retry):
        try:
            request = urllib.request.Request(url=url, headers=headers)
            response = utils.safe_urlopen(request, timeout=timeout, context=utils.CTX)
            try:
                response.close()
            except Exception:
                pass
            return True
        except urllib.error.HTTPError:
            return False
        except (urllib.error.URLError, socket.timeout, TimeoutError, ssl.SSLError, ConnectionError, OSError):
            if attempt + 1 >= retry:
                return False
        except Exception:
            return False
    return False


def load_records(pushtool: PushTo | None, item: StorageItem | None) -> dict[str, object]:
    if not isinstance(pushtool, PushTo) or not isinstance(item, StorageItem) or not pushtool.validate(item=item):
        return {}
    try:
        url = pushtool.raw_url(item=item) or ""
        content = ""
        if not url.startswith(utils.FILEPATH_PROTOCAL):
            content = utils.http_get(url=url)
        else:
            file = url[len(utils.FILEPATH_PROTOCAL) :]
            if os.path.exists(file) and os.path.isfile(file):
                with open(file, "r", encoding="utf8") as reader:
                    content = reader.read()
        if utils.isblank(content):
            return {}
        data = json.loads(content)
        return data if isinstance(data, dict) else {}
    except Exception:
        logger.error("[CrawlError] load old subscriptions from remote error")
        return {}


def save_records(pushtool: PushTo | None, item: StorageItem | None, records: dict[str, object] | None) -> bool:
    if (
        not isinstance(pushtool, PushTo)
        or not isinstance(item, StorageItem)
        or not records
        or not pushtool.validate(item=item)
    ):
        return False
    try:
        return pushtool.push_to(content=json.dumps(records), item=item, group="crawl")
    except Exception:
        logger.error("[CrawlError] save subscriptions failed")
        return False


def remark(source: dict[str, object], defeat: int = 0, discovered: bool = True) -> None:
    if not source or type(source) != dict or type(defeat) != int or defeat < 0 or type(discovered) != bool:
        return

    source["defeat"] = defeat
    source["discovered"] = discovered
    if utils.isblank(source.get("origin", "")):
        source["origin"] = Origin.TEMPORARY.name


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _resolve_host_bounded(host: str, port: int, timeout: float = 5.0) -> list[str] | None:
    result: list[str] = []
    error: list[BaseException] = []

    def worker() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            result.extend(str(info[4][0]) for info in infos)
        except BaseException as exc:
            error.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive() or error or not result:
        return None
    return result


def _fallback_check_url_safety(url: str) -> tuple[bool, str]:
    try:
        import urlvalidator

        if not urlvalidator.isurl(url):
            return False, "unsafe"
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or parsed.username or parsed.password:
            return False, "unsafe"
        host = (parsed.hostname or "").strip().lower().strip(".")
        if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
            return False, "unsafe"
        try:
            port = parsed.port
        except ValueError:
            return False, "unsafe"
        if port is None:
            port = 443 if parsed.scheme.lower() == "https" else 80
        if not 1 <= port <= 65535:
            return False, "unsafe"
        safe_ports = getattr(urlvalidator, "SAFE_PORTS", None)
        if safe_ports is not None and port not in safe_ports:
            return False, "unsafe"
        try:
            ip = ipaddress.ip_address(host)
            return (True, "ok") if _is_public_ip(ip) else (False, "unsafe")
        except ValueError:
            pass
        addresses = _resolve_host_bounded(host, port)
        if addresses is None:
            return False, "dns_error"
        for address in addresses:
            try:
                if not _is_public_ip(ipaddress.ip_address(address)):
                    return False, "unsafe"
            except ValueError:
                return False, "unsafe"
        return True, "ok"
    except Exception:
        return False, "unsafe"


def _check_url_safety(url: str) -> tuple[bool, str]:
    try:
        import urlvalidator

        fn = getattr(urlvalidator, "check_url_safety", None)
        if callable(fn):
            allowed, reason = fn(url)
            return bool(allowed), str(reason)
    except Exception:
        pass
    return _fallback_check_url_safety(url)


def _is_dns_resolution_failure(url: str) -> bool:
    return _check_url_safety(url)[1] == "dns_error"


def check_status(
    url: str,
    retry: int = 2,
    remain: float = 0,
    spare_time: float = 0,
    tolerance: float = 0,
    connectable: bool = False,
) -> tuple[bool, bool]:
    """
    url: subscription link
    retry: number of retries
    remain: minimum remaining traffic flow
    spare_time: minimum remaining time
    tolerance: waiting time after expiration
    connectable: fallback expired flag for transient failures (default False)

    Returns:
        tuple[bool, bool]: (available, expired)
        - First bool: whether the subscription is available
        - Second bool: whether the subscription has expired
    """
    if not url or retry <= 0:
        return False, connectable

    if utils.is_suspicious_url(url):
        logger.debug(f"[Validate] skip suspicious url: {utils.mask(url)}")
        return False, True

    allowed, reason = _check_url_safety(url)
    if not allowed:
        if reason == "dns_error":
            logger.debug(f"[Validate] transient dns failure: {utils.mask(url)}")
            if retry > 1:
                time.sleep(0.5)
                return check_status(
                    url=url,
                    retry=retry - 1,
                    remain=remain,
                    spare_time=spare_time,
                    tolerance=tolerance,
                    connectable=connectable,
                )
            return False, connectable
        logger.debug(f"[Validate] skip non-public url: {utils.mask(url)}")
        return False, True

    deadline = time.monotonic() + _VALIDATE_DEADLINE
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False, connectable

    response = None
    try:
        headers = {"User-Agent": f"{utils.USER_AGENT}; Clash.Meta; Mihomo; Shadowrocket;"}
        request = urllib.request.Request(url=url, headers=headers)
        timeout = max(1.0, min(_VALIDATE_CONNECT_TIMEOUT, remaining))
        response = utils.safe_urlopen(request, timeout=timeout, context=utils.CTX)
        if response.getcode() != 200:
            return False, connectable

        if _should_reject_response(response):
            logger.debug(f"[Validate] reject by header: {utils.mask(url)}")
            return False, True

        subscription = response.getheader("subscription-userinfo")
        content_encoding = response.getheader("Content-Encoding") or ""
        raw = _read_subscription_body(response, deadline=deadline, content_encoding=content_encoding)
        if raw is None:
            return False, True

        content = raw.decode("utf-8", errors="ignore")

        if len(content) < 32:
            return False, False

        if _looks_like_subscription(raw) == "yes":
            return is_expired(header=subscription, remain=remain, spare_time=spare_time, tolerance=tolerance)

        lines = [line for line in content.splitlines() if line.strip()]
        if lines and all(airport.AirPort.check_protocol(line) for line in lines):
            return True, False
        return False, True
    except urllib.error.HTTPError as e:
        try:
            message = str(e.read(4096), encoding="utf8")
        except Exception:
            message = ""

        expired = e.code == 404 or "token is error" in message.lower()
        if not expired and e.code in (403, 408, 429, 500, 502, 503, 504) and retry > 1:
            time.sleep(0.3)
            return check_status(
                url=url,
                retry=retry - 1,
                remain=remain,
                spare_time=spare_time,
                tolerance=tolerance,
                connectable=connectable,
            )

        return False, expired
    except (socket.timeout, TimeoutError, ssl.SSLError, ConnectionError, OSError):
        return check_status(
            url=url,
            retry=retry - 1,
            remain=remain,
            spare_time=spare_time,
            tolerance=tolerance,
            connectable=connectable,
        )
    except Exception as e:
        logger.debug(f"[Validate] unexpected error for {utils.mask(url)}: {e}")
        return False, connectable
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def _parse_userinfo_number(raw: str) -> float | None:
    text = utils.trim(raw)
    if not text or not re.fullmatch(r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?", text):
        return None
    val = float(text)
    if not math.isfinite(val):
        return None
    return val


def is_expired(header: str, remain: float = 0, spare_time: float = 0, tolerance: float = 0) -> tuple[bool, bool]:
    if utils.isblank(header):
        return True, False

    remain, spare_time, tolerance = (
        max(0, remain),
        max(spare_time, 0),
        max(tolerance, 0),
    )
    try:
        infos = header.split(";")
        upload, download, total, expire = 0.0, 0.0, 0.0, None
        for info in infos:
            words = info.split("=", maxsplit=1)
            if len(words) <= 1:
                continue

            key = words[0].strip().lower()
            val_raw = words[1]
            if key in ("upload", "download", "total"):
                parsed = _parse_userinfo_number(val_raw)
                if parsed is None:
                    return True, False
                if key == "upload":
                    upload = parsed
                elif key == "download":
                    download = parsed
                else:
                    total = parsed
            elif key == "expire":
                if utils.isblank(val_raw):
                    expire = None
                else:
                    parsed = _parse_userinfo_number(val_raw)
                    if parsed is None:
                        return True, False
                    expire = parsed

        # total <= 0 表示不限流量, expire <= 0 表示永不过期
        has_traffic_limit = total > 0
        traffic_ok = (not has_traffic_limit) or (total - (upload + download) > remain * pow(1024, 3))
        has_expiry = expire is not None and expire > 0
        time_ok = (not has_expiry) or (expire - time.time() > spare_time * 3600)
        flag = traffic_ok and time_ok
        expired = False if flag else (has_expiry and (expire + tolerance * 3600) <= time.time())
        return flag, expired
    except Exception:
        return True, False


def _should_reject_response(response: HTTPResponse | None) -> bool:
    """响应头检查 - 明显不是订阅"""
    if response is None:
        return False
    ctype = (response.getheader("Content-Type") or "").split(";")[0].strip().lower()
    if ctype:
        for prefix in _REJECT_CONTENT_TYPE_PREFIXES:
            if ctype.startswith(prefix):
                return True

    disposition = response.getheader("Content-Disposition") or ""
    if disposition:
        m = re.search(r"filename\*?=(?:UTF-8''|\"|')?([^\";]+)", disposition, re.I)
        if m:
            name = urllib.parse.unquote(m.group(1).strip().strip("\"'")).lower()
            if name.endswith(_REJECT_DISPOSITION_EXT):
                return True

    return False


def _read_subscription_body(
    response: HTTPResponse | None,
    deadline: float | None = None,
    content_encoding: str = "",
) -> bytes | None:
    """Sniff a subscription from the response body and stop as soon as it is confirmed"""
    if response is None:
        return None
    start = time.monotonic()
    buf = bytearray()
    limit = _VALIDATE_UNIDENTIFIED_BYTES
    verdict = "maybe"
    encoding = (content_encoding or "").lower()
    decompressor = None
    if "gzip" in encoding:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif "deflate" in encoding:
        decompressor = zlib.decompressobj()

    while len(buf) < limit:
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            try:
                response.close()
            except Exception:
                pass
            return b""
        if verdict != "yes" and (now - start) > _VALIDATE_SNIFF_DEADLINE:
            try:
                response.close()
            except Exception:
                pass
            return b""

        to_read = min(_VALIDATE_CHUNK_SIZE, limit - len(buf))
        try:
            chunk = response.read(to_read)
        except (socket.timeout, TimeoutError, OSError):
            try:
                response.close()
            except Exception:
                pass
            return b""

        if not chunk:
            break

        if decompressor is None and len(buf) == 0 and chunk[:2] == b"\x1f\x8b":
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        if decompressor is not None:
            try:
                remaining = max(0, limit - len(buf))
                chunk = decompressor.decompress(chunk, remaining)
                while decompressor.unconsumed_tail and len(chunk) < remaining:
                    more = decompressor.decompress(decompressor.unconsumed_tail, remaining - len(chunk))
                    if not more:
                        break
                    chunk += more
            except Exception:
                try:
                    response.close()
                except Exception:
                    pass
                return None
            if not chunk:
                continue

        buf.extend(chunk[: limit - len(buf)])

        if verdict != "yes":
            verdict = _looks_like_subscription(bytes(buf))
            if verdict == "no":
                try:
                    response.close()
                except Exception:
                    pass
                return None
            if verdict == "yes":
                try:
                    response.close()
                except Exception:
                    pass
                return bytes(buf)

    if verdict != "yes" and len(buf) >= _VALIDATE_UNIDENTIFIED_BYTES:
        try:
            extra = response.read(1)
        except Exception:
            extra = b""
        if extra:
            try:
                response.close()
            except Exception:
                pass
            return None

    return bytes(buf)


def _looks_like_subscription(data: bytes) -> str:
    """内容嗅探 - 返回 'yes' / 'no' / 'maybe'"""
    if not data:
        return "maybe"

    sample = data[:8192]
    if b"\x00" in sample:
        return "no"

    text = sample.decode("utf-8", errors="ignore")

    sample_text = text.lstrip("﻿ \t\r\n")
    if not sample_text:
        return "maybe"

    head = sample_text[:64].lower()
    if head.startswith(("<!doctype", "<html", "<?xml", "<head", "<body")):
        return "no"

    # Clash YAML
    if re.search(
        r"^(proxies|proxy-groups|port|mixed-port|socks-port|redir-port|tproxy-port|allow-lan|mode|dns|rules)\s*:",
        sample_text,
        re.M | re.I,
    ):
        return "yes"

    # Surge / Loon / Quantumult
    if re.search(r"^\[(?:Proxy|Proxy Group|Rule|General|Replica)\]", sample_text, re.M | re.I):
        return "yes"
    if "MANAGED-CONFIG" in sample_text[:500].upper() or sample_text.lstrip().startswith("#!"):
        return "yes"

    # sing-box JSON
    stripped = sample_text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        if re.search(r'"(outbounds|inbounds|proxies|server|protocol|dns)"', sample_text):
            return "yes"
        return "maybe"

    # 协议链接，机场订阅常见
    if re.search(r"(?im)^(vmess|trojan|ss|ssr|vless|hysteria2?|hy2|tuic|snell|anytls|socks5)://", sample_text):
        return "yes"

    # base64，允许换行与 URL-safe 字母表，解码后必须是订阅内容
    compact = re.sub(r"\s+", "", sample_text[:4096])
    if len(compact) >= 32 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        normalized = compact.replace("-", "+").replace("_", "/")
        normalized += "=" * (-len(normalized) % 4)
        try:
            decoded = base64.b64decode(normalized, validate=False).decode("utf-8", errors="ignore").lstrip()
        except Exception:
            decoded = ""
        if decoded and (
            re.search(r"(?im)^(vmess|trojan|ss|ssr|vless|hysteria2?|hy2|tuic|snell|anytls|socks5)://", decoded)
            or re.search(
                r"^(proxies|proxy-groups|port|mixed-port|socks-port|redir-port|tproxy-port|allow-lan|mode|dns|rules)\s*:",
                decoded,
                re.M | re.I,
            )
            or re.search(r"^\[(?:Proxy|Proxy Group|Rule|General|Replica)\]", decoded, re.M | re.I)
            or "MANAGED-CONFIG" in decoded[:500].upper()
            or decoded.startswith("#!")
            or (decoded.startswith("{") and re.search(r'"(outbounds|inbounds|proxies|server|protocol|dns)"', decoded))
        ):
            return "yes"

    # 纯注释开头，机场订阅常见前言
    lines = [ln.strip() for ln in sample_text.splitlines() if ln.strip()]
    if lines and all(ln.startswith("#") or ln.startswith("//") for ln in lines):
        return "maybe"

    return "maybe"


def is_available(url: str, retry: int = 2, remain: float = 0, spare_time: float = 0) -> bool:
    available, _ = check_status(url=url, retry=retry, remain=remain, spare_time=spare_time)
    return available


def naming_task(url: str) -> str:
    prefix = utils.extract_domain(url=url).replace(".", "") + SEPARATOR
    return prefix + "".join(random.sample(string.digits + string.ascii_lowercase, random.randint(3, 5)))
