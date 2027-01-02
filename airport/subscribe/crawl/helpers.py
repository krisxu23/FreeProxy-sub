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
from http.client import HTTPException, HTTPResponse

import airport
import utils
from config.models import StorageItem
from crawl.channels.page import PageChannel
from crawl.models import ChannelResult, CrawlContext
from logger import logger
from origin import Origin
from push import PushTo

SEPARATOR = "-"

_HTML_TAG_RE = re.compile(
    r"(?is)<!--|<(?:!doctype|html|head|body|div|meta|script|title|link|style|span|p|a|h[1-6]|table|form|input|button)\b"
)
_SUBSCRIPTION_URL_RE = re.compile(
    r"(?i)(?:/api/v1/client/subscribe|/subscribe(?:[/?#]|$)|/sub\?(?:[^\s]*&)?target=|/sub(?:[/?#]|$)|/link/[a-z0-9]+|/s/[a-z0-9]{16,}|\.ya?ml(?:[?#]|$)|\.gz(?:[?#]|$)|[?&]token=)"
)
_STRONG_PROTOCOL_RE = re.compile(
    r"^(?:vmess|trojan|ss|ssr|vless|hysteria2?|hy2|tuic|snell|anytls|socks5|ssh)://\S{10,}", re.I
)
_STRICT_SUB_URL_RE = re.compile(
    r"(?i)(?:/api/v1/client/subscribe(?:[/?#]|$)|/subscribe(?:[/?#]|$)|/sub\?(?:[^\s]*&)?target=|/link/[a-z0-9]{4,}(?:[/?#]|$)|/s/[a-z0-9]{16,}(?:[/?#]|$))"
)
_PROXY_ENDPOINT_RE = re.compile(
    r"^(?:(?:https?|socks5h?|socks4a?|socks4)://)?(?:[^\s:/@]+(?::[^\s:/@]*)?@)?(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?):(\d{1,5})/?$"
)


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
_MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024


def _is_gzip_url(url: str) -> bool:
    if not url:
        return False
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    path = (parsed.path or "").lower()
    if not path.endswith(".gz") or "/__down" in path:
        return False
    host = (parsed.hostname or "").lower()
    return not any(
        token in host
        for token in ("speedtest", "librespeed", "fast.com", "cachefly.net", "thinkbroadband.com", "speed.cloudflare.com")
    )


def read_response_limited(response, limit: int, deadline: float | None = None) -> bytes:
    if limit <= 0:
        return b""
    read1 = getattr(response, "read1", None)
    out = bytearray()
    while len(out) < limit:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            utils._set_response_timeout(response, remaining)

        size = min(65536, limit - len(out))
        try:
            chunk = read1(size) if callable(read1) else response.read(size)
        except (socket.timeout, TimeoutError):
            if out:
                break
            raise
        except (OSError, HTTPException):
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out[:limit])


def _decompress_stream(data: bytes, wbits: int, limit: int) -> tuple[bytes, str]:
    out = bytearray()
    decompressor = zlib.decompressobj(wbits)
    try:
        piece = decompressor.decompress(data, limit)
    except Exception:
        return b"", "invalid"
    out.extend(piece)
    if len(out) >= limit:
        return bytes(out), "truncated"
    tail = decompressor.unconsumed_tail
    while tail and len(out) < limit:
        try:
            piece = decompressor.decompress(tail, limit - len(out))
        except Exception:
            return bytes(out), "truncated"
        if not piece:
            break
        out.extend(piece)
        tail = decompressor.unconsumed_tail
    if len(out) >= limit:
        return bytes(out), "truncated"
    if not decompressor.eof:
        return bytes(out), "truncated"
    return bytes(out), "ok"


def _gunzip_bounded(data: bytes, limit: int) -> tuple[bytes, str]:
    out = bytearray()
    remaining = data
    while remaining:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            piece = decompressor.decompress(remaining, limit - len(out))
        except Exception:
            return (bytes(out), "truncated") if out else (b"", "invalid")
        out.extend(piece)
        if len(out) >= limit:
            return bytes(out), "truncated"
        tail = decompressor.unconsumed_tail
        while tail and len(out) < limit:
            try:
                piece = decompressor.decompress(tail, limit - len(out))
            except Exception:
                return bytes(out), "truncated"
            if not piece:
                break
            out.extend(piece)
            tail = decompressor.unconsumed_tail
        if len(out) >= limit:
            return bytes(out), "truncated"
        if not decompressor.eof:
            return bytes(out), "truncated"
        remaining = decompressor.unused_data
        if not remaining:
            break
    return bytes(out), "ok"


def decompress_limited(
    data: bytes,
    content_encoding: str = "",
    limit: int = _MAX_DECOMPRESSED_BYTES,
) -> tuple[bytes, str]:
    if not data:
        return b"", "ok"
    encoding = (content_encoding or "").lower()
    if "gzip" in encoding or data[:2] == b"\x1f\x8b":
        return _gunzip_bounded(data, limit)
    if "deflate" in encoding:
        out, status = _decompress_stream(data, zlib.MAX_WBITS, limit)
        if status == "invalid":
            out, status = _decompress_stream(data, -zlib.MAX_WBITS, limit)
        return out, status
    if "br" in encoding:
        try:
            out = utils._decompress_brotli_limited(data, limit)
        except Exception:
            return b"", "invalid"
        if out is None:
            return data, "plain"
        return out, "truncated" if len(out) >= limit else "ok"
    return data, "ok"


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
        except urllib.error.HTTPError as e:
            try:
                e.close()
            except Exception:
                pass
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
        is_local = url.startswith(utils.FILEPATH_PROTOCAL)
        if not is_local:
            content = utils.http_get(url=url)
        else:
            file = url[len(utils.FILEPATH_PROTOCAL) :]
            if os.path.exists(file) and os.path.isfile(file):
                limit = 16 * 1024 * 1024
                if os.path.getsize(file) > limit:
                    logger.error(f"[CrawlError] local records file too large: {file}")
                    return {}
                with open(file, "r", encoding="utf-8-sig") as reader:
                    content = reader.read()
        if utils.isblank(content):
            return {}
        data = json.loads((content or "").lstrip("\ufeff"))
        return data if isinstance(data, dict) else {}
    except Exception:
        if locals().get("is_local"):
            logger.error("[CrawlError] load old subscriptions from local file error")
        else:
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


_BENCHMARK_NET_V4 = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NET_V4 = ipaddress.ip_network("100.64.0.0/10")
_MULTICAST_NET_V4 = ipaddress.ip_network("224.0.0.0/4")
_MULTICAST_NET_V6 = ipaddress.ip_network("ff00::/8")


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and (
        ip in _BENCHMARK_NET_V4 or ip in _CGNAT_NET_V4 or ip in _MULTICAST_NET_V4
    ):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip in _MULTICAST_NET_V6:
        return False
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
    _deadline: float | None = None,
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

    if utils.is_suspicious_url(url) and not _is_gzip_url(url):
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
                    _deadline=_deadline,
                )
            return False, connectable
        logger.debug(f"[Validate] skip non-public url: {utils.mask(url)}")
        return False, True

    deadline = _deadline if _deadline is not None else time.monotonic() + _VALIDATE_DEADLINE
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
            return False, True

        if _should_reject_response(response, url=url):
            logger.debug(f"[Validate] reject by header: {utils.mask(url)}")
            return False, True

        subscription = response.getheader("subscription-userinfo")
        content_encoding = response.getheader("Content-Encoding") or ""
        raw = _read_subscription_body(response, deadline=deadline, content_encoding=content_encoding)
        if raw is None:
            return False, True
        if not raw:
            return False, connectable

        if _looks_like_subscription(raw) == "yes":
            return is_expired(header=subscription, remain=remain, spare_time=spare_time, tolerance=tolerance)
        return False, True
    except urllib.error.HTTPError as e:
        try:
            raw = read_response_limited(e, 4096, deadline=deadline)
            encoding = (e.headers.get("Content-Encoding") if e.headers else "") or ""
            if raw and encoding:
                try:
                    decoded, status = decompress_limited(raw, encoding, 4096)
                    if status != "invalid":
                        raw = decoded
                except Exception:
                    pass
            message = raw.decode("utf-8", errors="replace")
        except Exception:
            message = ""
        finally:
            try:
                e.close()
            except Exception:
                pass

        if "token is error" in message.lower():
            return False, True

        if e.code in (403, 408, 429, 500, 502, 503, 504):
            if retry > 1:
                time.sleep(0.3)
                return check_status(
                    url=url,
                    retry=retry - 1,
                    remain=remain,
                    spare_time=spare_time,
                    tolerance=tolerance,
                    connectable=connectable,
                    _deadline=deadline,
                )
            return False, False

        return False, True
    except (socket.timeout, TimeoutError, ssl.SSLError, ConnectionError, OSError):
        return check_status(
            url=url,
            retry=retry - 1,
            remain=remain,
            spare_time=spare_time,
            tolerance=tolerance,
            connectable=connectable,
            _deadline=deadline,
        )
    except Exception as e:
        logger.debug(f"[Validate] unexpected error for {utils.mask(url)}: {e}")
        return False, True
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def _parse_userinfo_number(raw: str) -> float | None:
    text = utils.trim(raw)
    if not text or not re.fullmatch(r"\+?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?", text):
        return None
    val = float(text)
    if not math.isfinite(val) or val < 0:
        return None
    return val


def _normalize_nonneg(value: object) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(number) or number < 0:
        return 0.0
    return number


def is_expired(header: str, remain: float = 0, spare_time: float = 0, tolerance: float = 0) -> tuple[bool, bool]:
    if utils.isblank(header):
        return True, False

    try:
        remain, spare_time, tolerance = (
            _normalize_nonneg(remain),
            _normalize_nonneg(spare_time),
            _normalize_nonneg(tolerance),
        )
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
        if flag:
            return True, False
        if not traffic_ok:
            return False, True
        if has_expiry:
            now = time.time()
            if expire > now:
                return False, True
            if expire + tolerance * 3600 > now:
                return False, False
        return False, True
    except Exception:
        return True, False


def _should_reject_response(response: HTTPResponse | None, url: str = "") -> bool:
    """响应头检查 - 明显不是订阅"""
    if response is None:
        return False
    gzip_url = _is_gzip_url(url)
    ctype = (response.getheader("Content-Type") or "").split(";")[0].strip().lower()
    if ctype:
        for prefix in _REJECT_CONTENT_TYPE_PREFIXES:
            if ctype.startswith(prefix):
                if gzip_url and ctype in ("application/gzip", "application/x-gzip"):
                    continue
                return True

    disposition = response.getheader("Content-Disposition") or ""
    if disposition:
        m = re.search(r"filename\*?=(?:UTF-8''|\"|')?([^\";]+)", disposition, re.I)
        if m:
            name = urllib.parse.unquote(m.group(1).strip().strip("\"'")).lower()
            if name.endswith(_REJECT_DISPOSITION_EXT) and not (gzip_url and name.endswith(".gz")):
                return True

    return False


def _brotli_module():
    try:
        import brotli
        return brotli
    except Exception:
        pass
    try:
        import brotlicffi as brotli
        return brotli
    except Exception:
        return None


class _DecodeError(Exception):
    def __init__(self, partial: bytes = b""):
        super().__init__("decode error")
        self.partial = partial


def _read_subscription_body(
    response: HTTPResponse | None,
    deadline: float | None = None,
    content_encoding: str = "",
) -> bytes | None:
    """Sniff a subscription from the response body and stop as soon as it is confirmed"""
    if response is None:
        return None
    start = time.monotonic()
    limit = _VALIDATE_UNIDENTIFIED_BYTES
    raw_limit = limit * 8
    read1 = getattr(response, "read1", None)
    buf = bytearray()
    raw_buf = bytearray()
    pending = b""
    verdict = "maybe"

    encodings = [e.strip().lower() for e in (content_encoding or "").split(",") if e.strip()]
    chain: list[list] = []
    fallback_br = False
    for enc in reversed(encodings):
        if enc in ("gzip", "x-gzip"):
            chain.append(["gzip", zlib.decompressobj(16 + zlib.MAX_WBITS)])
        elif enc == "deflate":
            chain.append(["deflate", zlib.decompressobj()])
        elif enc in ("br", "brotli"):
            mod = _brotli_module()
            if mod is None:
                fallback_br = True
                chain = []
                break
            try:
                chain.append(["br", mod.Decompressor()])
            except Exception:
                fallback_br = True
                chain = []
                break
        else:
            # 未知/identity 编码按原始流处理，避免误触发 8x brotli fallback
            continue

    def close_response() -> None:
        try:
            response.close()
        except Exception:
            pass

    def classify_and_return(data: bytes) -> bytes | None:
        v = _looks_like_subscription(data)
        close_response()
        return None if v == "no" else data

    def read_chunk(size: int) -> bytes | None:
        if deadline is not None:
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                return None
            utils._set_response_timeout(response, remaining_time)
        try:
            if callable(read1):
                return read1(size)
            return response.read(size)
        except (socket.timeout, TimeoutError, OSError, HTTPException):
            return None

    def decode_chain(data: bytes) -> bytes:
        cur = data
        for entry in chain:
            kind, dec = entry
            if not cur:
                return b""
            if kind == "br":
                try:
                    # 分小块喂入限制单次 brotli 输出放大
                    out_br = bytearray()
                    for off in range(0, len(cur), 1024):
                        out_br.extend(dec.process(cur[off : off + 1024]))
                        if len(out_br) >= limit:
                            break
                    cur = bytes(out_br[:limit])
                except Exception as exc:
                    raise _DecodeError(bytes(buf)) from exc
                continue
            out = bytearray()
            while cur and len(out) < limit:
                dec = entry[1]
                try:
                    piece = dec.decompress(cur, limit - len(out))
                except Exception as exc:
                    raise _DecodeError(bytes(out)) from exc
                if piece:
                    out.extend(piece)
                if dec.unconsumed_tail:
                    tail = dec.unconsumed_tail
                    if tail == cur and not piece:
                        raise _DecodeError(bytes(out))
                    cur = tail
                    continue
                if dec.eof:
                    cur = dec.unused_data
                    wbits = 16 + zlib.MAX_WBITS if kind == "gzip" else zlib.MAX_WBITS
                    entry[1] = zlib.decompressobj(wbits)
                    if cur:
                        continue
                    break
                break
            cur = bytes(out[:limit])
        return cur

    while len(buf) < limit:
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            close_response()
            return b""
        if verdict != "yes" and (now - start) > _VALIDATE_SNIFF_DEADLINE:
            close_response()
            return b""

        to_read = min(_VALIDATE_CHUNK_SIZE, limit - len(buf))
        chunk = read_chunk(to_read)
        if chunk is None:
            close_response()
            return b""

        if not chunk:
            if pending:
                buf.extend(pending[: limit - len(buf)])
                pending = b""
            elif not buf and not raw_buf:
                close_response()
                return None
            break

        if len(raw_buf) < raw_limit:
            raw_buf.extend(chunk[: raw_limit - len(raw_buf)])
        if fallback_br:
            if len(raw_buf) < raw_limit:
                continue
            break
        if not chain and len(buf) == 0:
            if pending:
                chunk = pending + chunk
                pending = b""
            if len(chunk) == 1 and chunk == b"\x1f":
                pending = chunk
                continue
            if chunk[:2] == b"\x1f\x8b":
                chain = [["gzip", zlib.decompressobj(16 + zlib.MAX_WBITS)]]

        try:
            out = decode_chain(chunk) if chain else chunk
        except _DecodeError as exc:
            if encodings == ["deflate"] and not buf:
                raw_dec = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    raw_out = raw_dec.decompress(bytes(raw_buf[:limit]), limit)
                except Exception:
                    raw_out = b""
                if raw_out:
                    buf.extend(raw_out[:limit])
                    verdict = _looks_like_subscription(bytes(buf))
                    if verdict == "no":
                        close_response()
                        return None
                    if verdict == "yes":
                        close_response()
                        return bytes(buf)
                    chain = [["deflate", raw_dec]]
                    continue
            if buf:
                return classify_and_return(bytes(buf))
            if exc.partial:
                return classify_and_return(exc.partial[:limit])
            buf = bytearray(raw_buf[:limit])
            chain = []
            verdict = _looks_like_subscription(bytes(buf))
            if verdict == "no":
                close_response()
                return None
            if verdict == "yes":
                close_response()
                return bytes(buf)
            continue
        if not out:
            continue
        buf.extend(out[: limit - len(buf)])

        if verdict != "yes":
            verdict = _looks_like_subscription(bytes(buf))
            if verdict == "no":
                close_response()
                return None
            if verdict == "yes":
                close_response()
                return bytes(buf)

    if fallback_br:
        if not raw_buf:
            close_response()
            return None
        decoded = None
        try:
            decoded = utils._decompress_brotli_limited(bytes(raw_buf), limit)
        except Exception:
            decoded = None
        if decoded is None:
            logger.warning("brotli decoder unavailable; treating br subscription response as unknown")
            close_response()
            return b""
        if not decoded:
            close_response()
            return None
        return classify_and_return(decoded)

    if verdict != "yes" and len(buf) >= limit:
        try:
            extra = response.read(1)
        except Exception:
            extra = b""
        if extra:
            close_response()
            return None

    return bytes(buf)


def _classify_subscription_text(text: str) -> str:
    sample_text = text.lstrip("\ufeff \t\r\n")
    if not sample_text:
        return "maybe"

    # Clash YAML
    if re.search(
        r"^(proxies|proxy-groups|proxy-providers|port|mixed-port|socks-port|redir-port|tproxy-port|allow-lan|mode|dns|rules)\s*:",
        sample_text,
        re.M | re.I,
    ):
        return "yes"

    # Surge / Loon / Quantumult
    if re.search(r"^\[(?:Proxy|Proxy Group|Rule|General|Replica)\]", sample_text, re.M | re.I):
        return "yes"
    if "MANAGED-CONFIG" in sample_text[:500].upper() or sample_text.lstrip().startswith("#!"):
        return "yes"

    # sing-box JSON / JSON array
    stripped = sample_text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        if re.search(r'"(outbounds|inbounds|proxies|proxy-providers|server|protocol|dns)"', sample_text):
            return "yes"
        return "maybe"

    lines = [
        ln.strip()
        for ln in sample_text.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "//"))
    ]
    if lines and any(_STRONG_PROTOCOL_RE.match(ln) for ln in lines):
        return "yes"
    if lines and all(airport.AirPort.check_protocol(ln) for ln in lines):
        all_endpoints = all(
            m is not None and 1 <= int(m.group(1)) <= 65535 for m in (_PROXY_ENDPOINT_RE.match(ln) for ln in lines)
        )
        if all_endpoints and (len(lines) >= 2 or any("://" in ln for ln in lines)):
            return "yes"
        if len(lines) >= 2 and any(_SUBSCRIPTION_URL_RE.search(ln) for ln in lines):
            return "yes"
        if len(lines) == 1 and _STRICT_SUB_URL_RE.search(lines[0]):
            return "yes"

    non_comment = "\n".join(lines)
    if _HTML_TAG_RE.search(non_comment[:2048]):
        return "no"
    head = sample_text[:64].lower()
    if head.startswith(("<!doctype", "<html", "<?xml", "<head", "<body")):
        return "no"

    lines_all = [ln.strip() for ln in sample_text.splitlines() if ln.strip()]
    if lines_all and all(ln.startswith("#") or ln.startswith("//") for ln in lines_all):
        return "maybe"
    return "maybe"


def _looks_like_subscription(data: bytes) -> str:
    """内容嗅探 - 返回 'yes' / 'no' / 'maybe'"""
    if not data:
        return "maybe"

    sample = data[:8192]
    if b"\x00" in sample:
        return "no"

    text = sample.decode("utf-8", errors="ignore")
    verdict = _classify_subscription_text(text)
    if verdict == "yes":
        return "yes"

    compact = re.sub(r"\s+", "", text.lstrip("\ufeff \t\r\n")[:4096])
    if len(compact) >= 32 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        normalized = compact.replace("-", "+").replace("_", "/")
        normalized += "=" * (-len(normalized) % 4)
        try:
            decoded = base64.b64decode(normalized, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        if decoded:
            decoded_verdict = _classify_subscription_text(decoded)
            if decoded_verdict == "yes":
                return "yes"
            if decoded_verdict == "no":
                return "no"
    return verdict

def is_available(url: str, retry: int = 2, remain: float = 0, spare_time: float = 0) -> bool:
    available, _ = check_status(url=url, retry=retry, remain=remain, spare_time=spare_time)
    return available


def naming_task(url: str) -> str:
    domain = utils.extract_domain(url=url).replace(".", "")
    prefix = re.sub(r"[^A-Za-z0-9-]+", "-", domain).strip("-") or "site"
    return prefix + SEPARATOR + "".join(random.sample(string.digits + string.ascii_lowercase, random.randint(3, 5)))
