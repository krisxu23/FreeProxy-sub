# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import copy
import functools
import gzip
import http.client
import ipaddress
import multiprocessing
import os
import platform
import re
import secrets
import socket
import ssl
import string
import subprocess
import sys
import threading
import time
import traceback
import typing
import urllib
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from concurrent import futures

from logger import logger
from tqdm import tqdm
from urlvalidator import (
    check_url_safety,
    get_resolved_addresses,
    is_allowed_ip,
    is_safe_public_url,
    isurl,
    resolve_safe_addresses,
)

CTX = ssl.create_default_context()
DEFAULT_HTTP_MAX_DECOMPRESSED = 64 * 1024 * 1024
DEFAULT_HTTP_MAX_RAW = 64 * 1024 * 1024
COMPRESSED_READ_LIMIT = 16 * 1024 * 1024


def _resolve_url_with_retry(
    url: str, allow_local_controller: bool = False, attempts: int = 3, delay: float = 0.1
) -> tuple[bool, str, list[str]]:
    reason = "dns_error"
    for attempt in range(max(1, attempts)):
        allowed, reason = check_url_safety(url, allow_local_controller=allow_local_controller)
        if allowed:
            addresses = get_resolved_addresses(url)
            if addresses:
                return True, "ok", addresses
            allowed2, reason2, resolved = resolve_safe_addresses(
                url, allow_local_controller=allow_local_controller
            )
            if allowed2:
                return True, "ok", resolved
            return False, reason2, []
        if reason != "dns_error":
            return False, reason, []
        if attempt + 1 < attempts:
            time.sleep(delay * (attempt + 1))
    return False, reason, []


def _validate_url_with_retry(
    url: str, allow_local_controller: bool = False, attempts: int = 3, delay: float = 0.1
) -> tuple[bool, str]:
    allowed, reason, _ = _resolve_url_with_retry(
        url, allow_local_controller=allow_local_controller, attempts=attempts, delay=delay
    )
    return allowed, reason


_PIN_LOCAL = threading.local()


def _pin_key(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        port = 0
    return scheme, host, port


def _set_pin(url: str, addresses: list[str], allow_local_controller: bool) -> None:
    if not addresses:
        return
    _PIN_LOCAL.pin = (_pin_key(url), tuple(addresses), allow_local_controller)


def _get_pin(url: str) -> tuple[tuple[str, ...], bool] | None:
    pin = getattr(_PIN_LOCAL, "pin", None)
    if not pin or pin[0] != _pin_key(url):
        return None
    return pin[1], pin[2]


def _clear_pin() -> None:
    _PIN_LOCAL.pin = None
    _PIN_LOCAL.connection_pin = None


def _connect_pinned(
    addresses: tuple[str, ...] | list[str],
    port: int,
    timeout: float,
    source_address: tuple[str, int] | None,
    allow_local_controller: bool,
) -> socket.socket:
    last_error: OSError | None = None
    for address in addresses:
        sock: socket.socket | None = None
        try:
            ip = ipaddress.ip_address(address)
            family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect((address, port))
            peer = sock.getpeername()[0]
            if not is_allowed_ip(peer, allow_local_controller=allow_local_controller):
                raise OSError("blocked non-public peer")
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    raise last_error or OSError("connection failed")


def _current_connection_pin() -> tuple[tuple[str, ...], bool]:
    pin = getattr(_PIN_LOCAL, "connection_pin", None)
    if not pin:
        raise OSError("missing pinned DNS address")
    return pin


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        addresses, allow_local = _current_connection_pin()
        self.sock = _connect_pinned(addresses, self.port, self.timeout, self.source_address, allow_local)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        addresses, allow_local = _current_connection_pin()
        sock = _connect_pinned(addresses, self.port, self.timeout, self.source_address, allow_local)
        self.sock = sock
        if self._tunnel_host:
            self._tunnel()
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


def _prepare_pin(req: urllib.request.Request, allow_local_controller: bool) -> None:
    url = req.full_url
    pin = _get_pin(url)
    if pin is None:
        allowed, reason, addresses = _resolve_url_with_retry(
            url, allow_local_controller=allow_local_controller
        )
        if not allowed:
            if reason == "dns_error":
                raise urllib.error.URLError(f"DNS resolution failed: {hide(url)}")
            raise urllib.error.URLError(f"SSRF blocked unsafe URL: {hide(url)}")
        _set_pin(url, addresses, allow_local_controller)
        pin = (tuple(addresses), allow_local_controller)
    _PIN_LOCAL.connection_pin = pin


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, allow_local_controller: bool = False):
        super().__init__()
        self.allow_local_controller = allow_local_controller

    def http_open(self, req):
        _prepare_pin(req, self.allow_local_controller)
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext | None = None, allow_local_controller: bool = False):
        super().__init__(context=context or CTX)
        self.allow_local_controller = allow_local_controller

    def https_open(self, req):
        _prepare_pin(req, self.allow_local_controller)
        return self.do_open(
            _PinnedHTTPSConnection,
            req,
            context=self._context,
        )


_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else 0)
    return scheme, host, port


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_local_controller: bool = False):
        super().__init__()
        self.allow_local_controller = allow_local_controller

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        allowed, reason = _validate_url_with_retry(
            newurl, allow_local_controller=self.allow_local_controller
        )
        if not allowed:
            if reason == "dns_error":
                raise urllib.error.URLError(f"DNS resolution failed for redirect target: {hide(newurl)}")
            raise urllib.error.URLError(f"SSRF blocked redirect target: {hide(newurl)}")
        addresses = get_resolved_addresses(newurl) or []
        _set_pin(newurl, addresses, self.allow_local_controller)
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        if result is None:
            _clear_pin()
            return result
        if req is not None and _url_origin(req.full_url) != _url_origin(newurl):
            for mapping in (result.headers, result.unredirected_hdrs):
                for key in list(mapping.keys()):
                    if key.lower() in _SENSITIVE_REDIRECT_HEADERS:
                        del mapping[key]
        return result


_OPENER_LOCAL = threading.local()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _build_safe_opener(
    proxy: str = "",
    context: ssl.SSLContext | None = None,
    allow_local_controller: bool = False,
    follow_redirects: bool = True,
) -> urllib.request.OpenerDirector:
    cache = getattr(_OPENER_LOCAL, "cache", None)
    if cache is None:
        cache = {}
        _OPENER_LOCAL.cache = cache
    key = (proxy, context, allow_local_controller, follow_redirects)
    opener = cache.get(key)
    if opener is not None:
        return opener

    handlers: list[urllib.request.BaseHandler] = []
    if follow_redirects:
        handlers.append(_SafeRedirectHandler(allow_local_controller=allow_local_controller))
    else:
        # R5: 必须显式安装 _NoRedirectHandler, 否则 build_opener 会补默认 HTTPRedirectHandler 自动跟随重定向
        handlers.append(_NoRedirectHandler())
    if proxy and (proxy.startswith("https://") or proxy.startswith("http://")):
        # H6: 仅默认放行回环本地代理（开发机过墙）或显式授权的非回环代理；否则走 pinned 直连
        _ph = (urllib.parse.urlparse(proxy).hostname or "").strip("[]").lower()
        _is_loopback = _ph in ("127.0.0.1", "localhost", "::1")
        if not allow_local_controller and not _is_loopback and os.environ.get("AIRPORT_ALLOW_PROXY_UNPINNED", "") != "1":
            handlers.append(urllib.request.ProxyHandler({}))
            handlers.append(_PinnedHTTPHandler(allow_local_controller=allow_local_controller))
            handlers.append(
                _PinnedHTTPSHandler(context=context or CTX, allow_local_controller=allow_local_controller)
            )
        else:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
            handlers.append(urllib.request.HTTPHandler())
            handlers.append(urllib.request.HTTPSHandler(context=context or CTX))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
        handlers.append(_PinnedHTTPHandler(allow_local_controller=allow_local_controller))
        handlers.append(
            _PinnedHTTPSHandler(context=context or CTX, allow_local_controller=allow_local_controller)
        )
    opener = urllib.request.build_opener(*handlers)
    if len(cache) >= 16:
        cache.clear()
    cache[key] = opener
    return opener


def safe_urlopen(
    request_or_url: urllib.request.Request | str,
    timeout: float = 10,
    proxy: str = "",
    context: ssl.SSLContext | None = None,
    allow_local_controller: bool = False,
    follow_redirects: bool = True,
):
    target_url = request_or_url.full_url if isinstance(request_or_url, urllib.request.Request) else str(request_or_url)
    allowed, reason = _validate_url_with_retry(target_url, allow_local_controller=allow_local_controller)
    if not allowed:
        if reason == "dns_error":
            raise urllib.error.URLError(f"DNS resolution failed: {hide(target_url)}")
        raise urllib.error.URLError(f"SSRF blocked unsafe URL: {hide(target_url)}")
    addresses = get_resolved_addresses(target_url) or []
    _set_pin(target_url, addresses, allow_local_controller)
    try:
        return _build_safe_opener(
            proxy=proxy,
            context=context,
            allow_local_controller=allow_local_controller,
            follow_redirects=follow_redirects,
        ).open(request_or_url, timeout=timeout)
    finally:
        _clear_pin()


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
)


# 本地路径协议标识
FILEPATH_PROTOCAL = "file:///"


DEFAULT_HTTP_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
}


_SUSPICIOUS_URL_RE = re.compile(
    r"(?i)("
    r"(?:^|//)(?:[^/]*\.)?(?:speedtest|librespeed|fast\.com|cachefly\.net|thinkbroadband\.com|speed\.cloudflare\.com)"
    r"|/__down(?:\?|$)"
    r"|\.(?:zip|iso|exe|mp4|mkv|avi|tar|tgz|gz|7z|rar|bin|img|dmg|apk|msi|pdf|"
    r"css|js|png|jpe?g|gif|svg|webp|woff2?|ico|map|torrent)(?:\?|$)"
    r")"
)


def is_suspicious_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    return bool(_SUSPICIOUS_URL_RE.search(url.strip()))


def random_chars(length: int, punctuation: bool = False) -> str:
    length = max(int(length), 1)
    pool = string.ascii_letters + string.digits + (string.punctuation if punctuation else "")
    return "".join(secrets.choice(pool) for _ in range(length))


def _decompress_zlib_limited(data: bytes, wbits: int, max_output: int) -> bytes:
    out = bytearray()
    remaining = data
    while remaining:
        decompressor = zlib.decompressobj(wbits)
        limit = max_output + 1 - len(out)
        if limit <= 0:
            return bytes(out[:max_output])
        try:
            chunk = decompressor.decompress(remaining, limit)
        except zlib.error:
            if out:
                return bytes(out[:max_output])
            raise
        out.extend(chunk)
        if len(out) > max_output or decompressor.unconsumed_tail:
            return bytes(out[:max_output])
        try:
            tail = decompressor.flush(max_output + 1 - len(out))
        except zlib.error:
            if out:
                return bytes(out[:max_output])
            tail = b""
        out.extend(tail)
        if len(out) > max_output:
            return bytes(out[:max_output])
        if wbits != 16 + zlib.MAX_WBITS:
            break
        unused = decompressor.unused_data
        if not unused or not unused.startswith(b"\x1f\x8b"):
            break
        remaining = unused
    return bytes(out)


def _looks_like_text(data: bytes) -> bool:
    sample = data[:512]
    if not sample:
        return False
    control = sum(1 for byte in sample if byte < 32 and byte not in (9, 10, 13))
    if control > len(sample) * 0.1:
        return False
    text = sample.decode("utf-8", errors="ignore")
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / len(text) >= 0.9


def _decompress_brotli_limited(data: bytes, max_output: int) -> bytes | None:
    module = None
    try:
        import brotli as module  # type: ignore
    except ImportError:
        try:
            import brotlicffi as module  # type: ignore
        except ImportError:
            return None
    decompressor_cls = getattr(module, "Decompressor", None)
    if decompressor_cls is None:
        # 无流式解压器时拒绝一次性解压, 防止解压炸弹 OOM
        logger.warning("brotli streaming Decompressor unavailable; refusing unbounded decompress")
        return None
    decompressor = decompressor_cls()
    out = bytearray()
    for offset in range(0, len(data), 1024):
        out.extend(decompressor.process(data[offset : offset + 1024]))
        if len(out) > max_output:
            return bytes(out[:max_output])
    return bytes(out)


def _decompress_http_content(
    data: bytes, content_encoding: str = "", max_output: int = DEFAULT_HTTP_MAX_DECOMPRESSED
) -> bytes:
    encoding = (content_encoding or "").lower()
    if "gzip" in encoding or data[:2] == b"\x1f\x8b":
        try:
            return _decompress_zlib_limited(data, 16 + zlib.MAX_WBITS, max_output)
        except Exception as e:
            logger.warning(f"gzip decompress failed: {e}")
            return data[:max_output] if _looks_like_text(data) else b""
    if "deflate" in encoding:
        try:
            return _decompress_zlib_limited(data, zlib.MAX_WBITS, max_output)
        except Exception:
            try:
                return _decompress_zlib_limited(data, -zlib.MAX_WBITS, max_output)
            except Exception as e:
                logger.warning(f"deflate decompress failed: {e}")
                return data[:max_output] if _looks_like_text(data) else b""
    if "br" in encoding:
        try:
            decompressed = _decompress_brotli_limited(data, max_output)
        except Exception as e:
            logger.warning(f"brotli decompress failed: {e}")
            return data[:max_output] if _looks_like_text(data) else b""
        if decompressed is None:
            logger.warning("brotli decoder unavailable; cannot decode br response")
            return b""
        return decompressed
    return data[:max_output]


def _decode_http_content(
    data: bytes,
    content_encoding: str = "",
    content_type: str = "",
    max_output: int = DEFAULT_HTTP_MAX_DECOMPRESSED,
) -> str:
    raw = _decompress_http_content(data, content_encoding, max_output=max_output)
    encodings: list[str] = []
    match = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type or "", re.I)
    if match:
        encodings.append(match.group(1))
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        encodings.append("utf-16")
    encodings.extend(("utf-8", "gb18030", "big5", "shift_jis", "latin-1"))
    for encoding in encodings:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


class _DeadlineExceeded(Exception):
    pass


def _set_response_timeout(response: object, timeout: float) -> None:
    try:
        sock = response.fp.raw._sock  # type: ignore[attr-defined]
    except Exception:
        try:
            sock = response.fp._sock  # type: ignore[attr-defined]
        except Exception:
            return
    try:
        sock.settimeout(max(0.001, timeout))
    except Exception:
        pass


def read_response_limited(
    response: object,
    limit: int,
    deadline: float | None = None,
    chunk_size: int = 65536,
    use_read1: bool = True,
) -> bytes:
    if limit <= 0:
        return b""
    read1 = getattr(response, "read1", None) if use_read1 else None
    out = bytearray()
    if callable(read1):
        while len(out) < limit:
            if deadline is not None:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    raise _DeadlineExceeded
                _set_response_timeout(response, remaining_time)
            size = min(max(1, chunk_size), limit - len(out))
            chunk = read1(size)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out[:limit])
    if deadline is not None:
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise _DeadlineExceeded
        _set_response_timeout(response, remaining_time)
    chunk = response.read(limit)  # type: ignore[attr-defined]
    if chunk:
        out.extend(chunk[:limit])
    return bytes(out)



def http_get(
    url: str,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    retry: int = 3,
    proxy: str = "",
    interval: float = 0,
    timeout: float = 10,
    trace: bool = False,
    max_size: int | None = None,
    allow_local_controller: bool = False,
    deadline: float | None = None,
) -> str:
    original_url = url
    allowed, safety = _validate_url_with_retry(url, allow_local_controller=allow_local_controller)
    if not allowed:
        if safety == "dns_error":
            logger.error(f"DNS resolution failed: {hide(url)}")
        else:
            logger.error(f"blocked unsafe url: {hide(url)}")
        return ""

    if retry <= 0:
        logger.debug(f"achieves max retry, url={hide(url=url)}")
        return ""

    headers = {**DEFAULT_HTTP_HEADERS, **(headers or {})}

    interval = max(0, interval)
    timeout = max(1, timeout)
    if deadline is None:
        deadline = time.monotonic() + timeout * max(1, retry)
    length = None if max_size is None or max_size <= 0 else max_size

    url = encoding_url(url=url)
    if params and isinstance(params, dict):
        data = urllib.parse.urlencode(params)
        _sp = urllib.parse.urlsplit(url)
        _q = f"{_sp.query}&{data}" if _sp.query else data
        url = urllib.parse.urlunsplit((_sp.scheme, _sp.netloc, _sp.path, _q, _sp.fragment))

    addresses = get_resolved_addresses(original_url) or []
    if addresses:
        _set_pin(url, addresses, allow_local_controller)
    opener = _build_safe_opener(proxy, allow_local_controller=allow_local_controller)
    decompress_limit = length if length is not None else DEFAULT_HTTP_MAX_DECOMPRESSED
    try:
        for attempt in range(retry):
            if time.monotonic() >= deadline:
                break
            try:
                request = urllib.request.Request(url=url, headers=headers)
                with opener.open(request, timeout=timeout) as response:
                    status_code = response.getcode()
                    response_headers = getattr(response, "headers", None)
                    content_encoding = (
                        (response_headers.get("Content-Encoding") or "").lower() if response_headers else ""
                    )
                    content_type = (response_headers.get("Content-Type") or "") if response_headers else ""
                    raw_limit = length if length is not None else DEFAULT_HTTP_MAX_RAW
                    if length is None and any(enc in content_encoding for enc in ("gzip", "deflate", "br")):
                        raw_limit = COMPRESSED_READ_LIMIT
                    raw = read_response_limited(response, raw_limit, deadline=deadline)
                    is_compressed = (
                        raw[:2] == b"\x1f\x8b"
                        or "gzip" in content_encoding
                        or "deflate" in content_encoding
                        or "br" in content_encoding
                    )
                    if is_compressed:
                        cap = COMPRESSED_READ_LIMIT if length is None else max(COMPRESSED_READ_LIMIT, length)
                        remaining = max(0, cap - len(raw))
                        if remaining:
                            more = read_response_limited(response, remaining, deadline=deadline)
                            if more:
                                raw += more
                        if length is None and len(raw) > COMPRESSED_READ_LIMIT:
                            raw = raw[:COMPRESSED_READ_LIMIT]
                content = _decode_http_content(
                    raw, content_encoding, content_type, max_output=decompress_limit
                )
                if length is not None:
                    content = content[:length]
                if status_code != 200:
                    if trace:
                        logger.error(f"request failed, url: {hide(url)}, code: {status_code}, message: {redact_text(content)[:500]}")
                    return ""
                return content
            except _DeadlineExceeded:
                break
            except urllib.error.HTTPError as e:
                if trace:
                    logger.error(f"request failed, url: {hide(url)}, code: {e.code}, error: {type(e).__name__}")
                try:
                    message = read_response_limited(
                        e, COMPRESSED_READ_LIMIT, deadline=deadline, use_read1=False
                    ).decode("utf-8", errors="replace")
                except Exception:
                    message = "unknown error"
                finally:
                    try:
                        e.close()
                    except Exception:
                        pass
                if not (e.code in (408, 429) or 500 <= e.code < 600):
                    return ""
            except urllib.error.URLError as e:
                if isinstance(e.reason, ssl.SSLCertVerificationError):
                    return ""
                if not isinstance(e.reason, (socket.timeout, TimeoutError, ssl.SSLError, ConnectionError, OSError)):
                    return ""
            except (socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError, http.client.HTTPException):
                pass
            except Exception as e:
                if trace:
                    logger.error(f"request failed, url: {hide(url)}, error: {type(e).__name__}")
                return ""
            if attempt + 1 < retry:
                delay = interval if interval > 0 else min(0.5 * (2**attempt), 4)
                if delay > 0:
                    if time.monotonic() + delay >= deadline:
                        break
                    time.sleep(delay)
    finally:
        _clear_pin()

    logger.debug(f"achieves max retry, url={hide(url=url)}")
    return ""


def extract_domain(url: str, include_protocal: bool = False) -> str:
    if not url or not isinstance(url, str):
        return ""

    text = url.strip()
    has_scheme = "://" in text
    if not has_scheme:
        text = "http://" + text.lstrip("/")
    try:
        parsed = urllib.parse.urlparse(text)
        host = (parsed.hostname or "").strip()
        if not host:
            return ""
        netloc = f"[{host}]" if ":" in host else host
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            netloc = f"{netloc}:{port}"
        if include_protocal and has_scheme:
            return f"{parsed.scheme}://{netloc}"
        return netloc
    except Exception:
        return ""


_COOKIE_SPLIT_RE = re.compile(r",(?=\s*[A-Za-z0-9_\-.]+=)")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-.]+$")
_COOKIE_ATTRS = frozenset(
    {"path", "expires", "domain", "httponly", "secure", "samesite", "max-age", "priority", "partitioned", "comment", "version"}
)


def extract_cookie(text: str) -> str:
    """B8: 解析 Set-Cookie 响应头文本, 提取全部 name=value 对。

    兼容多条 Set-Cookie 以换行或 ", " 拼接, 以及单条 header 内以 ";" 分隔的多个 cookie;
    自动丢弃 Path/Expires/HttpOnly/SameSite 等属性; 同名 cookie 以最后一条为准。
    """
    if not text:
        return ""

    pairs: dict[str, str] = {}
    for line in str(text).splitlines():
        for segment in _COOKIE_SPLIT_RE.split(line):
            for index, part in enumerate(segment.split(";")):
                part = part.strip()
                if not part or "=" not in part:
                    continue
                name, value = part.split("=", 1)
                name, value = name.strip(), value.strip()
                if not name or not _COOKIE_NAME_RE.match(name):
                    continue
                if index > 0 and name.lower() in _COOKIE_ATTRS:
                    continue
                pairs[name] = value
    return "; ".join(f"{name}={value}" for name, value in pairs.items())


def set_cookie_headers(response) -> str:
    """B8: 取出响应中的全部 Set-Cookie 头 (多条以换行拼接), 供 extract_cookie 解析。"""
    headers = getattr(response, "headers", None)
    if headers is not None and hasattr(headers, "get_all"):
        values = headers.get_all("Set-Cookie") or []
        if values:
            return "\n".join(str(v) for v in values)
    try:
        return response.getheader("Set-Cookie") or ""
    except Exception:
        return ""


def cmd(command: list[str], output: bool = False, timeout: float = 60, cwd: str | None = None) -> tuple[bool, str]:
    if command is None or len(command) == 0:
        return False, ""

    try:
        p = (
            subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=cwd)
            if output
            else subprocess.Popen(command, cwd=cwd)
        )
    except OSError as e:
        return False, str(e)

    try:
        stdout_bytes, _ = p.communicate(timeout=max(1, timeout))
    except subprocess.TimeoutExpired:
        p.kill()
        try:
            p.communicate(timeout=5)
        except Exception:
            pass
        return False, "timeout"

    success = p.returncode == 0
    if not output or not stdout_bytes:
        return success, ""
    try:
        return success, stdout_bytes.decode("utf8", errors="replace")
    except Exception:
        return success, ""


def chmod(binfile: str) -> None:
    if not os.path.exists(binfile) or os.path.isdir(binfile):
        raise ValueError(f"cannot found bin file: {binfile}")

    operating_system = str(platform.platform())
    if operating_system.startswith("Windows"):
        return
    if operating_system.startswith("macOS") or operating_system.startswith("Linux"):
        success, output = cmd(["chmod", "+x", binfile], timeout=10)
        if not success:
            raise RuntimeError(f"chmod failed for {binfile}: {output}")
        return
    raise RuntimeError(f"Unsupported Platform: {operating_system}")


def _quote_if_needed(value: str, safe: str) -> str:
    if not value:
        return value
    if any(ord(ch) > 127 or ch.isspace() for ch in value):
        return urllib.parse.quote(value, safe=safe)
    return value


def encoding_url(url: str) -> str:
    if not url:
        return ""

    url = url.strip()

    try:
        result = urllib.parse.urlparse(url)
        netloc = result.netloc
        if any(ord(ch) > 127 for ch in netloc):
            host = result.hostname or ""
            try:
                host = host.encode("idna").decode("ascii")
            except Exception:
                pass
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            userinfo = ""
            if result.username is not None:
                userinfo = result.username
                if result.password is not None:
                    userinfo += ":" + result.password
                userinfo += "@"
            try:
                port = result.port
            except ValueError:
                port = None
            netloc = f"{userinfo}{host}" + (f":{port}" if port else "")

        path = _quote_if_needed(result.path, safe="/%:@!$&'()*+,;=-._~")
        query = _quote_if_needed(result.query, safe="=&%+/:@!$'()*,;-._~?")
        fragment = _quote_if_needed(result.fragment, safe="%/?&=+:@!$'()*,;-._~")

        return urllib.parse.urlunparse(
            (
                result.scheme,
                netloc,
                path,
                result.params,
                query,
                fragment,
            )
        )
    except Exception as e:
        logger.error(f"Error encoding URL: {hide(url)}, error: {type(e).__name__}")
        return url


def write_file(filename: str, lines: list[str] | str, overwrite_empty: bool = False) -> bool:
    if not filename or lines is None:
        logger.error(f"filename or lines is empty, filename: {filename}")
        return False
    if not lines and not overwrite_empty:
        logger.error(f"filename or lines is empty, filename: {filename}")
        return False

    try:
        content = lines if isinstance(lines, str) else "\n".join(str(x) for x in lines)
        filepath = os.path.abspath(os.path.dirname(filename))
        os.makedirs(filepath, exist_ok=True)
        tmp = f"{filename}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        try:
            with open(tmp, "w", encoding="UTF8", newline="\n") as f:
                f.write(content)
                f.flush()
            os.replace(tmp, filename)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        return True
    except OSError as e:
        logger.error(f"write file failed, filename: {filename}, error: {e}")
        return False


def isb64encode(content: str, padding: bool = True) -> bool:
    if not content or not isinstance(content, str):
        return False

    content = content.strip()
    if not content:
        return False
    regex = r"^[A-Za-z0-9+/_-]+={0,2}$"
    if not re.fullmatch(regex, content):
        return False
    if "=" in content:
        return len(content) % 4 == 0
    if len(content) % 4 == 0:
        return True
    if not padding:
        return False
    padded = content + "=" * (4 - len(content) % 4)
    return len(padded) % 4 == 0 and re.fullmatch(regex, padded) is not None


def isblank(text: str) -> bool:
    return not text or type(text) != str or not text.strip()


def trim(text: str) -> str:
    if not text or type(text) != str:
        return ""

    return text.strip()


def _parse_dotenv_line(line: str) -> tuple[str, str] | None:
    content = line.strip()
    if not content or content.startswith("#") or "=" not in content:
        return None
    if content.startswith("export "):
        content = content[7:].lstrip()
    key, raw = content.split("=", maxsplit=1)
    key = key.strip()
    if not key:
        return None
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        quote = raw[0]
        end = -1
        escaped = False
        for idx in range(1, len(raw)):
            ch = raw[idx]
            if quote == '"' and escaped:
                escaped = False
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                continue
            if ch == quote:
                end = idx
                break
        value = raw[1:end] if end != -1 else raw[1:]
        if quote == '"':
            value = value.replace('\\"', '"').replace("\\\\", "\\")
    else:
        chars = []
        for index, ch in enumerate(raw):
            if ch == "#" and (index == 0 or raw[index - 1].isspace()):
                break
            chars.append(ch)
        value = "".join(chars).rstrip()
    return key, value


def load_dotenv(enviroment: str = ".env") -> None:
    path = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
    enviroment = trim(enviroment) or ".env"
    if os.path.basename(enviroment) != enviroment or enviroment in (".", ".."):
        logger.warning(f"rejected unsafe environment file name: {enviroment!r}")
        return
    filename = os.path.join(path, enviroment)

    if not os.path.exists(filename) or os.path.isdir(filename):
        return

    try:
        with open(filename, mode="r", encoding="utf-8-sig") as f:
            for line in f.readlines():
                parsed = _parse_dotenv_line(line)
                if not parsed:
                    continue
                k, v = parsed
                if k and v:
                    os.environ.setdefault(k, v)
    except (OSError, UnicodeDecodeError) as e:
        logger.warning(f"failed to load environment file {filename}: {e}")


def env_bool(name: str, default: bool = False) -> bool:
    raw = trim(os.environ.get(name, ""))
    if not raw:
        return default
    return raw.lower() in ["true", "1"]


def hide(url: str) -> str:
    if isblank(url):
        return url
    try:
        p = urllib.parse.urlparse(url.strip())
        if not p.scheme or not p.netloc:
            return "***"
        host = p.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = p.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port else host
        segs = p.path.split("/")
        masked_segs = [
            f"{seg[:3]}***" if len(seg) >= 6 else ("***" if seg else "")
            for seg in segs
        ]
        query = "?***" if p.query else ""
        fragment = "#***" if p.fragment else ""
        return f"{p.scheme}://{netloc}{'/'.join(masked_segs)}{query}{fragment}"
    except Exception:
        return "***"


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>()]+")
_SENSITIVE_TEXT_BODY_RE = re.compile(
    r'("(?:auth_data|token|access_token|refresh_token|authorization|password|passwd|secret|api_key|session|subscribe_url)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
_SENSITIVE_TEXT_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_])([?&]?(?:token|access_token|auth|password|passwd|secret|api_key)=)([^&\s\"'<>]+)",
    re.IGNORECASE,
)


def redact_text(text: str) -> str:
    """将任意日志/异常文本中的 URL 与敏感字段替换为脱敏形式，避免 token/凭据泄露。"""
    try:
        result = _URL_IN_TEXT_RE.sub(lambda m: hide(m.group(0)), str(text or ""))
        result = _SENSITIVE_TEXT_BODY_RE.sub(lambda m: m.group(1) + "***" + m.group(3), result)
        result = _SENSITIVE_TEXT_KV_RE.sub(lambda m: m.group(1) + "***", result)
        return result
    except Exception:
        return "***"


def mask(url: str) -> str:
    url = trim(text=url)
    if not url:
        return url
    try:
        parse_result = urllib.parse.urlparse(url=url)
        if not parse_result.scheme or not parse_result.netloc:
            return "***"
        host = parse_result.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parse_result.port
        except ValueError:
            port = None
        netloc = f"{host}:{port}" if port else host
        sensitive = {"token", "key", "access_token", "auth", "password", "passwd", "secret"}
        pairs = urllib.parse.parse_qsl(parse_result.query, keep_blank_values=True)
        changed = False
        masked_pairs = []
        for key, value in pairs:
            if key.lower() in sensitive:
                changed = True
                if len(value) >= 10:
                    value = value[:3] + "***" + value[-3:]
                else:
                    value = "***"
            masked_pairs.append((key, value))
        query = urllib.parse.urlencode(masked_pairs, doseq=True, safe="*") if changed else parse_result.query
        path = parse_result.path
        if "/" in path and path not in ("", "/"):
            prefix, token = path.rsplit("/", maxsplit=1)
            if token:
                if len(token) >= 10:
                    token = token[:3] + "***" + token[-3:]
                else:
                    token = "***"
                path = f"{prefix}/{token}"
        fragment = "***" if parse_result.fragment else ""
        return urllib.parse.urlunparse(
            (parse_result.scheme, netloc, path, parse_result.params, query, fragment)
        )
    except Exception:
        # R5: 异常兜底不得回显原始 URL (可能含 token 凭据)
        logger.error("invalid url")
        return "***"


def verify_uuid(text: str) -> bool:
    if not text or type(text) != str:
        return False

    try:
        _ = uuid.UUID(text)
        return True
    except ValueError:
        return False


def is_number(num: str) -> bool:
    if isinstance(num, bool):
        return False
    try:
        val = float(num)
        return val == val and abs(val) != float("inf")
    except (ValueError, TypeError):
        return False


def get_subpath(api_prefix: str, default: str = "/api/v1/") -> str:
    path = trim(api_prefix) or trim(default) or "/api/v1/"
    if not path.startswith("/"):
        path = "/" + path
    if not path.endswith("=") and not path.endswith("/"):
        path += "/"

    return path


def _safe_invoke(func: typing.Callable[..., object], *args: object) -> object:
    try:
        return func(*args)
    except Exception as e:
        logger.error(f"function {getattr(func, '__name__', repr(func))} execution generated an exception: {e}")
        return None


def multi_process_run(func: typing.Callable[..., object], tasks: list[object]) -> list[object]:
    if not func or not isinstance(func, typing.Callable):
        logger.error(f"skip execute due to func is not callable")
        return []

    if not tasks or type(tasks) != list:
        logger.error(f"skip execute due to tasks is empty or invalid")
        return []

    cpu_count = multiprocessing.cpu_count()
    num = len(tasks) if len(tasks) <= cpu_count else cpu_count

    starttime, results = time.time(), []
    runner = functools.partial(_safe_invoke, func)

    # TODO: handle KeyboardInterrupt and exit program immediately
    with multiprocessing.Pool(num) as pool:
        try:
            if isinstance(tasks[0], (list, tuple)):
                results = pool.starmap(runner, tasks)
            else:
                results = pool.map(runner, tasks)
        except KeyboardInterrupt:
            logger.error(f"the tasks has been cancelled and the program will exit now")

            pool.terminate()
            pool.join()
        except Exception as e:
            logger.error(f"multi-process execute failed: {e}")

    funcname = getattr(func, "__name__", repr(func))
    logger.info(
        f"[Concurrent] multi-process concurrent execute [{funcname}] finished, count: {len(tasks)}, cost: {time.time()-starttime:.2f}s"
    )

    return results


class _TaskFailure:
    """Falsy result wrapper for failed tasks: safe for truthiness checks, indexing, and 2-tuple unpacking."""

    def __bool__(self) -> bool:
        return False

    def __getitem__(self, index: int) -> bool:
        return False

    def __iter__(self):
        return iter((False, False))

    def __len__(self) -> int:
        return 2

    def __repr__(self) -> str:
        return "<task failure>"


_UNSET = object()


def multi_thread_run(
    func: typing.Callable[..., object],
    tasks: list[object],
    num_threads: int | None = None,
    show_progress: bool = False,
    description: str = "",
    default: object = _UNSET,
) -> list[object]:
    if not func or not tasks or not isinstance(tasks, list):
        return []

    if num_threads is None or num_threads <= 0:
        num_threads = min(len(tasks), (os.cpu_count() or 1) * 2)

    funcname = getattr(func, "__name__", repr(func))
    failure = _TaskFailure() if default is _UNSET else default

    def _clone_default(val: object) -> object:
        if isinstance(val, (list, dict, set, tuple)):
            return copy.deepcopy(val)
        return val

    results = [_clone_default(failure) for _ in range(len(tasks))]
    starttime = time.time()
    with futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        if isinstance(tasks[0], (list, tuple)):
            collections = {executor.submit(func, *param): i for i, param in enumerate(tasks)}
        else:
            collections = {executor.submit(func, param): i for i, param in enumerate(tasks)}

        items = futures.as_completed(collections)
        if show_progress:
            description = trim(description) or "Progress"

            # TODO: use p_tqdm instead of tqdm, see https://github.com/swansonk14/p_tqdm
            items = tqdm(items, total=len(collections), desc=description, leave=True)

        for future in items:
            index = collections[future]
            try:
                results[index] = future.result()
            except Exception as e:
                logger.error(f"function {funcname} execution generated an exception: {type(e).__name__}")
                results[index] = _clone_default(failure)

    logger.info(
        f"[Concurrent] multi-threaded execute [{funcname}] finished, count: {len(tasks)}, cost: {time.time()-starttime:.2f}s"
    )

    return results
