# -*- coding: utf-8 -*-
"""Shared helpers for domain normalization and cooldown-based blocked-domains list."""

from __future__ import annotations

import base64
import datetime
import json
import os
import re
import urllib.parse
import uuid
import zlib

import yaml

from logger import logger

DEFAULT_BLOCK_TTL_DAYS = 14
DEFAULT_MAX_DECODE_BYTES = 16 * 1024 * 1024
_NODE_SCHEME_RE = re.compile(r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|anytls|socks5)://[^\s<\"']+", re.I)
_CLASH_PROXIES_RE = re.compile(r"^\ufeff?[ \t]*proxies[ \t]*:", re.M)
_EMPTY_PROXIES_RE = re.compile(r"proxies\s*:\s*\[\s*\]", re.I)
NOTICE_STUB_RE = re.compile(
    r"(?:旧服务器[^\n]{0,100}停运|停止运营|公告[：:]|请及时联系|已迁移|官网地址|联系[：:]?\s*\+?v|"
    r"剩余流量|距离下次重置|套餐到期|过期时间|if it times out[^\n]{0,100}maintenance|"
    r"please try refreshing your subscription)",
    re.I,
)


class _DecodeTooLarge(Exception):
    pass


class _DecodePartial(Exception):
    def __init__(self, data: bytes):
        super().__init__("partial compressed stream")
        self.partial = data


def _decompress_zlib_limited(data: bytes, wbits: int, max_output: int) -> bytes:
    out = bytearray()
    remaining = data
    while remaining:
        decompressor = zlib.decompressobj(wbits)
        limit = max_output + 1 - len(out)
        if limit <= 0:
            raise _DecodeTooLarge
        try:
            chunk = decompressor.decompress(remaining, limit)
        except zlib.error:
            if out:
                raise _DecodePartial(bytes(out[:max_output]))
            raise
        out.extend(chunk)
        if len(out) > max_output or decompressor.unconsumed_tail:
            raise _DecodeTooLarge
        try:
            tail = decompressor.flush(max_output + 1 - len(out))
        except zlib.error:
            if out:
                raise _DecodePartial(bytes(out[:max_output]))
            tail = b""
        out.extend(tail)
        if len(out) > max_output:
            raise _DecodeTooLarge
        if not decompressor.eof:
            if out:
                raise _DecodePartial(bytes(out[:max_output]))
            raise zlib.error("truncated compressed stream")
        if wbits != 16 + zlib.MAX_WBITS:
            break
        unused = decompressor.unused_data
        if not unused or not unused.startswith(b"\x1f\x8b"):
            break
        remaining = unused
    return bytes(out)


def _decompress_gzip(data: bytes, max_output: int = DEFAULT_MAX_DECODE_BYTES) -> bytes:
    return _decompress_zlib_limited(data, 16 + zlib.MAX_WBITS, max_output)


def _decompress_deflate(data: bytes, max_output: int = DEFAULT_MAX_DECODE_BYTES) -> bytes:
    try:
        return _decompress_zlib_limited(data, zlib.MAX_WBITS, max_output)
    except _DecodeTooLarge:
        raise
    except zlib.error:
        return _decompress_zlib_limited(data, -zlib.MAX_WBITS, max_output)


def _decompress_brotli(data: bytes, max_output: int = DEFAULT_MAX_DECODE_BYTES) -> bytes | None:
    module = None
    try:
        import brotli as module  # type: ignore
    except ImportError:
        try:
            import brotlicffi as module  # type: ignore
        except ImportError:
            return None
    decompressor_cls = getattr(module, "Decompressor", None)
    if decompressor_cls is not None:
        decompressor = decompressor_cls()
        out = bytearray()
        # 小块喂入限制单次 brotli 解压放大峰值
        for offset in range(0, len(data), 1024):
            piece = decompressor.process(data[offset : offset + 1024])
            if len(out) + len(piece) > max_output:
                raise _DecodeTooLarge
            out.extend(piece)
        return bytes(out)
    # Refuse unbounded single-shot brotli decompression when streaming Decompressor is unavailable.
    logger.warning("brotli streaming Decompressor unavailable; refusing unbounded decompress")
    return None


def _looks_like_base64_subscription(text: str) -> bool:
    compact = re.sub(r"\s+", "", text[:8192])
    if len(compact) < 24 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return False
    sample = compact[: (len(compact) // 4) * 4]
    if not sample:
        return False
    try:
        decoded = base64.b64decode(sample.replace("-", "+").replace("_", "/"), validate=False).decode(
            "utf-8", errors="ignore"
        )
    except Exception:
        return False
    return bool(_NODE_SCHEME_RE.search(decoded) or _CLASH_PROXIES_RE.search(decoded))


def _looks_like_subscription_or_html(text: str) -> bool:
    return bool(
        _CLASH_PROXIES_RE.search(text)
        or _NODE_SCHEME_RE.search(text)
        or is_html_body(text)
        or _looks_like_base64_subscription(text)
    )


def decode_response_ex(
    data: bytes, content_encoding: str = "", max_output: int = DEFAULT_MAX_DECODE_BYTES
) -> tuple[str, str]:
    if not data:
        return "", "ok"
    raw = data
    encoding = (content_encoding or "").lower()
    try:
        if "gzip" in encoding or raw[:2] == b"\x1f\x8b":
            raw = _decompress_gzip(raw, max_output)
        elif "deflate" in encoding:
            raw = _decompress_deflate(raw, max_output)
        elif "br" in encoding:
            decompressed = _decompress_brotli(raw, max_output)
            if decompressed is None:
                logger.warning("brotli decoder unavailable; skipping br response validation")
                return raw.decode("utf-8", errors="ignore"), "ok"
            raw = decompressed
    except _DecodeTooLarge:
        return "", "too_large"
    except _DecodePartial as e:
        fallback = e.partial.decode("utf-8", errors="ignore")
        if _looks_like_subscription_or_html(fallback):
            return fallback, "partial"
        return "", "decode_error"
    except Exception:
        fallback = raw.decode("utf-8", errors="ignore")
        if _looks_like_subscription_or_html(fallback):
            return fallback, "ok"
        return "", "decode_error"
    return raw.decode("utf-8", errors="ignore"), "ok"


def decode_response(
    data: bytes, content_encoding: str = "", max_output: int = DEFAULT_MAX_DECODE_BYTES
) -> tuple[str, bool]:
    """Decode response bytes according to Content-Encoding; return (text, decoded_ok)."""
    text, reason = decode_response_ex(data, content_encoding, max_output=max_output)
    return text, reason == "ok"


def decode_response_preview(data: bytes, content_encoding: str = "") -> str:
    text, _ = decode_response(data, content_encoding)
    return text


def is_html_body(text: str) -> bool:
    head = (text or "").lstrip("\ufeff \t\r\n")[:512].lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body")) or (
        "<html" in head and ("<head" in head or "<body" in head or "<title" in head)
    )


def _yaml_scalar(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if value[0] == '"':
        out: list[str] = []
        i = 1
        n = len(value)
        while i < n:
            ch = value[i]
            if ch == "\\" and i + 1 < n:
                nxt = value[i + 1]
                escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/", "0": "\0"}
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if nxt == "x" and i + 3 < n:
                    try:
                        out.append(chr(int(value[i + 2 : i + 4], 16)))
                        i += 4
                        continue
                    except ValueError:
                        pass
                if nxt == "u" and i + 5 < n:
                    try:
                        out.append(chr(int(value[i + 2 : i + 6], 16)))
                        i += 6
                        continue
                    except ValueError:
                        pass
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    if value[0] == "'":
        out = []
        i = 1
        n = len(value)
        while i < n:
            ch = value[i]
            if ch == "'":
                if i + 1 < n and value[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    return re.split(r"\s+#", value, maxsplit=1)[0].strip()


_FLOW_PARSE_LIMIT = 65536


def _flow_top_level_names(text: str) -> list[str]:
    names: list[str] = []
    stack: list[str] = []
    quote = ""
    escaped = False
    i = 0
    n = len(text)
    expect_key = False
    while i < n:
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in "[{":
            stack.append(ch)
            expect_key = ch == "{"
            i += 1
            continue
        if ch in "]}":
            if stack:
                stack.pop()
            expect_key = False
            i += 1
            continue
        if stack and stack[-1] == "{":
            if ch == ",":
                expect_key = True
                i += 1
                continue
            if ch == ":":
                expect_key = False
                i += 1
                continue
            if expect_key and ch not in " \t\r\n":
                j = i
                q = ""
                esc = False
                while j < n:
                    c = text[j]
                    if q:
                        if esc:
                            esc = False
                        elif c == "\\":
                            esc = True
                        elif c == q:
                            q = ""
                    elif c in ("'", '"'):
                        q = c
                    elif c in ":,{}[]\r\n":
                        break
                    j += 1
                key = _yaml_scalar(text[i:j])
                k = j
                while k < n and text[k] in " \t\r\n":
                    k += 1
                if k < n and text[k] == ":" and key == "name":
                    v = k + 1
                    while v < n and text[v] in " \t\r\n":
                        v += 1
                    q = ""
                    esc = False
                    depth = 0
                    v_end = v
                    while v_end < n:
                        c = text[v_end]
                        if q:
                            if esc:
                                esc = False
                            elif c == "\\":
                                esc = True
                            elif c == q:
                                q = ""
                        elif c in ("'", '"'):
                            q = c
                        elif c in "[{":
                            depth += 1
                        elif c in "]}":
                            if depth == 0:
                                break
                            depth -= 1
                        elif c == "," and depth == 0:
                            break
                        elif c == "#" and depth == 0 and (v_end == v or text[v_end - 1] in " \t"):
                            break
                        v_end += 1
                    value = _yaml_scalar(text[v:v_end])
                    qualified = len(stack) == 1 or (len(stack) == 2 and stack[0] == "[")
                    if qualified and value:
                        names.append(value)
                    i = v_end
                    expect_key = False
                    continue
                i = j
                continue
            i += 1
            continue
        i += 1
    return names


def _extract_flow_proxy_names(text: str) -> list[str]:
    text = text.lstrip("\ufeff")
    if len(text) <= _FLOW_PARSE_LIMIT:
        try:
            data = yaml.safe_load(text)
        except Exception:
            data = None
        if isinstance(data, list):
            names = []
            for item in data:
                if isinstance(item, dict) and item.get("name") is not None:
                    names.append(str(item.get("name")))
            return names
        if isinstance(data, dict) and data.get("name") is not None:
            return [str(data.get("name"))]
    return _flow_top_level_names(text)


def _flow_depth(text: str) -> int:
    depth = 0
    quote = ""
    escaped = False
    for ch in text:
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch == "#":
            break
        if ch in ("'", '"'):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth


def _clash_proxy_names_yaml(text: str) -> list[str] | None:
    try:
        data = yaml.safe_load(text)
    except Exception:
        return None
    if not isinstance(data, dict) or "proxies" not in data:
        return None
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        return []
    names = []
    for item in proxies:
        if isinstance(item, dict) and item.get("name") is not None:
            names.append(str(item.get("name")))
    return names


def _clash_proxy_names_scan(text: str) -> list[str] | None:
    names: list[str] = []
    found = False
    in_proxies = False
    proxies_indent = 0
    item_indent: int | None = None
    item_key_indent: int | None = None
    flow_buffer = ""
    flow_depth = 0
    for raw_line in text.splitlines():
        if flow_depth > 0:
            flow_buffer += "\n" + raw_line
            flow_depth += _flow_depth(raw_line)
            if flow_depth <= 0:
                names.extend(_extract_flow_proxy_names(flow_buffer))
                flow_buffer = ""
                flow_depth = 0
            continue
        if not in_proxies:
            match = re.match(r"^([ \t]*)proxies[ \t]*:(.*)$", raw_line)
            if match:
                found = True
                in_proxies = True
                proxies_indent = len(match.group(1))
                rest = match.group(2).strip()
                if rest.startswith(("[", "{")):
                    flow_buffer = rest
                    flow_depth = _flow_depth(rest)
                    if flow_depth <= 0:
                        names.extend(_extract_flow_proxy_names(flow_buffer))
                        flow_buffer = ""
                        flow_depth = 0
            continue
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" \t"))
        if indent <= proxies_indent and not line.startswith("-"):
            break
        if line.startswith("-"):
            if item_indent is None:
                item_indent = indent
            if indent != item_indent:
                continue
            rest = line[1:]
            offset = len(rest) - len(rest.lstrip(" \t"))
            item_key_indent = indent + 1 + offset
            rest = rest.strip()
            if rest.startswith(("{", "[")):
                flow_buffer = rest
                flow_depth = _flow_depth(rest)
                if flow_depth <= 0:
                    names.extend(_extract_flow_proxy_names(flow_buffer))
                    flow_buffer = ""
                    flow_depth = 0
                continue
            match = re.match(r"^name\s*:\s*(.*)$", rest)
            if match:
                value = _yaml_scalar(match.group(1))
                if value:
                    names.append(value)
            continue
        if item_key_indent is not None and indent == item_key_indent:
            match = re.match(r"^name\s*:\s*(.*)$", line)
            if match:
                value = _yaml_scalar(match.group(1))
                if value:
                    names.append(value)
    if flow_depth > 0 and flow_buffer:
        names.extend(_extract_flow_proxy_names(flow_buffer))
    return names if found else None


def clash_proxy_names(text: str) -> list[str] | None:
    if not text:
        return None
    text = text.lstrip("\ufeff")
    if len(text) <= 65536:
        names = _clash_proxy_names_yaml(text)
        if names is not None:
            return names
    return _clash_proxy_names_scan(text)


def _has_real_clash_proxy(text: str) -> bool:
    names = clash_proxy_names(text)
    if names is None:
        return not _EMPTY_PROXIES_RE.search(text)
    return any(name.strip() and not NOTICE_STUB_RE.search(name) for name in names)


def _vmess_notice(line: str) -> bool:
    if not line.lower().startswith("vmess://"):
        return False
    payload = line[len("vmess://") :].split("#", 1)[0].strip()
    if not payload:
        return False
    try:
        compact = re.sub(r"\s+", "", payload)
        pad = "=" * ((4 - len(compact) % 4) % 4)
        decoded = base64.b64decode(compact.replace("-", "+").replace("_", "/") + pad).decode(
            "utf-8", errors="ignore"
        )
        data = json.loads(decoded)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    for field in ("ps", "add"):
        value = data.get(field)
        if isinstance(value, str) and NOTICE_STUB_RE.search(value):
            return True
    return False


def is_notice_uri(line: str) -> bool:
    text = (line or "").strip()
    if not text:
        return False
    if NOTICE_STUB_RE.search(text) or NOTICE_STUB_RE.search(urllib.parse.unquote(text)):
        return True
    return _vmess_notice(text)


def is_real_uri_line(line: str) -> bool:
    text = (line or "").lstrip("\ufeff").strip()
    if not _NODE_SCHEME_RE.match(text):
        return False
    return not is_notice_uri(text)


def has_subscription_shape(text: str) -> bool:
    if not text:
        return False
    if _CLASH_PROXIES_RE.search(text) or _NODE_SCHEME_RE.search(text):
        return True
    compact = re.sub(r"\s+", "", text)
    return len(compact) >= 8 and bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact))


def has_real_uri_node(text: str) -> bool:
    for line in (text or "").splitlines():
        if is_real_uri_line(line):
            return True
    return False


def is_subscription_body(data: bytes, content_encoding: str = "") -> bool:
    """Strictly verify that HTTP response bytes contain real proxy subscription content."""
    text = decode_response_preview(data, content_encoding).lstrip("\ufeff").strip()
    if not text or is_html_body(text):
        return False
    if _CLASH_PROXIES_RE.search(text):
        return _has_real_clash_proxy(text)
    if _NODE_SCHEME_RE.search(text):
        return has_real_uri_node(text)
    # Try Base64-encoded node list (tolerate truncated preview by trimming to multiple of 4)
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        sample = compact[: (len(compact) // 4) * 4]
        try:
            decoded = base64.b64decode(sample.replace("-", "+").replace("_", "/"), validate=False).decode(
                "utf-8", errors="ignore"
            )
            if _NODE_SCHEME_RE.search(decoded):
                return has_real_uri_node(decoded)
            if _CLASH_PROXIES_RE.search(decoded):
                return _has_real_clash_proxy(decoded)
        except Exception:
            pass
    return False


def today_str() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def _parse_domain(raw: str) -> tuple[str, str, int | None] | None:
    s = (raw or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "https://" + s
    try:
        p = urllib.parse.urlparse(s)
        scheme = (p.scheme or "https").lower()
        host = (p.hostname or "").lower().strip(".")
        if not host or "." not in host:
            return None
        if host.startswith("www.") and len(host) > 6:
            candidate = host[4:]
            if "." in candidate:
                host = candidate
        port = p.port
        if port in (80, 443):
            port = None
        return scheme, host, port
    except Exception:
        return None


def normalize_domain(raw: str) -> str:
    """Normalize URL/domain by stripping trailing slash, path, and leading 'www.' (keeps scheme)."""
    parsed = _parse_domain(raw)
    if not parsed:
        return ""
    scheme, host, port = parsed
    if port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def domain_key(raw: str) -> str:
    """Scheme-independent domain key (host[:port]) used for dedup/blocked/valid matching."""
    parsed = _parse_domain(raw)
    if not parsed:
        return ""
    _, host, port = parsed
    if port:
        return f"{host}:{port}"
    return host


def parse_blocked_lines(lines, ttl_days: int = DEFAULT_BLOCK_TTL_DAYS) -> dict[str, str]:
    """Parse blocked domains with ISO date stamps from text lines; drop entries older than ttl_days."""
    today = datetime.datetime.now(datetime.timezone.utc).date()
    result: dict[str, str] = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t", 1)
        dom = normalize_domain(parts[0])
        if not dom:
            continue
        date_s = parts[1].strip()[:10] if len(parts) > 1 and parts[1].strip() else ""
        if not date_s:
            # B11: 缺少日期无法确定冷却起点 — 视为冷却已过, 不再每次加载都重置为今天 (否则永不过期)
            continue
        try:
            d = datetime.date.fromisoformat(date_s)
        except ValueError:
            continue  # B11: 非法日期同样视为已过期, 放回重检
        if (today - d).days >= ttl_days:
            continue  # 冷却期已过，自动放回重检
        prev = result.get(dom)
        if not prev or date_s > prev:
            result[dom] = date_s
    return result


def load_blocked_map(path: str, ttl_days: int = DEFAULT_BLOCK_TTL_DAYS) -> dict[str, str]:
    """Load blocked domains with ISO date stamps; drop entries older than ttl_days."""
    if not path or not os.path.exists(path) or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            return parse_blocked_lines(f, ttl_days=ttl_days)
    except (OSError, UnicodeError) as e:
        logger.warning(f"failed to load blocked domains from {path}: {e}")
        return {}


def atomic_write_text(path: str, text: str) -> None:
    """B11: 同目录临时文件 + os.replace 原子写入, 避免中途失败留下半截文件。"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        with open(tmp, "w", encoding="utf8", newline="\n") as f:
            f.write(text)
            f.flush()
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def save_blocked_map(path: str, blocked: dict[str, str]) -> None:
    lines = [f"{dom}\t{blocked[dom]}" for dom in sorted(blocked.keys())]
    atomic_write_text(path, "\n".join(lines) + ("\n" if lines else ""))
