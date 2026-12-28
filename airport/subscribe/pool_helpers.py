# -*- coding: utf-8 -*-
"""Shared helpers for domain normalization and cooldown-based blocked-domains list."""

from __future__ import annotations

import base64
import datetime
import gzip
import os
import re
import urllib.parse
import uuid
import zlib

from logger import logger

DEFAULT_BLOCK_TTL_DAYS = 14
_NODE_SCHEME_RE = re.compile(r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|anytls)://[^\s<\"']+", re.I)
_CLASH_PROXIES_RE = re.compile(r"^\s*proxies\s*:", re.M)


def _decompress_gzip(data: bytes) -> bytes:
    try:
        return gzip.decompress(data)
    except Exception:
        # Tolerate truncated previews: decompress as much as possible from the partial stream.
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        return decompressor.decompress(data) + decompressor.flush()


def _decompress_deflate(data: bytes) -> bytes:
    try:
        return zlib.decompress(data)
    except Exception:
        return zlib.decompress(data, -zlib.MAX_WBITS)


def _decompress_brotli(data: bytes) -> bytes | None:
    try:
        import brotli  # type: ignore

        return brotli.decompress(data)
    except ImportError:
        try:
            import brotlicffi  # type: ignore

            return brotlicffi.decompress(data)
        except ImportError:
            return None


def decode_response(data: bytes, content_encoding: str = "") -> tuple[str, bool]:
    """Decode response bytes according to Content-Encoding; return (text, decoded_ok)."""
    if not data:
        return "", True
    raw = data
    encoding = (content_encoding or "").lower()
    try:
        if "gzip" in encoding or raw[:2] == b"\x1f\x8b":
            raw = _decompress_gzip(raw)
        elif "deflate" in encoding:
            raw = _decompress_deflate(raw)
        elif "br" in encoding:
            decompressed = _decompress_brotli(raw)
            if decompressed is None:
                logger.warning("brotli decoder unavailable; skipping br response validation")
                return raw.decode("utf-8", errors="ignore"), True
            raw = decompressed
    except Exception:
        return "", False
    return raw.decode("utf-8", errors="ignore"), True


def decode_response_preview(data: bytes, content_encoding: str = "") -> str:
    text, _ = decode_response(data, content_encoding)
    return text


def is_html_body(text: str) -> bool:
    head = (text or "").lstrip("\ufeff \t\r\n")[:512].lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body")) or (
        "<html" in head and ("<head" in head or "<body" in head or "<title" in head)
    )


def is_subscription_body(data: bytes, content_encoding: str = "") -> bool:
    """Strictly verify that HTTP response bytes contain real proxy subscription content."""
    text = decode_response_preview(data, content_encoding).strip()
    if len(text) < 20 or is_html_body(text):
        return False
    if _CLASH_PROXIES_RE.search(text) or _NODE_SCHEME_RE.search(text):
        return True
    # Try Base64-encoded node list (tolerate truncated preview by trimming to multiple of 4)
    compact = re.sub(r"\s+", "", text)
    if len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        sample = compact[: (len(compact) // 4) * 4]
        try:
            decoded = base64.b64decode(sample.replace("-", "+").replace("_", "/"), validate=False).decode(
                "utf-8", errors="ignore"
            )
            if _NODE_SCHEME_RE.search(decoded) or _CLASH_PROXIES_RE.search(decoded):
                return True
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
            host = host[4:]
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
