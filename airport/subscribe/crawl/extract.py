# -*- coding: utf-8 -*-

from __future__ import annotations

import html
import re
import sys
import urllib.parse

import utils
from config.models import NodeInput, TaskParams
from crawl.models import ChannelResult, SubItem
from logger import logger
from origin import Origin

SUB_REGEX = (
    r"https?://(?:[a-zA-Z0-9\u4e00-\u9fa5\-]+\.)+[a-zA-Z0-9\u4e00-\u9fa5\-]+(?::\d+)?"
    r"(?:(?:(?:/index.php)?/api/v1/client/subscribe\?token=[A-Za-z0-9]{16,}(?:[&?#][^\s\"'<>]*)?)"
    r"|(?:/link/[a-zA-Z0-9]+\?(?:sub|mu|clash)=\d+(?:[&?#][^\s\"'<>]*)?)"
    r"|(?:/(?:s|sub)/[a-zA-Z0-9]{32}(?:[?#][^\s\"'<>]*)?))"
    r"|https://jmssub\.net/members/getsub\.php\?service=\d+&id=[a-zA-Z0-9\-]{36}(?:[&?#][^\s\"'<>]*)?"
)
EXTRA_REGEX = (
    r"https?://(?:[a-zA-Z0-9\u4e00-\u9fa5\-]+\.)+[a-zA-Z0-9\u4e00-\u9fa5\-]+"
    r"/sub\?(?:[^\s\"'<>]*&)?target=[^\s\"'<>]+"
)
PROTOCOL_REGEX = r"(?:vmess|trojan|ss|ssr|snell|hysteria2|hy2|vless|hysteria|tuic|anytls)://[^\s\"'<>]{10,}"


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


def _normalize_uri_scheme(uri: str) -> str:
    """C1: 只把 URI 的 scheme 转小写, 保留节点名/凭据/path 的原始大小写 (原实现 x.lower() 会破坏大小写敏感字段)。"""
    s = (uri or "").strip()
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*)://", s)
    if not m:
        return s
    return m.group(1).lower() + s[m.end(1):]


def _extract_query_urls(url: str) -> list[str]:
    try:
        parsed = urllib.parse.urlparse(url.replace("&amp;", "&"))
    except ValueError:
        return []
    urls: list[str] = []
    for part in parsed.query.split("&"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        if urllib.parse.unquote(key) == "url":
            urls.append(urllib.parse.unquote(value))
    return urls


_FULLWIDTH_TAIL = "\uff0c\u3002\uff1b\uff1a\uff01\uff1f\u3001\uff09\u3011\u300b\u300d\u300f\u2026"
_INCLUDE_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}`" + _FULLWIDTH_TAIL + r"]+", re.I)


def extract_subscribes(
    content: str,
    push_to: list[str] | None = None,
    include: str = "",
    exclude: str = "",
    limits: int = sys.maxsize,
    source: str = Origin.OWNED.name,
    task: TaskParams | None = None,
    reversed: bool = False,
    skip_cache: bool = False,
    include_nodes: bool = False,
) -> ChannelResult:
    result = ChannelResult()
    if not content:
        return result

    push_to = list(push_to or [])
    if task is None:
        task = TaskParams(push_to=push_to)
    elif task.push_to is None:
        task = TaskParams(
            push_to=push_to,
            rename=task.rename,
            exclude=task.exclude,
            include=task.include,
            check=task.check,
            special_protocols=task.special_protocols,
        )

    uris: list[str] = []
    try:
        limits = max(1, limits)
        pattern = f"{SUB_REGEX}|{EXTRA_REGEX}"
        found = re.findall(pattern, content, flags=re.I)
        if include:
            try:
                for token in _INCLUDE_URL_RE.findall(content):
                    for candidate in re.split(r"(?<=[,;|])(?=\s*https?://)", token, flags=re.I):
                        candidate = candidate.strip().rstrip(".,;)]}" + _FULLWIDTH_TAIL)
                        if not candidate:
                            continue
                        valid = utils.isurl(candidate)
                        if not valid and re.match(r"^https?://[^\s/]+", candidate, flags=re.I):
                            valid = True
                        if valid and re.search(include, candidate, flags=re.I):
                            found.append(candidate)
            except Exception as e:
                logger.error(f"[ExtractError] maybe pattern include exists some problems, include: {include}, error: {e}")

        try:
            parts = re.findall(
                r"(?m)^#(?:\s+)?(?:!MANAGED-CONFIG|订阅链接)[^\n]*?(https?://[^\s\"'<>]+)",
                content,
                flags=re.I,
            )
            if parts:
                found.extend([utils.trim(item) for item in parts])
        except Exception:
            pass

        if reversed:
            found.reverse()

        seen = set()
        for sub in found:
            items = [sub]
            from_query = False
            try:
                urls = _extract_query_urls(sub)
            except Exception:
                urls = []
            if urls:
                items = []
                from_query = True
                for url in urls:
                    for x in re.split(r"[|,]", url):
                        if not utils.isurl(x):
                            if include_nodes and re.match(PROTOCOL_REGEX, x, flags=re.I):
                                uris.append(_normalize_uri_scheme(x.rstrip(".,;)]}")))
                            continue
                        items.append(x)

            try:
                outer_included = bool(not include or re.search(include, sub, flags=re.I))
            except Exception:
                outer_included = True

            for link in items:
                link = html.unescape(link)
                link = re.sub(r"\\/|\/", "/", link, flags=re.I).strip().rstrip(".,;)]}" + _FULLWIDTH_TAIL)
                try:
                    urllib.parse.urlparse(link)
                except ValueError:
                    continue
                try:
                    if include and not (from_query and outer_included) and not re.search(include, link, flags=re.I):
                        continue
                    if exclude and re.search(exclude, link, flags=re.I):
                        continue
                except Exception as e:
                    logger.error(
                        f"[ExtractError] maybe pattern include or exclude exists some problems, include: {include}\texclude: {exclude}, error: {e}"
                    )

                if utils.is_suspicious_url(link) and not _is_gzip_url(link):
                    continue
                if link in seen:
                    continue
                seen.add(link)
                result.items.append(
                    SubItem(
                        url=link,
                        origin=source,
                        task=task,
                        skip_cache=skip_cache,
                    )
                )
                if len(seen) >= limits:
                    break
            if len(seen) >= limits:
                break

        if include_nodes:
            try:
                groups = re.findall(PROTOCOL_REGEX, content, flags=re.I)
                if groups:
                    uris.extend([_normalize_uri_scheme(x.rstrip(".,;)]}")) for x in groups if x])
            except Exception as e:
                logger.error(f"[ExtractError] failed to extract single proxy: {e}")

        result.nodes = NodeInput(subscribe=list(seen), uris=list(dict.fromkeys(uris)))
        return result
    except Exception as e:
        logger.error(f"[ExtractError] extract subscribe error: {e}")
        if not result.nodes.subscribe:
            result.nodes.subscribe = [item.url for item in result.items]
        if uris and not result.nodes.uris:
            result.nodes.uris = list(dict.fromkeys(uris))
        return result
