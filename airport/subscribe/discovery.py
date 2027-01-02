# -*- coding: utf-8 -*-

from __future__ import annotations

import html
import itertools
import json
import random
import re
import socket
import ssl
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from html.parser import HTMLParser

import airport
import pool_helpers
import utils
from airport import AirPort
from logger import logger

DEFAULT_DELIMITER = "@#@#"
DEFAULT_TELEGRAM_CHANNELS = ("jichang_list", "freemason6", "lanren_6688", "wxdy666")
_DIRECT_SUB_URL_HINT_RE = re.compile(
    r"(?:api/v1/client/subscribe|/subscribe/|/sub\?|[?&]token=|/raw/|\.(?:ya?ml)(?:[?#]|$))",
    re.I,
)
_DIRECT_SUB_EXCLUDE_RE = re.compile(
    r"(?:/register|/login|/signup|/auth/|invite_code=|[?&]aff=|/ticket|/reset|/password)",
    re.I,
)
IGNORED_TELEGRAM_HOSTS = frozenset(
    {
        "t.me",
        "telegram.me",
        "telegram.org",
        "telegra.ph",
        "telesco.pe",
        "github.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        "gitlab.com",
        "youtube.com",
        "youtu.be",
        "twitter.com",
        "x.com",
        "facebook.com",
        "instagram.com",
        "bilibili.com",
        "zhihu.com",
        "google.com",
        "bing.com",
        "apple.com",
        "microsoft.com",
        "cloudflare.com",
        "wikipedia.org",
        "reddit.com",
        "discord.com",
        "discord.gg",
        "notion.so",
        "v2ex.com",
        "linux.do",
        "nodeseek.com",
        "reurl.cc",
        "t.cn",
        "bit.ly",
        "tinyurl.com",
        "linktr.ee",
    }
)


def parse_telegram_channels(raw: str | Sequence[str] | None) -> list[str]:
    if not raw:
        return []
    items = re.split(r"[\s,;]+", raw) if isinstance(raw, str) else list(raw)
    channels: list[str] = []
    seen: set[str] = set()
    for item in items:
        name = utils.trim(str(item)).lstrip("@")
        if name.startswith(("http://", "https://")):
            name = name.rstrip("/").rsplit("/", maxsplit=1)[-1]
        name = name.split("?", maxsplit=1)[0].strip()
        key = name.lower()
        if not name or key in seen:
            continue
        seen.add(key)
        channels.append(name)
    return channels


def _is_ignored_telegram_host(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return True
    if not host:
        return True
    return any(host == blocked or host.endswith("." + blocked) for blocked in IGNORED_TELEGRAM_HOSTS)


def _unwrap_redirect_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host == "link.zhihu.com":
            targets = urllib.parse.parse_qs(parsed.query).get("target") or []
            if targets and targets[0].startswith(("http://", "https://")):
                return targets[0]
    except Exception:
        pass
    return url


@dataclass(frozen=True)
class CollectOptions:
    num_threads: int = 64
    display: bool = True
    persist_path: str = ""
    delimiter: str = ""
    allow_gmail_alias: bool = False
    skip_captcha: bool = False


@dataclass
class AirportRecord:
    domain: str
    coupon: str = ""
    invite_code: str = ""
    api_prefix: str = ""
    source: str = ""

    def to_line(self, delimiter: str, full: bool = False) -> str:
        delimiter = utils.trim(delimiter) or DEFAULT_DELIMITER
        domain = utils.trim(self.domain)
        coupon = utils.trim(self.coupon)
        invite_code = utils.trim(self.invite_code)
        api_prefix = utils.trim(self.api_prefix)
        if full:
            return f"{domain}\t{delimiter}\t{coupon}\t{delimiter}\t{invite_code}\t{delimiter}\t{api_prefix}"
        if coupon:
            return f"{domain}\t{delimiter}\t{coupon}"
        return domain

    @classmethod
    def from_line(cls, line: str, delimiter: str) -> AirportRecord | None:
        text = utils.trim(line)
        if not text or text.startswith("#"):
            return None

        delimiter = utils.trim(delimiter) or DEFAULT_DELIMITER
        parts = text.rsplit(delimiter, maxsplit=3)
        domain = utils.trim(parts[0])
        if not domain:
            return None

        return cls(
            domain=domain,
            coupon=utils.trim(parts[1]) if len(parts) > 1 else "",
            invite_code=utils.trim(parts[2]) if len(parts) > 2 else "",
            api_prefix=utils.trim(parts[3]) if len(parts) > 3 else "",
        )


def parse_records(content: str, delimiter: str) -> dict[str, AirportRecord]:
    if not content or not isinstance(content, str):
        logger.warning("cannot found any domain due to content is empty or not string")
        return {}

    content = content.lstrip("\ufeff")
    records: dict[str, AirportRecord] = {}
    for line in content.split("\n"):
        record = AirportRecord.from_line(line, delimiter)
        if record:
            records[record.domain] = record
    return records


def save_records(
    records: dict[str, AirportRecord],
    filepath: str,
    delimiter: str,
    full: bool = False,
) -> None:
    if not isinstance(records, dict):
        return

    filepath = utils.trim(filepath)
    if not filepath:
        return

    delimiter = utils.trim(delimiter) or DEFAULT_DELIMITER
    lines = [record.to_line(delimiter, full=full) for record in records.values() if record and record.domain]
    utils.write_file(filename=filepath, lines=lines, overwrite_empty=True)


def count_telegram_pages(channel: str) -> int:
    if not channel or channel.strip() == "":
        return 0

    url = f"https://t.me/s/{channel}"
    content = utils.http_get(url=url)
    cursor = 0
    try:
        escaped = re.escape(channel)
        for tag in re.findall(r"<link\b[^>]*>", content, flags=re.I):
            if not re.search(r'\brel=["\']canonical["\']', tag, flags=re.I):
                continue
            match = re.search(rf'\bhref=["\'][^"\']*?/s/{escaped}\?before=(\d+)["\']', tag, flags=re.I)
            if match:
                cursor = int(match.group(1))
                break
    except Exception:
        logger.error(f"[CrawlError] cannot count page num, channel: {channel}")

    return cursor


class _TelegramMessageTextParser(HTMLParser):
    _VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[tuple[list[str], list[str]]] = []
        self._depth = 0
        self._hrefs: list[str] = []
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attrs_map = {name.lower(): (value or "") for name, value in attrs}
        if self._depth == 0:
            classes = attrs_map.get("class", "").split()
            if "tgme_widget_message_text" in classes:
                self._depth = 1
                self._hrefs = []
                self._text = []
            return
        if tag.lower() not in self._VOID_TAGS:
            self._depth += 1
        if tag.lower() == "a":
            href = attrs_map.get("href", "").strip()
            if href.startswith(("http://", "https://")):
                self._hrefs.append(href)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._depth > 0 and tag.lower() == "a":
            attrs_map = {name.lower(): (value or "") for name, value in attrs}
            href = attrs_map.get("href", "").strip()
            if href.startswith(("http://", "https://")):
                self._hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        if self._depth == 0:
            return
        if tag.lower() in self._VOID_TAGS:
            return
        self._depth -= 1
        if self._depth == 0:
            self.blocks.append((self._hrefs, self._text))

    def handle_data(self, data: str) -> None:
        if self._depth > 0:
            self._text.append(data)


def _extract_direct_sub_candidates_from_html(content: str) -> list[str]:
    if not content:
        return []
    parser = _TelegramMessageTextParser()
    try:
        parser.feed(content)
        parser.close()
    except Exception:
        pass
    raw_urls: list[str] = []
    for hrefs, text_parts in parser.blocks:
        raw_urls.extend(hrefs)
        plain = " ".join(text_parts)
        for u in re.findall(r"https?://[^\s<>\"')]+", html.unescape(plain)):
            raw_urls.append(u)
    candidates: list[str] = []
    seen: set[str] = set()
    for raw_url in raw_urls:
        url = _unwrap_redirect_url(raw_url.rstrip(".,;。，；）】]"))
        if _is_ignored_telegram_host(url):
            continue
        if _DIRECT_SUB_EXCLUDE_RE.search(url) or not _DIRECT_SUB_URL_HINT_RE.search(url):
            continue
        if url in seen:
            continue
        seen.add(url)
        candidates.append(url)
    return candidates


def probe_direct_sub_url(url: str) -> bool:
    """Validate that a TG-posted direct link is an alive, unexpired, non-exhausted real subscription."""
    from crawl.helpers import _check_url_safety

    allowed, reason = _check_url_safety(url)
    if not allowed:
        if reason == "dns_error":
            time.sleep(0.5)
            allowed, reason = _check_url_safety(url)
        if not allowed:
            if reason == "dns_error":
                logger.warning(f"[DirectSub] transient dns failure, keep candidate: {utils.mask(url)}")
                return True
            return False
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"{utils.USER_AGENT}; Clash.Meta; Mihomo; Shadowrocket;"},
    )
    try:
        deadline = time.monotonic() + 12
        with utils.safe_urlopen(req, timeout=12, context=utils.CTX) as resp:
            if resp.status != 200:
                return False
            from crawl.helpers import _parse_userinfo_number, decompress_limited, read_response_limited

            ui = (resp.headers.get("subscription-userinfo") or "").strip()
            if ui:
                kv: dict[str, float] = {}
                for part in ui.split(";"):
                    if "=" not in part:
                        continue
                    k, v = part.split("=", 1)
                    num = _parse_userinfo_number(v)
                    if num is not None:
                        kv[k.strip().lower()] = num
                expire = kv.get("expire", 0.0)
                if expire > 0 and expire < time.time():
                    return False
                total = kv.get("total", 0.0)
                used = kv.get("upload", 0.0) + kv.get("download", 0.0)
                if total > 0 and used >= total * 0.98:
                    return False

            body = read_response_limited(resp, 2 * 1024 * 1024, deadline=deadline)
            encoding = resp.headers.get("content-encoding") or ""
            decoded, status = decompress_limited(body, encoding, 4 * 1024 * 1024)
            if status == "invalid":
                from crawl.helpers import _looks_like_subscription

                if _looks_like_subscription(body) != "yes":
                    return False
                decoded = body
            elif status == "plain":
                logger.warning(f"[DirectSub] brotli decoder unavailable, keep candidate: {utils.mask(url)}")
                return True
            return pool_helpers.is_subscription_body(decoded, "")
    except Exception:
        return False


def extract_telegram_page(url: str) -> tuple[list[str], list[str]]:
    """Fetch a single t.me/s page once and return (site_urls, direct_sub_candidates)."""
    if not url:
        return [], []

    logger.info(f"[AirPortCrawl] start collect airport, url: {url}")

    content = utils.http_get(url=url)
    if not content:
        logger.error(f"[CrawlError] cannot any content from url: {url}")
        return [], []
    try:
        pattern = r'href="(https?://[^"\s]+)"\s+target="_blank"\s+rel="noopener"'
        groups = re.findall(pattern, content)
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw_url in groups:
            candidate = _unwrap_redirect_url(html.unescape(raw_url))
            if _is_ignored_telegram_host(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            cleaned.append(candidate)
        direct_subs = _extract_direct_sub_candidates_from_html(content)
        return cleaned, direct_subs
    except Exception:
        return [], []


def extract_telegram_sites(url: str) -> list[str]:
    sites, _ = extract_telegram_page(url)
    return sites


def follow_redirect(url: str, retry: int = 3) -> str:
    if not url or retry <= 0:
        return ""

    headers = {
        "User-Agent": utils.USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }

    try:
        request = urllib.request.Request(url=url, headers=headers, method="GET")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            return response.geturl()
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:
            pass
        if e.code in (400, 401, 403, 404, 410):
            return ""
        time.sleep(random.randint(1, 3))
        return follow_redirect(url=url, retry=retry - 1)
    except ssl.SSLCertVerificationError:
        return ""
    except urllib.error.URLError as e:
        message = str(e)
        if "SSRF blocked" in message or isinstance(e.reason, ssl.SSLCertVerificationError):
            return ""
        time.sleep(random.randint(1, 3))
        return follow_redirect(url=url, retry=retry - 1)
    except Exception:
        time.sleep(random.randint(1, 3))
        return follow_redirect(url=url, retry=retry - 1)


def extract_listing(url: str, separator: str, address_regex: str, coupon_regex: str) -> dict[str, str]:
    url = utils.trim(url)
    content = utils.http_get(url=url)
    if not content:
        return {}

    mapping: dict[str, str] = {}
    try:
        groups = re.split(utils.trim(separator), content, flags=re.M)
        if not groups:
            logger.warning(f"[AirPortCollector] cannot found any domains from [{url}]")
            return {}

        for group in groups:
            if not group or not isinstance(group, str):
                continue

            words = re.findall(utils.trim(address_regex), group, flags=re.M)
            address = words[0] if words else ""
            if not address:
                continue

            words = re.findall(utils.trim(coupon_regex), group, flags=re.M)
            coupon = words[0] if words else ""
            domain = utils.extract_domain(url=address, include_protocal=True)
            mapping[domain] = coupon
    except Exception as e:
        logger.error(f"[AirPortCollector] occur error when crawl from [{url}], error: {type(e).__name__}")

    logger.info(f"[AirPortCollector] finished crawl from [{url}], found {len(mapping)} domains")
    return mapping


def extract_links(url: str, prefix: str, pattern: str) -> list[str]:
    content = utils.http_get(url=url)
    groups = re.findall(pattern, content, flags=re.I)
    if not groups:
        logger.warning(f"[AirPortCollector] cannot fetch article from url: {url}")
        return []

    prefix = utils.trim(prefix)
    return list(set([urllib.parse.urljoin(prefix, item) for item in groups if item]))


class AirportSource(ABC):
    name: str = ""
    persist: bool = True

    @abstractmethod
    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        raise NotImplementedError

    def to_records(self, mapping: dict[str, str] | None) -> list[AirportRecord]:
        records: list[AirportRecord] = []
        for domain, coupon in (mapping or {}).items():
            domain = utils.trim(domain)
            if not domain:
                continue
            records.append(AirportRecord(domain=domain, coupon=utils.trim(coupon), source=self.name))
        return records


class RegexAirportSource(AirportSource):
    url: str = ""
    separator: str = ""
    address_regex: str = ""
    coupon_regex: str = ""

    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        return self.to_records(
            extract_listing(
                url=self.url,
                separator=self.separator,
                address_regex=self.address_regex,
                coupon_regex=self.coupon_regex,
            )
        )


class MaomengSource(RegexAirportSource):
    name = "maomeng"
    url = "https://maomeng.xyz/2021/06/11/ji-chang-tui-jian-chang-qi-geng-xin"
    separator = r'<h3 id="[^\r\n]+"><a href="#[^\r\n]+"'
    address_regex = r"<p>官网：<a[^\r\n]+href=\"(https?://[^\s]+)\">.*</a></p>"
    coupon_regex = r"<p>[^<]*(?:优惠|白嫖)码：<code>([^<]+)</code></p>"


class AskahhSource(RegexAirportSource):
    name = "askahh"
    url = "https://www.askahh.com/archives/17"
    separator = r"<h2[^>]*>[^<]+</h2>"
    address_regex = r'<a class="no-external-link" href="(https?://[^"]+)" target="_blank">'
    coupon_regex = r"使用优惠码\s*(?:<strong>)?([^<]+?)(?:</strong>)?\s*免费购买"


class TelegramSource(AirportSource):
    name = "telegram"
    persist = False

    def __init__(
        self,
        channel: str,
        page_num: int,
        direct_sub_candidates: set[str] | None = None,
        direct_sub_lock: threading.Lock | None = None,
    ) -> None:
        self.channel = utils.trim(channel)
        self.page_num = page_num
        self._direct_sub_candidates = direct_sub_candidates
        self._direct_sub_lock = direct_sub_lock

    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        urls = self._page_urls()
        if not urls:
            return []

        if len(urls) == 1:
            batches = [extract_telegram_page(urls[0])]
        else:
            batches = utils.multi_thread_run(func=extract_telegram_page, tasks=urls)

        sites: list[str] = []
        sub_found: list[str] = []
        for batch in batches or []:
            if not batch:
                continue
            page_sites, page_subs = batch
            sites.extend(page_sites)
            sub_found.extend(page_subs)

        if sub_found and self._direct_sub_candidates is not None:
            if self._direct_sub_lock is not None:
                with self._direct_sub_lock:
                    self._direct_sub_candidates.update(sub_found)
            else:
                self._direct_sub_candidates.update(sub_found)

        records: list[AirportRecord] = []
        seen: set[str] = set()
        for site in sites:
            domain = utils.extract_domain(site, True)
            if not domain or domain in seen:
                continue
            seen.add(domain)
            records.append(AirportRecord(domain=domain, source=self.name))
        return records

    def _page_urls(self) -> list[str]:
        if not self.channel:
            return []

        page_num = min(max(self.page_num, 1), 50)
        url = f"https://t.me/s/{self.channel}"
        if page_num == 1:
            return [url]

        cursor = count_telegram_pages(self.channel)
        if cursor == 0:
            return [url]

        available = max(1, (cursor - 1) // 20 + 1)
        page_num = min(page_num, available + 1)
        before_values = [cursor - 20 * i for i in range(page_num - 1)]
        before_values = [value for value in before_values if value > 1]
        logger.info(f"[TelegramCrawl] starting crawl from telegram, channel: {self.channel}, pages: {len(before_values) + 1}")
        return [url] + [f"{url}?before={value}" for value in before_values]


class HwanzSource(AirportSource):
    name = "hwanz"
    url = "https://raw.githubusercontent.com/hwanz/SSR-V2ray-Trojan-vpn/main/README.md"

    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        content = utils.http_get(url=self.url)
        groups = re.findall(r"\[[^\]]*\]\((https?://[^\s\r\n)]+)\)[^\r\n]*\d+G[^\r\n]*", content, flags=re.I)
        if not groups:
            return []

        try:
            links = [utils.trim(item).lower() for item in groups if item]
            mapping = {utils.extract_domain(url=item, include_protocal=True): "" for item in links if item}
            logger.info(f"[AirPortCollector] finished crawl from [{self.url}], found {len(mapping)} domains")
            return self.to_records(mapping)
        except Exception as e:
            logger.error(
                f"[AirPortCollector] occur error when crawl from [{self.url}], error: {type(e).__name__}"
            )
            return []


class CcbaoheSource(AirportSource):
    name = "ccbaohe"
    url = "https://ccbaohe.com/jcjd.html"

    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        content = utils.http_get(url=self.url)
        mapping: dict[str, str] = {}
        try:
            groups = re.split(r"【[^【]*】", content, flags=re.M)
            if not groups:
                logger.warning(f"[AirPortCollector] cannot found any domains from [{self.url}]")
                return []

            candidates: dict[str, str] = {}
            for group in groups:
                if not group:
                    continue

                for text in re.split(r"<br\s*/?>\s*<br\s*/?>", group, flags=re.I):
                    words = re.findall(r'注册地址：<a href="(https?://[^"\s]+)"', text, flags=re.M)
                    address = words[0] if words else ""
                    if not address:
                        continue

                    words = re.findall(
                        r"(?:白嫖码|优惠码|折码)[:\s：]+(?:<[^>]+>\s*)*([A-Za-z0-9_\-]+)", text, flags=re.M
                    )
                    candidates[address] = words[0] if words else ""

            urls = list(candidates.keys())
            redirected = utils.multi_thread_run(
                func=follow_redirect,
                tasks=urls,
                num_threads=options.num_threads,
            )

            for index, original in enumerate(urls):
                domain = utils.extract_domain(url=redirected[index], include_protocal=True)
                if not domain:
                    continue
                mapping[domain] = candidates.get(original, "")
        except Exception as e:
            logger.error(
                f"[AirPortCollector] occur error when crawl from [{self.url}], error: {type(e).__name__}"
            )

        logger.info(f"[AirPortCollector] finished crawl from [{self.url}], found {len(mapping)} domains")
        return self.to_records(mapping)


class YgpySource(AirportSource):
    name = "ygpy"
    base_url = "https://ygpy.net"
    index_urls = ("/vpn/free.html", "/vpn/free")

    def crawl(self, options: CollectOptions) -> list[AirportRecord]:
        pages = self._monthly_pages()
        if not pages:
            logger.warning(f"[AirPortCollector] cannot get article from url: {self.base_url}")
            return []

        separator = r'<h2 id="id-\d+" tabindex="-1">'
        address_regex = r'<li>网站：<a href="(https?://[^"]+)"'
        coupon_regex = r"使用优惠[码券]\s*(?:<code>)?([^\s<]+)(?:</code>)?\s*0\s*元购买"

        tasks = [[page, separator, address_regex, coupon_regex] for page in pages]
        listings = utils.multi_thread_run(func=extract_listing, tasks=tasks)

        mapping: dict[str, str] = {}
        for listing in listings:
            if listing and isinstance(listing, dict):
                mapping.update(listing)

        return self.to_records(self._drop_non_sites(mapping))

    def _drop_non_sites(self, mapping: dict[str, str]) -> dict[str, str]:
        skipped = {
            "t.me",
            "www.t.me",
            "telegram.me",
            "telegram.org",
            "ygpy.net",
            "www.ygpy.net",
            "ygpy.org",
            "www.ygpy.org",
        }
        cleaned: dict[str, str] = {}
        for domain, coupon in mapping.items():
            host = utils.extract_domain(domain, include_protocal=False).lower()
            if not host or host in skipped:
                continue
            cleaned[domain] = coupon
        return cleaned

    def _monthly_pages(self) -> list[str]:
        paths: list[str] = []
        for suffix in self.index_urls:
            content = utils.http_get(url=f"{self.base_url}{suffix}")
            if not content:
                continue
            found = re.findall(r"/vpn/test/\d{4}/\d{2}\.html", content)
            if found:
                paths = found
                break

        pages: list[str] = []
        seen: set[str] = set()
        for path in sorted(paths):
            if path in seen:
                continue
            seen.add(path)
            pages.append(urllib.parse.urljoin(self.base_url, path))
        return pages


@dataclass
class ProbeResult:
    blocked: bool = False
    backend: str = ""


class BackendResolver:
    def resolve(self, domain: str, retry: int = 2) -> str:
        # TODO: exploring a more generalized approach to backend addresses
        attempts = max(retry, 1)
        for probe in (self._probe_env, self._probe_zero_theme, self._probe_buddy, self._probe_aurora):
            result = probe(domain, attempts)
            if result.blocked:
                return ""
            if result.backend:
                return result.backend
        return domain

    def _fetch_path(self, domain: str, suffix: str, retry: int) -> tuple[bool, str]:
        count, suffix = 0, utils.trim(suffix)
        url = urllib.parse.urljoin(domain, suffix)

        while count < retry:
            count += 1
            try:
                from crawl.helpers import decompress_limited, read_response_limited

                request = urllib.request.Request(url=url, headers=utils.DEFAULT_HTTP_HEADERS, method="GET")
                deadline = time.monotonic() + 6
                with utils.safe_urlopen(request, timeout=6, context=utils.CTX) as response:
                    word = "" if not suffix else (suffix if suffix.startswith("/") else "/" + suffix)
                    if word:
                        actual_path = urllib.parse.urlparse(utils.trim(response.geturl())).path.rstrip("/")
                        if actual_path != word.rstrip("/"):
                            return True, ""

                    raw = read_response_limited(response, 2 * 1024 * 1024, deadline=deadline)
                    encoding = response.getheader("Content-Encoding") or ""
                    decoded, status = decompress_limited(raw, encoding, 2 * 1024 * 1024)
                    if status in ("invalid", "plain"):
                        return False, ""
                    content = decoded.decode("utf-8", errors="ignore")

                return False, content
            except urllib.error.HTTPError as exc:
                try:
                    exc.close()
                except Exception:
                    pass
                if exc.code == 404:
                    return False, ""
            except urllib.error.URLError as exc:
                reason = exc.reason if exc.reason is not None else exc
                text = str(reason)
                if isinstance(reason, socket.gaierror) or "DNS resolution failed" in text or "SSRF blocked" in text:
                    return False, ""
            except Exception:
                pass

        return False, ""

    def _probe_env(self, domain: str, retry: int) -> ProbeResult:
        blocked, content = self._fetch_path(domain, suffix="/env.js", retry=retry)
        if blocked:
            return ProbeResult(blocked=True)
        if not content:
            return ProbeResult()

        groups = re.findall(r"\bhost\b:(?:\s+)?['\"](https?://[^'\"\s\r\n]+)['\"]", content, flags=re.I)
        if groups:
            return ProbeResult(backend=utils.trim(groups[0]))

        groups = re.findall(r"window\.routerBase(?:\s+)?=(?:\s+)?['\"](https?://[^'\"\s\r\n]+)['\"]", content, flags=re.I)
        backend = groups[0].rstrip("/") if groups and groups[0] else ""
        return ProbeResult(backend=backend)

    def _probe_zero_theme(self, domain: str, retry: int) -> ProbeResult:
        # for https://github.com/amyouran/v2board-Zero-Theme
        blocked, content = self._fetch_path(domain, suffix="/config.json", retry=retry)
        if blocked:
            return ProbeResult(blocked=True)
        if not content:
            return ProbeResult()

        try:
            data = json.loads(content)
            link = utils.trim(data.get("api_base", ""))
            if not link:
                # for https://github.com/DyAxy/V2B-Theme-Nest
                link = utils.trim(data.get("apiUrl", ""))
            return ProbeResult(backend=utils.extract_domain(url=link, include_protocal=True))
        except Exception:
            return ProbeResult()

    def _probe_buddy(self, domain: str, retry: int) -> ProbeResult:
        # for https://github.com/vlesstop/v2board-theme-buddy
        blocked, content = self._fetch_path(domain, suffix="/config.js", retry=retry)
        if blocked:
            return ProbeResult(blocked=True)

        groups = re.findall(r"\bhost\b:(?:\s+)?['\"](https?://[^'\"\s\r\n]+)['\"]", content, flags=re.I)
        return ProbeResult(backend="" if not groups else utils.trim(groups[0]))

    def _probe_aurora(self, domain: str, retry: int) -> ProbeResult:
        # for https://github.com/krsunm/Aurora
        blocked, content = self._fetch_path(domain, suffix="", retry=retry)
        if blocked:
            return ProbeResult(blocked=True)

        groups = re.findall(r"\bserverUrl\b:(?:\s+)?['\"](https?://[^'\"\s\r\n]+)['\"]", content, flags=re.I)
        return ProbeResult(backend="" if not groups else utils.trim(groups[0]))


class DomainValidator:
    def validate(
        self, url: str, allow_gmail_alias: bool = False, skip_captcha: bool = False, api_prefix: str = ""
    ) -> tuple[bool, str]:
        try:
            if not url:
                return False, ""
            from urlvalidator import isurl

            if not isurl(url):
                return False, ""
            domain = utils.extract_domain(url, include_protocal=True)
            if not domain or not domain.startswith(("http://", "https://")):
                return False, ""

            from crawl.helpers import _check_url_safety

            allowed, reason = _check_url_safety(url)
            if not allowed and reason != "dns_error":
                return False, ""

            requirement = AirPort.get_register_require(domain=url, default=False, api_prefix=api_prefix)
            whitelist = airport._normalize_whitelist(requirement.whitelist)
            blocked = (
                requirement.invite
                or (skip_captcha and requirement.recaptcha)
                or (
                    whitelist
                    and requirement.verify
                    and (not allow_gmail_alias or "gmail.com" not in whitelist)
                )
            )
            return not blocked, requirement.api_prefix
        except Exception:
            return False, ""


class AirportCollector:
    def __init__(
        self,
        sources: Sequence[AirportSource],
        options: CollectOptions,
        resolver: BackendResolver | None = None,
        validator: DomainValidator | None = None,
    ) -> None:
        self.sources = list(sources)
        self.options = options
        self.resolver = resolver or BackendResolver()
        self.validator = validator or DomainValidator()

    @classmethod
    def default(
        cls,
        channel: str | Sequence[str],
        page_num: int,
        options: CollectOptions,
        direct_sub_candidates: set[str] | None = None,
        direct_sub_lock: threading.Lock | None = None,
    ) -> AirportCollector:
        return cls(
            sources=default_sources(
                channel,
                page_num,
                direct_sub_candidates=direct_sub_candidates,
                direct_sub_lock=direct_sub_lock,
            ),
            options=options,
        )

    def collect(self) -> dict[str, AirportRecord]:
        discovered, persisted = self._discover()
        self._persist(persisted)
        resolved = self._resolve(discovered)
        return self._validate(resolved)

    def _discover(self) -> tuple[dict[str, AirportRecord], dict[str, AirportRecord]]:
        discovered: dict[str, AirportRecord] = {}
        persisted: dict[str, AirportRecord] = {}

        def merge_record(target: AirportRecord, incoming: AirportRecord) -> None:
            if incoming.coupon:
                target.coupon = incoming.coupon
            if incoming.invite_code:
                target.invite_code = incoming.invite_code
            if incoming.api_prefix:
                target.api_prefix = incoming.api_prefix
            if incoming.source:
                target.source = incoming.source

        for source in self.sources:
            items = source.crawl(self.options) or []
            for record in items:
                domain = utils.trim(record.domain)
                if not domain:
                    continue
                record.domain = domain
                if not record.source:
                    record.source = source.name
                current = discovered.get(domain)
                if current is None:
                    discovered[domain] = record
                    current = record
                else:
                    merge_record(current, record)
                if source.persist:
                    pcurrent = persisted.get(domain)
                    if pcurrent is None:
                        persisted[domain] = AirportRecord(
                            domain=current.domain,
                            coupon=current.coupon,
                            invite_code=current.invite_code,
                            api_prefix=current.api_prefix,
                            source=current.source,
                        )
                    else:
                        merge_record(pcurrent, record)
        return discovered, persisted

    def _persist(self, records: dict[str, AirportRecord]) -> None:
        save_records(
            records=records,
            filepath=self.options.persist_path,
            delimiter=self.options.delimiter,
            full=False,
        )

    def _resolve(self, records: dict[str, AirportRecord]) -> list[AirportRecord]:
        domains = list(records.keys())
        logger.info(f"[AirPortCollector] fetched {len(domains)} airport, start extracting real routing addresses")
        backends = utils.multi_thread_run(
            func=self.resolver.resolve,
            tasks=domains,
            num_threads=self.options.num_threads,
            show_progress=self.options.display,
        )

        resolved: list[AirportRecord] = []
        for index, backend in enumerate(backends):
            if not backend:
                continue
            origin = records.get(domains[index])
            if origin is None:
                continue
            resolved.append(
                AirportRecord(
                    domain=backend,
                    coupon=origin.coupon,
                    invite_code=origin.invite_code,
                    api_prefix=origin.api_prefix,
                    source=origin.source,
                )
            )
        return resolved

    def _validate(self, records: list[AirportRecord]) -> dict[str, AirportRecord]:
        logger.info("[AirPortCollector] extract real base url finished, start to check it now")
        merged: dict[str, AirportRecord] = {}
        for record in records:
            current = merged.get(record.domain)
            if current is None:
                merged[record.domain] = record
                continue
            if record.coupon:
                current.coupon = record.coupon
            if record.invite_code:
                current.invite_code = record.invite_code
            if record.api_prefix:
                current.api_prefix = record.api_prefix
            if record.source:
                current.source = record.source
        records = list(merged.values())
        tasks = [
            [record.domain, self.options.allow_gmail_alias, self.options.skip_captcha, record.api_prefix]
            for record in records
        ]
        results = utils.multi_thread_run(
            func=self.validator.validate,
            tasks=tasks,
            num_threads=self.options.num_threads,
            show_progress=self.options.display,
        )

        available: dict[str, AirportRecord] = {}
        for index, record in enumerate(records):
            result = results[index] if results and index < len(results) else None
            accepted, api_prefix = result or (False, "")
            if not accepted:
                continue
            record.api_prefix = api_prefix or record.api_prefix
            available[record.domain] = record

        logger.info(f"[AirPortCollector] finished collect airport, availables: {len(available)}")
        return available


def default_sources(
    channel: str | Sequence[str],
    page_num: int,
    direct_sub_candidates: set[str] | None = None,
    direct_sub_lock: threading.Lock | None = None,
) -> list[AirportSource]:
    channels = parse_telegram_channels(channel)
    sources: list[AirportSource] = [
        TelegramSource(
            channel=ch,
            page_num=page_num,
            direct_sub_candidates=direct_sub_candidates,
            direct_sub_lock=direct_sub_lock,
        )
        for ch in channels
    ]
    sources.extend(
        [
            HwanzSource(),
            CcbaoheSource(),
            MaomengSource(),
            AskahhSource(),
            YgpySource(),
        ]
    )
    return sources


def collect_airport(
    channel: str | Sequence[str],
    page_num: int,
    num_threads: int = 64,
    display: bool = True,
    filepath: str = "",
    delimiter: str = "",
    allow_gmail_alias: bool = False,
    skip_captcha: bool = False,
    direct_subs_path: str = "",
) -> dict[str, AirportRecord]:
    options = CollectOptions(
        num_threads=num_threads,
        display=display,
        persist_path=filepath,
        delimiter=delimiter,
        allow_gmail_alias=allow_gmail_alias,
        skip_captcha=skip_captcha,
    )
    direct_candidates: set[str] | None = set() if direct_subs_path else None
    direct_lock: threading.Lock | None = threading.Lock() if direct_subs_path else None
    available = AirportCollector.default(
        channel=channel,
        page_num=page_num,
        options=options,
        direct_sub_candidates=direct_candidates,
        direct_sub_lock=direct_lock,
    ).collect()

    if direct_subs_path:
        valid_subs: list[str] = []
        if direct_candidates:
            candidates = sorted(direct_candidates)
            logger.info(f"[DirectSub] validating {len(candidates)} candidate direct subscription URLs from TG channels")
            checks = utils.multi_thread_run(
                func=probe_direct_sub_url,
                tasks=candidates,
                num_threads=min(16, max(1, len(candidates))),
                show_progress=display,
            )
            valid_subs = [candidates[i] for i, ok in enumerate(checks) if ok]
            logger.info(f"[DirectSub] kept {len(valid_subs)}/{len(candidates)} verified direct subscriptions")
        # R5: 无论是否有有效候选都覆盖写, 避免上一轮残留订阅绕过本轮探测
        utils.write_file(filename=direct_subs_path, lines=valid_subs, overwrite_empty=True)

    return available
