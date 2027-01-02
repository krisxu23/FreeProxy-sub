# -*- coding: utf-8 -*-
"""Merge sharded collect artifacts with health pruning, normalization, cooldown TTL, and incremental domains."""

import argparse
import base64
import glob
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import pool_helpers
import push
import utils
from config.models import StorageItem
from logger import logger

PATH = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
REPO_ROOT = os.path.dirname(PATH)
DATA_BASE = os.path.join(PATH, "data")


def _env_int(name: str, default: int) -> int:
    try:
        text = utils.trim(os.environ.get(name, ""))
        return int(text) if text else default
    except (TypeError, ValueError):
        return default


def parse_gist_link(link: str) -> tuple[str, str]:
    words = utils.trim(link).split("/", maxsplit=1)
    if len(words) != 2:
        return "", ""
    return utils.trim(words[0]), utils.trim(words[1])


def fetch_gist_file(username: str, gist_id: str, token: str, filename: str) -> str:
    if not (username and gist_id and token and filename):
        return ""
    try:
        client = push.PushToGist(token=token)
        url = client.raw_url(item=StorageItem(username=username, gist_id=gist_id, filename=filename))
        return utils.http_get(url=url, timeout=30) or ""
    except Exception as e:
        logger.warning(f"failed to fetch {filename} from gist: {e}")
        return ""


def _read_lines(path: str) -> list[str]:
    if not os.path.exists(path) or not os.path.isfile(path):
        return []
    lines: list[str] = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for ln in f:
            text = utils.trim(ln)
            if text and not text.startswith("#"):
                lines.append(text)
    return lines


def _safe_read_lines(path: str) -> tuple[list[str], bool]:
    try:
        return _read_lines(path), True
    except Exception as e:
        logger.warning(f"failed to read {path}: {e}")
        return [], False


_SHARD_FILES = ("subscribes.txt", "subscribes-extra.txt", "valid-domains.txt", "blocked-domains.txt", "domains.txt")
_REQUIRED_SHARD_FILES = ("subscribes.txt", "valid-domains.txt")


def _collect_shard_lines(
    shards_dir: str, shard_count: int
) -> tuple[dict[str, list[list[str]]], list[int], list[int], list[str], list[str], list[str]]:
    """R2-04: 收集分片文件内容, 对缺失/损坏分片计数后继续合并。"""
    lines_by_name: dict[str, list[list[str]]] = {name: [] for name in _SHARD_FILES}
    missing: list[int] = []
    corrupt: list[int] = []
    corrupt_files: list[str] = []
    extra_shards: list[str] = []
    missing_files: list[str] = []

    def _load_file(fp: str, shard_idx: int | None) -> bool:
        lines, ok = _safe_read_lines(fp)
        if not ok:
            if shard_idx is not None:
                if shard_idx not in corrupt:
                    corrupt.append(shard_idx)
            else:
                corrupt_files.append(fp)
            return False
        lines_by_name[os.path.basename(fp)].append(lines)
        return True

    expected_dirs = [os.path.join(shards_dir, f"shard-{i}") for i in range(shard_count)]
    expected_names = {f"shard-{i}" for i in range(shard_count)}
    has_shard_layout = any(os.path.isdir(d) for d in expected_dirs)
    if not has_shard_layout and os.path.isdir(shards_dir):
        try:
            has_shard_layout = any(
                name.startswith("shard-") and os.path.isdir(os.path.join(shards_dir, name))
                for name in os.listdir(shards_dir)
            )
        except OSError:
            has_shard_layout = False

    if has_shard_layout:
        for i, d in enumerate(expected_dirs):
            if not os.path.isdir(d):
                missing.append(i)
                continue
            present = []
            for name in _SHARD_FILES:
                if os.path.isfile(os.path.join(d, name)):
                    present.append(name)
                elif name in _REQUIRED_SHARD_FILES:
                    missing_files.append(f"shard-{i}/{name}")
            if not present:
                missing.append(i)
                continue
            for name in present:
                _load_file(os.path.join(d, name), i)
        # 收集非分片目录 (如 discovered-domains artifact) 的增量文件, 不计入缺片
        try:
            entries = sorted(os.listdir(shards_dir))
        except OSError:
            entries = []
        for entry in entries:
            extra_dir = os.path.join(shards_dir, entry)
            if not os.path.isdir(extra_dir) or entry in expected_names:
                continue
            if entry.startswith("shard-"):
                suffix = entry.split("-", 1)[1]
                extra_shards.append(suffix or entry)
                logger.warning(f"unexpected shard directory beyond --shard-count: {entry}, merging anyway")
            for name in _SHARD_FILES:
                for fp in sorted(glob.glob(os.path.join(glob.escape(extra_dir), "**", name), recursive=True)):
                    _load_file(fp, None)
        return lines_by_name, missing, corrupt, corrupt_files, extra_shards, missing_files

    # 兼容扁平目录 (非 shard-N 布局): 递归读取, 无法映射到分片编号
    found_any = False
    for name in _SHARD_FILES:
        for fp in sorted(glob.glob(os.path.join(glob.escape(shards_dir), "**", name), recursive=True)):
            if _load_file(fp, None):
                found_any = True
    if not found_any:
        missing = list(range(shard_count))
    return lines_by_name, missing, corrupt, corrupt_files, extra_shards, missing_files


_PROXY_SCHEMES = (
    "vless://", "vmess://", "trojan://", "ss://", "ssr://",
    "hysteria2://", "hy2://", "hysteria://", "tuic://", "anytls://", "socks5://",
)
_NOTICE_STUB_RE = pool_helpers.NOTICE_STUB_RE


def _check_subscription_nodes(text: str) -> tuple[bool, str]:
    stripped = (text or "").lstrip("\ufeff").strip()

    def _check_clash(candidate: str) -> tuple[bool, str] | None:
        names = pool_helpers.clash_proxy_names(candidate)
        if names is None:
            return None
        if not names:
            return False, "empty_proxies"
        if not any(name.strip() and not _NOTICE_STUB_RE.search(name) for name in names):
            return False, "notice_only_stub"
        return True, "ok"

    clash_result = _check_clash(stripped)
    if clash_result is not None:
        return clash_result

    candidate = stripped
    lowered = candidate.lower()
    if not any(sc in lowered for sc in _PROXY_SCHEMES):
        compact = "".join(stripped.split())
        pad = "=" * ((4 - len(compact) % 4) % 4)
        decoded = ""
        try:
            normalized = compact.replace("-", "+").replace("_", "/")
            decoded = base64.b64decode(normalized + pad).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        if decoded:
            clash_result = _check_clash(decoded)
            if clash_result is not None:
                return clash_result
            if any(sc in decoded.lower() for sc in _PROXY_SCHEMES):
                candidate = decoded
            elif _NOTICE_STUB_RE.search(decoded):
                return False, "notice_only_stub"
    lines = [
        ln.strip()
        for ln in candidate.splitlines()
        if any(ln.strip().lower().startswith(sc) for sc in _PROXY_SCHEMES)
    ]
    if not lines:
        if _NOTICE_STUB_RE.search(candidate):
            return False, "notice_only_stub"
        return True, "ok"  # 预览截断或非标准格式交由测活环节处理
    real_count = 0
    for ln in lines:
        if pool_helpers.is_real_uri_line(ln):
            real_count += 1
    if real_count == 0:
        return False, "notice_only_stub"
    return True, "ok"


def cap_subs_per_domain(subs: list[str], max_per_domain: int) -> tuple[list[str], int]:
    if max_per_domain <= 0:
        return subs, 0
    counts: dict[str, int] = {}
    kept: list[str] = []
    dropped = 0
    for u in subs:
        dom = pool_helpers.domain_key(u) or (urllib.parse.urlparse(u).netloc.lower() or "unknown")
        if counts.get(dom, 0) >= max_per_domain:
            dropped += 1
            continue
        counts[dom] = counts.get(dom, 0) + 1
        kept.append(u)
    return kept, dropped


def _load_transient_state(path: str) -> dict:
    """B9: 读取跨轮持久化的临时失败计数 {url: {"count": n, "reason": ..., "last": "YYYY-MM-DD"}}。"""
    if not path or not os.path.exists(path) or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_transient_state(path: str, state: dict) -> None:
    pool_helpers.atomic_write_text(
        path,
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )


def check_sub_health(url: str) -> tuple[bool, str]:
    """Check HTTP status, Subscription-Userinfo expiry/quota, non-empty body, and non-stub nodes."""
    from urlvalidator import check_url_safety

    try:
        allowed, safety = check_url_safety(url)
        if not allowed:
            if safety == "dns_error":
                return True, "transient_dns"
            return False, "unsafe_url"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"{utils.USER_AGENT}; Clash.Meta; Mihomo; Shadowrocket;"},
        )
        deadline = time.monotonic() + 12
        with utils.safe_urlopen(req, timeout=max(1, deadline - time.monotonic()), context=utils.CTX) as resp:
            if resp.status != 200:
                return False, f"HTTP {resp.status}"
            ui = (resp.headers.get("subscription-userinfo") or "").strip()
            if ui:
                from crawl.helpers import _parse_userinfo_number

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
                    return False, "expired"
                total = kv.get("total", 0.0)
                used = kv.get("upload", 0.0) + kv.get("download", 0.0)
                if total > 0 and used >= total * 0.98:
                    return False, f"quota_exhausted({int(used * 100 // total)}%)"
            body = utils.read_response_limited(resp, 2 * 1024 * 1024, deadline=deadline)
            text, decode_status = pool_helpers.decode_response_ex(
                body, resp.headers.get("content-encoding") or ""
            )
            if decode_status == "too_large":
                return True, "transient_decode_too_large"
            if decode_status not in ("ok", "partial"):
                return True, "transient_decode_error"
            stripped = (text or "").lstrip("\ufeff").strip()
            if not stripped:
                return False, "empty_body"
            if pool_helpers.is_html_body(stripped):
                return False, "not_subscription_html"
            if len(stripped) < 20 and not pool_helpers.has_subscription_shape(stripped):
                return False, "empty_body"
            return _check_subscription_nodes(stripped)
    except urllib.error.HTTPError as e:
        if e.code in (408, 429) or 500 <= e.code < 600:
            return True, f"transient_http_{e.code}"
        return False, f"HTTP {e.code}"
    except ssl.SSLCertVerificationError:
        return False, "ssl_cert_error"
    except utils._DeadlineExceeded:
        return True, "transient_timeout"
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            return False, "ssl_cert_error"
        if "SSRF blocked" in str(e):
            return False, "unsafe_url"
        if "DNS resolution failed" in str(e):
            return True, "transient_dns"
        return True, "transient_net"
    except (socket.timeout, TimeoutError, ConnectionError, OSError, http.client.HTTPException):
        return True, "transient_net"
    except Exception as e:
        logger.warning(f"check sub health error, url: {utils.hide(url)}, error: {e}")
        return True, "transient_check_error"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shards-dir", type=str, required=True)
    parser.add_argument("--shard-count", type=int, default=4, help="期望分片数 (缺失/损坏分片计数后继续合并)")
    parser.add_argument("-g", "--gist", type=str, default=os.environ.get("GIST_LINK", ""))
    parser.add_argument("-k", "--key", type=str, default=os.environ.get("GIST_PAT", ""))
    parser.add_argument("--no-push", action="store_true", default=False)
    parser.add_argument("--require-complete-shards", action="store_true", default=False,
                        help="缺片/损坏分片时在写出合并结果与报告后以非零码退出, 阻止发布覆盖上一轮良好状态")
    parser.add_argument("--skip-health-check", action="store_true", default=False)
    parser.add_argument("--block-ttl-days", type=int, default=pool_helpers.DEFAULT_BLOCK_TTL_DAYS)
    parser.add_argument("--max-subs-per-domain", type=int, default=8)
    parser.add_argument(
        "--transient-max-fails",
        type=int,
        default=_env_int("TRANSIENT_PRUNE_THRESHOLD", 5),
        help="连续 N 轮 5xx/429/网络错误后剪除订阅 (跨轮计数持久化到 transient-failures.json)",
    )
    args = parser.parse_args()

    os.makedirs(DATA_BASE, exist_ok=True)
    repo_output = os.path.join(REPO_ROOT, "output", "airport-pool")
    os.makedirs(repo_output, exist_ok=True)
    username, gist_id = parse_gist_link(args.gist)
    token = utils.trim(args.key)

    shard_count = max(1, args.shard_count)
    shard_lines, missing_shards, corrupt_shards, corrupt_files, extra_shards, missing_files = _collect_shard_lines(
        args.shards_dir, shard_count
    )
    partial_shards = bool(missing_shards or corrupt_shards or corrupt_files or extra_shards or missing_files)
    if partial_shards:
        logger.warning(
            f"partial shards: {shard_count - len(missing_shards) - len(corrupt_shards)}/{shard_count} usable "
            f"(missing={missing_shards}, corrupt={corrupt_shards}, corrupt_files={corrupt_files}, "
            f"extra={extra_shards}, missing_files={missing_files}) — continuing merge"
        )
    if args.require_complete_shards and partial_shards:
        logger.error("partial shards detected and --require-complete-shards set; refusing to overwrite repo_output")
        sys.exit(1)

    merged_subs: set[str] = set()
    repo_blocked_lines, _ = _safe_read_lines(os.path.join(repo_output, "blocked-domains.txt"))
    merged_blocked: dict[str, str] = {}
    blocked_display: dict[str, str] = {}
    blocked_dates: dict[str, str] = {}

    def _add_blocked(dom: str, ds: str) -> None:
        key = pool_helpers.domain_key(dom)
        if not key:
            return
        if ds <= blocked_dates.get(key, ""):
            return
        display = pool_helpers.normalize_domain(dom) or dom
        prev_display = blocked_display.get(key)
        if prev_display is not None and prev_display != display:
            merged_blocked.pop(prev_display, None)
        blocked_dates[key] = ds
        blocked_display[key] = display
        merged_blocked[display] = ds

    for dom, ds in pool_helpers.parse_blocked_lines(repo_blocked_lines, ttl_days=args.block_ttl_days).items():
        _add_blocked(dom, ds)

    # Preserve existing repo subscriptions
    repo_sub_lines, _ = _safe_read_lines(os.path.join(repo_output, "subscribes.txt"))
    for s in repo_sub_lines:
        if s.startswith(("http://", "https://")):
            merged_subs.add(s)
    if not merged_subs and username and gist_id and token:
        for line in fetch_gist_file(username, gist_id, token, "subscribes.txt").splitlines():
            s = utils.trim(line)
            if s.startswith(("http://", "https://")):
                merged_subs.add(s)

    # Merge shard + multi-mailbox extra subscriptions
    for name in ("subscribes.txt", "subscribes-extra.txt"):
        for lines in shard_lines[name]:
            for s in lines:
                if s.startswith(("http://", "https://")):
                    merged_subs.add(s)

    # Prune dead / expired / quota-exhausted subscriptions
    sorted_subs = sorted(merged_subs)
    transient_set: set[str] = set()
    transient_path = os.path.join(repo_output, "transient-failures.json")
    if sorted_subs and not args.skip_health_check:
        results = utils.multi_thread_run(
            func=check_sub_health,
            tasks=sorted_subs,
            num_threads=min(16, len(sorted_subs)),
            show_progress=True,
            description="Check sub health",
            default=(True, "transient_check_error"),
        )
        # B9: transient (5xx/429/网络错误) 不再无限期保留: 跨轮累计连续失败次数, 达到阈值后剪除;
        # 任一轮健康即清零, 确定死亡(4xx/过期/空体)的照旧立即剪除且不计数。
        prev_transient = _load_transient_state(transient_path)
        new_transient: dict[str, dict] = {}
        max_fails = max(1, args.transient_max_fails)
        kept, dropped_reasons = [], {}
        for u, res in zip(sorted_subs, results):
            ok, reason = res if isinstance(res, tuple) else (True, "transient_check_error")
            reason = str(reason or "")
            if ok and reason.startswith("transient"):
                prev = prev_transient.get(u)
                try:
                    prev_count = int(prev.get("count", 0)) if isinstance(prev, dict) else 0
                except (TypeError, ValueError):
                    prev_count = 0
                count = prev_count + 1
                if count >= max_fails:
                    dropped_reasons[f"{reason}_consecutive_{count}"] = (
                        dropped_reasons.get(f"{reason}_consecutive_{count}", 0) + 1
                    )
                    continue
                new_transient[u] = {"count": count, "reason": reason, "last": time.strftime("%Y-%m-%d", time.gmtime())}
                kept.append(u)
            elif ok:
                kept.append(u)
            else:
                dropped_reasons[reason] = dropped_reasons.get(reason, 0) + 1
        if dropped_reasons:
            logger.info(f"pruned {len(sorted_subs) - len(kept)} unhealthy subscribes: {dropped_reasons}")
        if new_transient:
            logger.info(f"transient subscribes kept with failure counts (prune at {max_fails}): {len(new_transient)}")
        _save_transient_state(transient_path, new_transient)
        transient_set = set(new_transient.keys())
        sorted_subs = kept
    if not sorted_subs and not args.skip_health_check:
        _save_transient_state(transient_path, {})

    # Cap duplicate subscriptions per domain; prefer healthy subs over transient-failing ones.
    sorted_subs = sorted(sorted_subs, key=lambda u: (u in transient_set, u))
    sorted_subs, capped = cap_subs_per_domain(sorted_subs, args.max_subs_per_domain)
    sorted_subs.sort()
    if capped:
        logger.info(f"capped {capped} excess duplicate subscribes (max {args.max_subs_per_domain}/domain) -> {len(sorted_subs)}")

    # Recompute normalized valid-domains from surviving healthy subscriptions + newly discovered shard entries only.
    valid_display: dict[str, str] = {}
    repo_valid_lines, _ = _safe_read_lines(os.path.join(repo_output, "valid-domains.txt"))
    repo_valid_display: dict[str, str] = {}
    for d in repo_valid_lines:
        key = pool_helpers.domain_key(d)
        if key:
            repo_valid_display.setdefault(key, pool_helpers.normalize_domain(d) or key)
    if args.skip_health_check:
        # When health checks are skipped, retain historical valid-domains entries as-is.
        valid_display.update(repo_valid_display)
    for u in sorted_subs:
        key = pool_helpers.domain_key(u)
        if key:
            valid_display.setdefault(key, repo_valid_display.get(key) or pool_helpers.normalize_domain(u) or key)
    for lines in shard_lines["valid-domains.txt"]:
        for d in lines:
            key = pool_helpers.domain_key(d)
            if key:
                valid_display.setdefault(key, repo_valid_display.get(key) or pool_helpers.normalize_domain(d) or key)
    valid_keys = set(valid_display.keys())
    sorted_domains = sorted(valid_display.values())

    # Merge blocked domains (with 14d TTL) and never block active valid domains
    for lines in shard_lines["blocked-domains.txt"]:
        for dom, ds in pool_helpers.parse_blocked_lines(lines, ttl_days=args.block_ttl_days).items():
            _add_blocked(dom, ds)
    for key in valid_keys:
        blocked_dates.pop(key, None)
        display = blocked_display.pop(key, None)
        if display:
            merged_blocked.pop(display, None)

    # Incremental merge for domains.txt (existing + newly discovered, normalized & minus active cooldowns)
    dom_out = os.path.join(repo_output, "domains.txt")
    domain_records: dict[str, str] = {}

    def _ingest_domain_lines(lines: list[str]) -> None:
        for ln in lines:
            raw_dom = ln.split("\t", 1)[0].split("@#@#", 1)[0].strip()
            key = pool_helpers.domain_key(raw_dom)
            if not key:
                continue
            if key not in domain_records:
                norm = pool_helpers.normalize_domain(raw_dom) or raw_dom
                if "\t" in ln or "@#@#" in ln:
                    rest = ln[len(raw_dom):]
                    domain_records[key] = norm + rest
                else:
                    domain_records[key] = norm

    repo_domain_lines, _ = _safe_read_lines(dom_out)
    _ingest_domain_lines(repo_domain_lines)
    before_dom = len(domain_records)
    for lines in shard_lines["domains.txt"]:
        _ingest_domain_lines(lines)
    if len(domain_records) > before_dom:
        logger.info(f"domains incremental merge: {before_dom} -> {len(domain_records)} (+{len(domain_records) - before_dom})")

    kept_domains = [
        line for key, line in sorted(domain_records.items())
        if key not in blocked_display or key in valid_keys
    ]
    if len(kept_domains) < len(domain_records):
        logger.info(f"pruned {len(domain_records) - len(kept_domains)} cooled-down blocked domains -> {len(kept_domains)}")

    logger.info(
        f"merged: {len(sorted_subs)} healthy subscribes, {len(sorted_domains)} valid domains, "
        f"{len(kept_domains)} active pool domains, {len(merged_blocked)} blocked ({args.block_ttl_days}d TTL)"
    )

    utils.write_file(os.path.join(DATA_BASE, "subscribes.txt"), sorted_subs, overwrite_empty=True)
    utils.write_file(os.path.join(DATA_BASE, "valid-domains.txt"), sorted_domains, overwrite_empty=True)
    utils.write_file(os.path.join(repo_output, "subscribes.txt"), sorted_subs, overwrite_empty=True)
    utils.write_file(os.path.join(repo_output, "valid-domains.txt"), sorted_domains, overwrite_empty=True)
    pool_helpers.atomic_write_text(dom_out, "\n".join(kept_domains) + ("\n" if kept_domains else ""))
    pool_helpers.save_blocked_map(os.path.join(repo_output, "blocked-domains.txt"), merged_blocked)
    report = {
        "shard_count": shard_count,
        "missing_shards": sorted(missing_shards),
        "corrupt_shards": sorted(corrupt_shards),
        "corrupt_files": sorted(corrupt_files),
        "extra_shards": sorted(extra_shards),
        "missing_files": sorted(missing_files),
        "partial_shards": bool(missing_shards or corrupt_shards or corrupt_files or extra_shards or missing_files),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    pool_helpers.atomic_write_text(
        os.path.join(repo_output, "merge-report.json"),
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )
    notes_path = os.path.join(repo_output, "merge-notes.txt")
    if missing_shards or corrupt_shards or corrupt_files or extra_shards or missing_files:
        parts = []
        if missing_shards:
            parts.append("缺失 shard " + ", ".join(str(x) for x in sorted(missing_shards)))
        if corrupt_shards:
            parts.append("损坏 shard " + ", ".join(str(x) for x in sorted(corrupt_shards)))
        if corrupt_files:
            parts.append("损坏文件 " + ", ".join(os.path.basename(x) for x in sorted(corrupt_files)))
        if extra_shards:
            parts.append("额外 shard " + ", ".join(str(x) for x in sorted(extra_shards)))
        if missing_files:
            parts.append("缺失文件 " + ", ".join(sorted(missing_files)))
        pool_helpers.atomic_write_text(
            notes_path,
            f"- ⚠️ 本轮缺片（共 {shard_count} 分片）：" + "；".join(parts) + "\n",
        )
    elif os.path.exists(notes_path):
        try:
            os.remove(notes_path)
        except OSError:
            pass

    for legacy in ("clash.yaml", "singbox.json", "v2ray.txt"):
        p = os.path.join(repo_output, legacy)
        if os.path.exists(p):
            os.remove(p)

    if not args.no_push and gist_id and token:
        files = {
            "subscribes.txt": {"content": "\n".join(sorted_subs), "filename": "subscribes.txt"},
            "valid-domains.txt": {"content": "\n".join(sorted_domains), "filename": "valid-domains.txt"},
        }
        push_client = push.PushToGist(token=token)
        item = StorageItem(gist_id=gist_id, filename="subscribes.txt")
        ok = push_client.push_to(content="", item=item, payload={"files": files}, group="collect-merge")
        logger.info(f"push merged subscribes to gist: {ok}")
        if not ok:
            sys.exit(1)


if __name__ == "__main__":
    main()
