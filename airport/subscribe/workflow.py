# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import json
import os
import re
from copy import deepcopy
from dataclasses import dataclass, field

import pool_helpers
import renewal
import utils
from airport import ANOTHER_API_PREFIX, AirPort
from config.models import NodeInput, ProcessConfig, RenewJob, SiteConfig
from logger import logger
from origin import Origin
from push import PushTo


@dataclass
class TaskConfig:
    name: str
    bin_name: str
    taskid: int = -1
    domain: str = ""
    nodes: NodeInput = field(default_factory=NodeInput)
    index: int = 1
    retry: int = 3
    max_rate: float = 20.0
    renew: RenewJob | None = None
    coupon: str = ""
    rename: str = ""
    exclude: str = ""
    include: str = ""
    check_alive: bool = True
    require_tls: bool = False
    ignore_default_exclude: bool = False
    special_protocols: bool = False
    allow_gmail_alias: bool = False
    skip_captcha: bool = False
    invite_code: str = ""
    api_prefix: str = "/api/v1/"


def execute(task_conf: TaskConfig) -> list[dict[str, object]]:
    if not task_conf or not isinstance(task_conf, TaskConfig):
        return []

    obj = AirPort(
        name=task_conf.name,
        site=task_conf.domain,
        nodes=task_conf.nodes,
        rename=task_conf.rename,
        exclude=task_conf.exclude,
        include=task_conf.include,
        check_alive=task_conf.check_alive,
        coupon=task_conf.coupon,
        api_prefix=task_conf.api_prefix,
    )

    logger.info(f"start fetch proxy: name=[{task_conf.name}]\tid=[{task_conf.index}]\tdomain=[{obj.ref}]")

    # 套餐续期
    if task_conf.renew:
        sub_url = renewal.add_traffic_flow(
            domain=obj.ref,
            job=task_conf.renew,
            jsonify=obj.api_prefix == ANOTHER_API_PREFIX,
        )
        if sub_url and not obj.registed:
            obj.registed = True
            obj.nodes.subscribe = sub_url

    cookie, authorization = "", ""
    if task_conf.nodes.empty() and task_conf.domain:
        cookie, authorization = obj.get_subscribe(
            retry=task_conf.retry,
            allow_gmail_alias=task_conf.allow_gmail_alias,
            skip_captcha=task_conf.skip_captcha,
            invite_code=task_conf.invite_code,
        )

    proxies = obj.parse(
        cookie=cookie,
        auth=authorization,
        retry=task_conf.retry,
        rate=task_conf.max_rate,
        bin_name=task_conf.bin_name,
        require_tls=task_conf.require_tls,
        ignore_exclude=task_conf.ignore_default_exclude,
        special_protocols=task_conf.special_protocols,
        nodes=task_conf.nodes,
    )

    logger.info(
        f"finished fetch proxy: name=[{task_conf.name}]\tid=[{task_conf.index}]\tdomain=[{obj.ref}]\tcount=[{len(proxies)}]"
    )

    return proxies


def executewrapper(task_conf: TaskConfig) -> tuple[int, list[dict[str, object]]]:
    if not task_conf:
        return (-1, [])

    taskid = task_conf.taskid
    try:
        proxies = execute(task_conf=task_conf)
    except Exception as e:
        logger.error(
            f"execute task failed: id=[{taskid}] name=[{getattr(task_conf, 'name', '')}] "
            f"domain=[{getattr(task_conf, 'domain', '')}] error=[{e}]"
        )
        return (taskid, [])
    return (taskid, proxies)


def liveness_fillter(proxies: list[dict[str, object]]) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    if not proxies:
        return [], []

    checks, nochecks = [], []
    for p in proxies:
        if not isinstance(p, dict):
            continue

        item = dict(p)
        liveness = item.pop("liveness", True)
        item.pop("sub", "")
        item.pop("_source_sub", None)
        if liveness:
            checks.append(item)
        else:
            nochecks.append(item)

    return checks, nochecks


DEFAULT_CLEANUP_FILES = ("config.yaml", "raw-proxies.yaml", "generate.ini")


def cleanup(filepath: str = "", filenames: list[str] | None = None) -> None:
    if not filepath:
        return

    names = list(DEFAULT_CLEANUP_FILES) if filenames is None else filenames
    for name in names:
        filename = os.path.join(filepath, name)
        if not os.path.exists(filename) or os.path.isdir(filename):
            continue
        try:
            os.remove(filename)
        except OSError as e:
            logger.warning(f"cleanup failed, file: {filename}, error: {e}")


def dedup_task(tasks: list[TaskConfig]) -> list[TaskConfig]:
    if not tasks:
        return []
    items = []
    for task in tasks:
        if not exists(tasks=items, task=task):
            items.append(task)

    return items


def _node_signature(nodes: NodeInput) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    subs = tuple(sorted(nodes.subscribe_list()))
    uris = tuple(sorted(str(uri) for uri in nodes.uris))
    proxies = tuple(
        sorted(json.dumps(proxy, sort_keys=True, ensure_ascii=False, default=str) for proxy in nodes.proxies)
    )
    return subs, uris, proxies


def _ticket_signature(ticket) -> tuple[object, ...] | None:
    if ticket is None:
        return None
    if isinstance(ticket, dict):
        get = ticket.get
    else:
        def get(key, default=None):
            return getattr(ticket, key, default)
    return (
        bool(get("enable", True)),
        bool(get("auto_reset", False)),
        utils.trim(str(get("subject", "") or "")),
        str(get("message", "") or ""),
        get("level", 1),
    )


def _account_signature(account) -> tuple[object, ...]:
    if account is None:
        return ("", "", None)
    return (utils.trim(account.email), account.password, _ticket_signature(account.ticket))


def _renew_signature(job: RenewJob | None) -> tuple[object, ...] | None:
    if job is None:
        return None
    account = job.account
    return (
        utils.trim(account.email) if account else "",
        account.password if account else "",
        _ticket_signature(account.ticket) if account else None,
        job.plan_id,
        utils.trim(job.package),
        job.method,
        utils.trim(job.coupon_code),
        utils.trim(job.api_prefix),
        bool(job.enable),
    )


def find_existing(tasks: list[TaskConfig], task: TaskConfig) -> TaskConfig | None:
    if not isinstance(task, TaskConfig):
        logger.error(f"[DedupError] need type 'TaskConfig' but got type '{type(task)}'")
        return None
    if not tasks:
        return None

    left = _node_signature(task.nodes)
    left_renew = _renew_signature(task.renew)
    empty = ((), (), ())
    for item in tasks:
        if _renew_signature(item.renew) != left_renew:
            continue
        right = _node_signature(item.nodes)
        if left != empty or right != empty:
            if left == right:
                return item
        elif task.domain == item.domain and task.index == item.index:
            return item
    return None


def _merge_task(item: TaskConfig, task: TaskConfig) -> None:
    if not item.rename:
        item.rename = task.rename
    if task.exclude:
        item.exclude = "|".join([item.exclude, task.exclude]).removeprefix("|")
    if task.include:
        item.include = "|".join([item.include, task.include]).removeprefix("|")


def exists(tasks: list[TaskConfig], task: TaskConfig) -> bool:
    item = find_existing(tasks=tasks, task=task)
    if item is None:
        return False
    _merge_task(item=item, task=task)
    return True


def _subscribe_key(site: SiteConfig) -> str | list[str]:
    subs = site.nodes.subscribe_list()
    if len(subs) <= 1:
        return subs[0] if subs else ""
    return subs


def merge_config(sites: list[SiteConfig]) -> list[SiteConfig]:
    def judge_exists(raw: SiteConfig, target: SiteConfig) -> bool:
        if raw.renew or target.renew:
            if (raw.renew is None) != (target.renew is None):
                return False
            if utils.trim(raw.domain) != utils.trim(target.domain):
                return False
            ra = {a.email for a in (raw.renew.accounts if raw.renew else []) if a.email}
            ta = {a.email for a in (target.renew.accounts if target.renew else []) if a.email}
            if ra and ta:
                return bool(ra & ta)
            return not ra and not ta
        r_sig = _node_signature(raw.nodes)
        t_sig = _node_signature(target.nodes)
        if r_sig[1] or r_sig[2] or t_sig[1] or t_sig[2]:
            return r_sig == t_sig
        rsubs = list(r_sig[0])
        tsubs = list(t_sig[0])
        if not tsubs:
            if rsubs:
                return False
            return utils.trim(raw.domain) == utils.trim(target.domain)
        if not rsubs:
            return False
        rset, tset = set(rsubs), set(tsubs)
        return rset <= tset or tset <= rset

    def _absorb(target: SiteConfig, src: SiteConfig) -> None:
        if src.errors > target.errors:
            target.errors = src.errors
        if src.debut:
            target.debut = True
        if not target.rename:
            target.rename = src.rename
        if src.exclude:
            target.exclude = "|".join([target.exclude, src.exclude]).removeprefix("|")
        if src.include:
            target.include = "|".join([target.include, src.include]).removeprefix("|")
        if src.renew and target.renew:
            existing_by_sig = {_account_signature(a): a for a in target.renew.accounts}
            existing_by_email = {}
            for a in target.renew.accounts:
                existing_by_email.setdefault(utils.trim(a.email), a)
            for account in src.renew.accounts:
                sig = _account_signature(account)
                same = existing_by_sig.get(sig)
                if same is not None:
                    continue
                same_email = existing_by_email.get(utils.trim(account.email))
                if same_email is not None:
                    if same_email.password == account.password:
                        if same_email.ticket is None and account.ticket is not None:
                            same_email.ticket = deepcopy(account.ticket)
                            existing_by_sig[_account_signature(same_email)] = same_email
                        continue
                    target.renew.accounts.append(deepcopy(account))
                    existing_by_sig[sig] = target.renew.accounts[-1]
                    continue
                target.renew.accounts.append(deepcopy(account))
                existing_by_sig[sig] = target.renew.accounts[-1]
                existing_by_email[utils.trim(account.email)] = target.renew.accounts[-1]
            if target.renew.plan_id is None and src.renew.plan_id is not None:
                target.renew.plan_id = src.renew.plan_id
            if not utils.trim(target.renew.package) and utils.trim(src.renew.package):
                target.renew.package = src.renew.package
            if target.renew.method is None and src.renew.method is not None:
                target.renew.method = src.renew.method
            if not utils.trim(target.renew.coupon_code) and utils.trim(src.renew.coupon_code):
                target.renew.coupon_code = src.renew.coupon_code
        merged_subs = sorted(set(target.nodes.subscribe_list()) | set(src.nodes.subscribe_list()))
        if merged_subs:
            target.nodes.subscribe = merged_subs[0] if len(merged_subs) == 1 else merged_subs
        seen_uris = set(str(u) for u in target.nodes.uris)
        for uri in src.nodes.uris:
            if str(uri) not in seen_uris:
                target.nodes.uris.append(deepcopy(uri))
                seen_uris.add(str(uri))
        seen_proxies = {json.dumps(p, sort_keys=True, ensure_ascii=False, default=str) for p in target.nodes.proxies}
        for proxy in src.nodes.proxies:
            sig_p = json.dumps(proxy, sort_keys=True, ensure_ascii=False, default=str)
            if sig_p not in seen_proxies:
                target.nodes.proxies.append(deepcopy(proxy))
                seen_proxies.add(sig_p)

    if not sites:
        return []
    items = []
    for site in sites:
        if not isinstance(site, SiteConfig):
            logger.error(f"[MergeError] need type 'SiteConfig' but got type '{type(site)}'")
            continue

        sub = _subscribe_key(site)
        if isinstance(sub, str):
            site.nodes.subscribe = sub

        found_idx = None
        for idx, item in enumerate(items):
            if judge_exists(raw=site, target=item):
                _absorb(item, site)
                found_idx = idx
                break
        if found_idx is None:
            items.append(site)
            continue
        # Fixpoint transitive merge: absorb any other item that now overlaps items[found_idx].
        merged = items[found_idx]
        changed = True
        while changed:
            changed = False
            i = 0
            while i < len(items):
                if i != found_idx and judge_exists(raw=items[i], target=merged):
                    _absorb(merged, items.pop(i))
                    if i < found_idx:
                        found_idx -= 1
                    changed = True
                    continue
                i += 1
    return items


def refresh(
    config: ProcessConfig, push: PushTo, alives: dict[str, bool] | None, filepath: str = "", skip_remark: bool = False
) -> None:
    if not isinstance(config, ProcessConfig) or not isinstance(push, PushTo):
        logger.error("[UpdateError] cannot update remote config because content is empty")
        return

    invalidsubs = None if (skip_remark or not alives) else [k for k, v in alives.items() if not v]
    if invalidsubs and config.crawl:
        crawledsub = config.crawl.persist.subscribe
        threshold = max(config.crawl.max_fails, 1)
        pushconf = config.storage.items.get(crawledsub)
        if push.validate(item=pushconf):
            try:
                url = push.raw_url(item=pushconf)
                content = utils.http_get(url=url)
                data = json.loads(content)
                if not isinstance(data, dict):
                    raise ValueError("crawled remark content is not a JSON object")
                count = 0
                for sub in invalidsubs:
                    record = data.pop(sub, None)
                    if not isinstance(record, dict):
                        continue
                    try:
                        errors = int(record.get("errors", 0)) + 1
                    except (TypeError, ValueError):
                        errors = 1
                    count += 1
                    if errors <= threshold and standard_sub(url=sub):
                        record["errors"] = errors
                        data[sub] = record
                if count > 0:
                    content = json.dumps(data)
                    ok = push.push_to(content=content, item=pushconf, group="crawled-remark")
                    if not ok:
                        logger.error("[UpdateError] push crawled remark failed")
                    logger.info(f"[UpdateInfo] found {count} invalid crawled subscriptions")
            except Exception:
                logger.error("[UpdateError] remark invalid crawled subscriptions failed")

    if not config.update.enable:
        logger.debug("[UpdateError] skip update remote config because enable=[False]")
        return

    if not push.validate(item=config.update.item):
        logger.error("[UpdateError] update config is invalidate")
        return

    sites_conf = merge_config(sites=config.sites)
    if alives:
        sites = []
        for item in sites_conf:
            if not item.enable:
                sites.append(item)
                continue
            sub = _subscribe_key(item)
            source = item.origin
            if (
                source in [Origin.TEMPORARY.name, Origin.OWNED.name]
                or isinstance(sub, list)
                or (isinstance(sub, str) and sub and alives.get(sub, False))
            ):
                item.errors = 0
                item.debut = False
                sites.append(item)
                continue
            if not isinstance(sub, str) or not sub or sub not in alives:
                sites.append(item)
                continue
            expire = Origin.get_expire(source)
            item.errors += 1
            if item.errors < expire and not item.debut:
                item.debut = False
                sites.append(item)
        config.sites = sites
        sites_conf = sites

    if not sites_conf:
        logger.error("[UpdateError] skip update remote config because sites is empty")
        return

    content = json.dumps(config.to_dict())
    if filepath:
        pool_helpers.atomic_write_text(filepath, content)

    ok = push.push_to(content=content, item=config.update.item, group="update")
    if not ok:
        logger.error("[UpdateError] push updated config failed")


def standard_sub(url: str) -> bool:
    regex = (
        r"https?://(?:[a-zA-Z0-9\u4e00-\u9fa5\-]+\.)+[a-zA-Z0-9\u4e00-\u9fa5\-]+(?::\d{1,5})?"
        r"(?:(?:(?:/index\.php)?/api/v1/client/subscribe\?token=[a-zA-Z0-9_-]{8,128}(?:&[^\s#]*)?)"
        r"|(?:/link/[a-zA-Z0-9]+\?(?:sub|mu|clash)=\d+(?:&[^\s#]*)?)"
        r"|(?:/(?:s|sub)/[a-zA-Z0-9_-]{8,128}(?:\?[^\s#]*)?))"
    )
    return re.fullmatch(regex, url, flags=re.I) is not None
