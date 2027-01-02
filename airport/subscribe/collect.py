# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import argparse
import inspect
import itertools
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time

import executable
import pipeline
import pool_helpers
import push
import utils
import workflow
import yaml
from airport import AirPort
from config.models import NodeInput, SiteConfig, StorageItem
from crawl.helpers import check_status, naming_task
from discovery import DEFAULT_TELEGRAM_CHANNELS, AirportRecord, collect_airport, parse_records, save_records
from logger import logger
from urlvalidator import isurl
from workflow import TaskConfig

import clash
import subconverter

PATH = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
REPO_ROOT = os.path.dirname(PATH)

DATA_BASE = os.path.join(PATH, "data")
AIRPORT_OUTPUT = os.path.join(REPO_ROOT, "output", "airport-pool")


def _domain_key(raw: str) -> str:
    fn = getattr(pool_helpers, "domain_key", None)
    if callable(fn):
        try:
            return fn(raw) or ""
        except Exception:
            pass
    norm = pool_helpers.normalize_domain(raw)
    if not norm:
        return ""
    return norm.split("://", 1)[-1]


def _keep_subscription(result: object) -> bool:
    return bool(result) and not result[1]


def _allocate_port() -> int:
    fn = getattr(clash, "allocate_port", None)
    if callable(fn):
        try:
            return int(fn())
        except Exception:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


_MAX_TEXT_FILE_BYTES = 16 * 1024 * 1024


def _read_text_file(path: str) -> str:
    try:
        size = os.path.getsize(path)
        if size > _MAX_TEXT_FILE_BYTES:
            logger.warning(f"file too large, truncated: {path}, size: {size}")
        with open(path, "rb") as handle:
            raw = handle.read(_MAX_TEXT_FILE_BYTES)
    except OSError as e:
        logger.warning(f"failed to read file {path}: {e}")
        return ""
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def assign(
    bin_name: str,
    domains_file: str = "",
    overwrite: bool = False,
    pages: int = sys.maxsize,
    allow_gmail_alias: bool = False,
    display: bool = True,
    num_threads: int = 0,
    **kwargs: object,
) -> list[TaskConfig]:
    def load_exist(username: str, gist_id: str, access_token: str, filename: str) -> list[str]:
        if not filename:
            return []

        subscriptions = set()

        pattern = r"^https?:\/\/[^\s]+"
        local_file = os.path.join(DATA_BASE, filename)
        if os.path.exists(local_file) and os.path.isfile(local_file):
            items = re.findall(pattern, _read_text_file(local_file), flags=re.M)
            if items:
                subscriptions.update(items)

        if username and gist_id and access_token:
            push_tool = push.PushToGist(token=access_token)
            url = push_tool.raw_url(item=StorageItem(username=username, gist_id=gist_id, filename=filename))

            content = (utils.http_get(url=url, timeout=30) or "").lstrip("\ufeff")
            items = re.findall(pattern, content, flags=re.M)
            if items:
                subscriptions.update(items)

        logger.info("start checking whether existing subscriptions have expired")

        # 过滤已过期订阅并返回
        links = list(subscriptions)
        results = utils.multi_thread_run(
            func=check_status,
            tasks=links,
            num_threads=num_threads,
            show_progress=display,
        )

        return [
            links[i]
            for i in range(len(links))
            if results and i < len(results) and _keep_subscription(results[i])
        ]

    subscribes_file = utils.trim(kwargs.get("subscribes_file", ""))
    access_token = utils.trim(kwargs.get("access_token", ""))
    gist_id = utils.trim(kwargs.get("gist_id", ""))
    username = utils.trim(kwargs.get("username", ""))
    skip_captcha = kwargs.get("skip_captcha", False)

    # 加载已有订阅
    subscriptions = (
        []
        if kwargs.get("skip_existing_subs", False)
        else load_exist(username, gist_id, access_token, subscribes_file)
    )
    logger.info(f"load exists subscription finished, count: {len(subscriptions)}")

    # 是否允许特殊协议
    special_protocols = AirPort.enable_special_protocols()

    tasks = (
        [
            TaskConfig(
                name=utils.random_chars(length=8),
                nodes=NodeInput(subscribe=x),
                bin_name=bin_name,
                special_protocols=special_protocols,
            )
            for x in subscriptions
            if x
        ]
        if subscriptions
        else []
    )

    # 仅更新已有订阅
    if tasks and kwargs.get("refresh", False):
        logger.info("skip registering new accounts, will use existing subscriptions for refreshing")
        return tasks

    records: dict[str, AirportRecord] = {}
    delimiter = "@#@#"
    domains_file = utils.trim(domains_file)
    if not domains_file:
        domains_file = "domains.txt"

    # 加载已有站点列表（本地 data/ 优先，其次仓库 output/，缺失时从 Gist 拉取）
    fullpath = os.path.join(DATA_BASE, domains_file)
    repo_domains = os.path.join(AIRPORT_OUTPUT, domains_file)
    if os.path.exists(fullpath) and os.path.isfile(fullpath):
        records.update(parse_records(content=_read_text_file(fullpath), delimiter=delimiter))
    if not records and os.path.exists(repo_domains) and os.path.isfile(repo_domains):
        records.update(parse_records(content=_read_text_file(repo_domains), delimiter=delimiter))
        if records:
            logger.info(f"loaded {len(records)} domains from output/{domains_file}")
    if not records and username and gist_id and access_token:
        try:
            push_tool = push.PushToGist(token=access_token)
            url = push_tool.raw_url(item=StorageItem(username=username, gist_id=gist_id, filename=domains_file))
            content = (utils.http_get(url=url, timeout=30) or "").lstrip("\ufeff")
            if content:
                records.update(parse_records(content=content, delimiter=delimiter))
                if records:
                    logger.info(f"loaded {len(records)} domains from gist {domains_file}")
        except Exception as e:
            logger.warning(f"failed to load {domains_file} from gist: {e}")

    # 爬取新站点列表
    skip_discover = bool(kwargs.get("skip_discover", False))
    if not skip_discover and (not records or overwrite):
        tg_channels = os.environ.get("TG_DISCOVER_CHANNELS", "").strip() or ",".join(DEFAULT_TELEGRAM_CHANNELS)
        crawled = collect_airport(
            channel=tg_channels,
            page_num=pages,
            num_threads=num_threads,
            allow_gmail_alias=allow_gmail_alias,
            display=display,
            filepath=os.path.join(DATA_BASE, "coupons.txt"),
            delimiter=delimiter,
            skip_captcha=skip_captcha,
            direct_subs_path=os.path.join(DATA_BASE, "subscribes-extra.txt"),
        )

        if crawled:
            for domain, incoming in crawled.items():
                current = records.get(domain)
                if current is None:
                    records[domain] = incoming
                else:
                    if incoming.coupon:
                        current.coupon = incoming.coupon
                    if incoming.invite_code:
                        current.invite_code = incoming.invite_code
                    if incoming.api_prefix:
                        current.api_prefix = incoming.api_prefix
            overwrite = True

    # 加载自定义机场列表
    customize_link = utils.trim(kwargs.get("customize_link", ""))
    if customize_link:
        if isurl(customize_link):
            records.update(parse_records(content=utils.http_get(url=customize_link), delimiter=delimiter))
        else:
            local_file = os.path.join(DATA_BASE, customize_link)
            if local_file != fullpath and os.path.exists(local_file) and os.path.isfile(local_file):
                records.update(parse_records(content=_read_text_file(local_file), delimiter=delimiter))

    if not records:
        logger.error("cannot collect any new airport for free use")
        return tasks

    if overwrite:
        save_records(records=records, filepath=fullpath, delimiter=delimiter, full=True)

    # 归一化域名（去掉 www.）并去重，避免同一机场被分到多个分片重复注册
    normalized_records: dict[str, AirportRecord] = {}
    key_to_display: dict[str, str] = {}
    for d, rec in records.items():
        key = _domain_key(d) or d
        display = pool_helpers.normalize_domain(d) or d
        if key not in key_to_display:
            rec.domain = display
            normalized_records[display] = rec
            key_to_display[key] = display
        else:
            existing = normalized_records[key_to_display[key]]
            if not existing.coupon and rec.coupon:
                existing.coupon = rec.coupon
            if not existing.invite_code and rec.invite_code:
                existing.invite_code = rec.invite_code
            if not existing.api_prefix and rec.api_prefix:
                existing.api_prefix = rec.api_prefix
    if len(normalized_records) < len(records):
        logger.info(f"normalized domains: {len(records)} -> {len(normalized_records)}")
    records = normalized_records

    # 过滤冷却期内的硬死站域名（14 天自动过期重检，保护历史 valid-domains.txt）
    blocked_map: dict[str, str] = {}
    for bpath in (os.path.join(AIRPORT_OUTPUT, "blocked-domains.txt"), os.path.join(DATA_BASE, "blocked-domains.txt")):
        try:
            blocked_map.update(pool_helpers.load_blocked_map(bpath))
        except Exception as e:
            logger.warning(f"failed to load blocked domains from {bpath}: {e}")
    blocked_set = {_domain_key(k) for k in blocked_map if _domain_key(k)}
    for valid_path in (
        os.path.join(AIRPORT_OUTPUT, "valid-domains.txt"),
        os.path.join(DATA_BASE, "valid-domains.txt"),
    ):
        if os.path.exists(valid_path) and os.path.isfile(valid_path):
            try:
                valid_norms = {_domain_key(ln) for ln in _read_text_file(valid_path).splitlines() if ln.strip()}
                blocked_set.difference_update(v for v in valid_norms if v)
            except Exception as e:
                logger.warning(f"failed to load valid domains from {valid_path}: {e}")
    if blocked_set:
        before = len(records)
        records = {d: r for d, r in records.items() if _domain_key(d) not in blocked_set}
        if len(records) < before:
            logger.info(f"pruned {before - len(records)} blocked domains (14d cooldown), remaining: {len(records)}")

    if kwargs.get("discover_only", False):
        logger.info(f"discover-only finished, total domains: {len(records)}")
        return []

    # 矩阵分片：按域名排序后切片，避免多 Runner 重复注册同一站点
    shard_count = max(1, int(kwargs.get("shard_count", 1) or 1))
    shard_index = max(0, int(kwargs.get("shard_index", 0) or 0))
    if shard_count > 1:
        sorted_domains = sorted(records.keys())
        picked = set(sorted_domains[shard_index::shard_count])
        records = {d: r for d, r in records.items() if d in picked}
        logger.info(f"shard {shard_index}/{shard_count}: assigned {len(records)} domains")

    retry = max(1, int(kwargs.get("retry", 2) or 2))
    sites = []
    for domain, record in records.items():
        name = naming_task(url=domain)
        sites.append(
            SiteConfig(
                name=name,
                domain=domain,
                coupon=record.coupon,
                invite_code=record.invite_code,
                api_prefix=record.api_prefix or "/api/v1/",
                skip_captcha=skip_captcha,
            )
        )

    assigned, _ = pipeline.assign_sites(
        sites=sites,
        groups={},
        retry=retry,
        bin_name=bin_name,
        allow_gmail_alias=allow_gmail_alias,
    )
    tasks.extend(assigned)
    return tasks


def _env_int(name: str, default: int) -> int:
    try:
        text = utils.trim(os.environ.get(name, ""))
        return int(text) if text else default
    except (TypeError, ValueError):
        return default


def _write_empty_dump_raw(subscribes_file: str) -> None:
    os.makedirs(DATA_BASE, exist_ok=True)
    utils.write_file(filename=os.path.join(DATA_BASE, subscribes_file), lines=[], overwrite_empty=True)
    utils.write_file(filename=os.path.join(DATA_BASE, "valid-domains.txt"), lines=[], overwrite_empty=True)


def aggregate(args: argparse.Namespace) -> None:
    def parse_gist_link(link: str) -> tuple[str, str]:
        # 提取 gist 用户名及 id
        words = utils.trim(link).split("/", maxsplit=1)
        if len(words) != 2:
            logger.error(f"cannot extract username and gist id due to invalid github gist link")
            return "", ""

        return utils.trim(words[0]), utils.trim(words[1])

    try:
        clash_bin, subconverter_bin = executable.which_bin()
    except RuntimeError as e:
        logger.error(f"cannot locate required binaries: {e}")
        sys.exit(1)
    display = not args.invisible
    workspace = os.path.join(PATH, "clash")

    def cleanup_workspace() -> None:
        workflow.cleanup(workspace, ["config.yaml"])
        workflow.cleanup(os.path.join(PATH, "subconverter"), ["generate.ini"])

    try:
        subscribes_file = "subscribes.txt"
        access_token = utils.trim(args.key)
        username, gist_id = parse_gist_link(args.gist)

        tasks = assign(
            bin_name=subconverter_bin,
            domains_file="domains.txt",
            overwrite=args.overwrite,
            pages=args.pages,
            allow_gmail_alias=args.easygoing,
            display=display,
            num_threads=args.num,
            refresh=args.refresh,
            skip_captcha=args.skip_captcha,
            username=username,
            gist_id=gist_id,
            access_token=access_token,
            subscribes_file=subscribes_file,
            customize_link=args.custom_sites,
            skip_discover=args.skip_discover,
            discover_only=args.discover_only,
            skip_existing_subs=args.skip_existing_subs,
            shard_index=args.shard_index,
            shard_count=args.shard_count,
            retry=args.retry,
        )

        if args.discover_only:
            domains_path = os.path.join(DATA_BASE, "domains.txt")
            if not args.no_push and gist_id and access_token and os.path.exists(domains_path):
                content = utils.trim(_read_text_file(domains_path))
                if content:
                    push_client = push.PushToGist(token=access_token)
                    item = StorageItem(gist_id=gist_id, filename="domains.txt")
                    ok = push_client.push_to(
                        content="",
                        item=item,
                        payload={"files": {"domains.txt": {"content": content, "filename": "domains.txt"}}},
                        group="discover",
                    )
                    logger.info(f"upload domains.txt to gist: {ok}")
            sys.exit(0)

        if not tasks:
            logger.error("cannot found any valid config, exit")
            sys.exit(0)

        # 已有订阅已经做过过期检查，无需再测
        old_subscriptions = set()
        for task in tasks:
            old_subscriptions.update(task.nodes.subscribe_list())

        logger.info(f"start generate subscribes information, tasks: {len(tasks)}")
        generate_conf = os.path.join(PATH, "subconverter", "generate.ini")
        if os.path.exists(generate_conf) and os.path.isfile(generate_conf):
            os.remove(generate_conf)

        results = pipeline.execute_tasks(tasks, num_threads=args.threads)
        proxies = list(itertools.chain.from_iterable([x[1] for x in results if x]))

        if len(proxies) == 0:
            logger.error("exit because cannot fetch any proxy node")
            if args.dump_raw:
                _write_empty_dump_raw(subscribes_file)
            cleanup_workspace()
            sys.exit(0)

        nodes = []

        if args.skip:
            nodes = clash.filter_proxies(proxies).get("proxies", [])
        else:
            binpath = os.path.join(workspace, clash_bin)
            confif_file = "config.yaml"
            controller_port = _allocate_port()
            mixed_port = _allocate_port()
            for _ in range(5):
                if mixed_port != controller_port:
                    break
                mixed_port = _allocate_port()
            if mixed_port == controller_port:
                mixed_port = controller_port + 1 if controller_port < 65535 else controller_port - 1
            controller = f"127.0.0.1:{controller_port}"
            supports_ports = False
            try:
                parameters = inspect.signature(clash.generate_config).parameters
                supports_ports = ("controller" in parameters and "mixed_port" in parameters) or any(
                    item.kind == inspect.Parameter.VAR_KEYWORD for item in parameters.values()
                )
            except (TypeError, ValueError):
                supports_ports = False
            if supports_ports:
                proxies = clash.generate_config(
                    workspace,
                    list(proxies),
                    confif_file,
                    controller=controller,
                    mixed_port=mixed_port,
                )
            else:
                proxies = clash.generate_config(workspace, list(proxies), confif_file)
                controller = clash.EXTERNAL_CONTROLLER

            # 可执行权限
            try:
                utils.chmod(binpath)
            except Exception as e:
                logger.error(f"cannot prepare clash binary {binpath}: {e}")
                cleanup_workspace()
                sys.exit(1)

            logger.info(f"startup clash now, workspace: {workspace}, config: {confif_file}")
            try:
                process = subprocess.Popen(
                    [
                        binpath,
                        "-d",
                        workspace,
                        "-f",
                        os.path.join(workspace, confif_file),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception as e:
                logger.error(f"cannot start clash process: {e}")
                cleanup_workspace()
                sys.exit(1)
            logger.info(f"clash start success, begin check proxies, num: {len(proxies)}")

            controller_failed = False
            try:
                host, _, port = controller.partition(":")
                deadline = time.monotonic() + 15
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    if utils.http_get(
                        url=f"http://{controller}/version",
                        retry=1,
                        timeout=0.5,
                        allow_local_controller=True,
                    ):
                        ready = True
                        break
                    time.sleep(0.2)
                if not ready:
                    # R4-08: 控制器未就绪时不再对全量代理空跑 check (结果必为空)
                    # R5: 这是运行故障而非正常空分片, 以非 0 退出码上报给 CI
                    controller_failed = True
                    masks = []
                else:
                    params = [
                        [p, controller, 5000, args.url, args.delay, False]
                        for p in proxies
                        if isinstance(p, dict)
                    ]

                    masks = utils.multi_thread_run(
                        func=clash.check,
                        tasks=params,
                        num_threads=args.num,
                        show_progress=display,
                    )
            finally:
                try:
                    process.terminate()
                    process.wait(timeout=5)
                except Exception:
                    try:
                        process.kill()
                        process.wait(timeout=3)
                    except Exception:
                        logger.error("terminate clash process error")

            if controller_failed:
                logger.error("clash external controller not ready before timeout")
                cleanup_workspace()
                sys.exit(1)

            nodes = [
                proxies[i]
                for i in range(len(proxies))
                if masks and i < len(masks) and masks[i]
            ]

        if len(nodes) <= 0:
            logger.error("cannot fetch any proxy")
            if args.dump_raw:
                _write_empty_dump_raw(subscribes_file)
            cleanup_workspace()
            sys.exit(0)

        subscriptions = set()
        for p in proxies:
            if not isinstance(p, dict):
                continue
            # 移除无用的标记
            p.pop("liveness", None)

            sub = p.pop("sub", "")
            if sub:
                subscriptions.add(sub)
        for p in nodes:
            if not isinstance(p, dict):
                continue
            p.pop("liveness", None)
            p.pop("sub", None)

        data = {"proxies": nodes}
        urls = list(subscriptions)
        source = "proxies.yaml"

        # 如果文件夹不存在则创建
        os.makedirs(DATA_BASE, exist_ok=True)

        extra_subs_path = os.path.join(DATA_BASE, "subscribes-extra.txt")
        if os.path.exists(extra_subs_path):
            subscriptions.update(
                ln.strip()
                for ln in _read_text_file(extra_subs_path).splitlines()
                if ln.strip().startswith(("http://", "https://"))
            )
        urls = sorted(subscriptions)

        # 分片模式：导出原始代理与订阅清单，跳过单分片 subconverter 与 Gist 上传
        if args.dump_raw:
            raw_path = os.path.join(DATA_BASE, "raw-proxies.yaml")
            with open(raw_path, "w+", encoding="utf8") as f:
                yaml.add_representer(clash.QuotedStr, clash.quoted_scalar)
                yaml.dump(data, f, allow_unicode=True)
            utils.write_file(filename=os.path.join(DATA_BASE, subscribes_file), lines=urls, overwrite_empty=True)
            domains = sorted({pool_helpers.normalize_domain(x) for x in urls if pool_helpers.normalize_domain(x)})
            utils.write_file(filename=os.path.join(DATA_BASE, "valid-domains.txt"), lines=domains, overwrite_empty=True)
            logger.info(f"dump-raw finished: {len(nodes)} proxies, {len(urls)} subscribes -> {DATA_BASE}")
            cleanup_workspace()
            return

        supplier = os.path.join(PATH, "subconverter", source)
        if os.path.exists(supplier) and os.path.isfile(supplier):
            os.remove(supplier)

        with open(supplier, "w+", encoding="utf8") as f:
            yaml.add_representer(clash.QuotedStr, clash.quoted_scalar)
            yaml.dump(data, f, allow_unicode=True)

        if os.path.exists(generate_conf) and os.path.isfile(generate_conf):
            os.remove(generate_conf)

        targets, records = [], {}
        for target in args.targets:
            target = utils.trim(target).lower()
            convert_name = f'convert_{target.replace("&", "_").replace("=", "_")}'

            filename = subconverter.get_filename(target=target)
            list_only = False if target == "v2ray" or target == "mixed" or "ss" in target else not args.all
            targets.append((convert_name, filename, target, list_only, args.ignore_default_filters))

        for t in targets:
            success = subconverter.generate_conf(generate_conf, t[0], source, t[1], t[2], True, t[3], t[4])
            if not success:
                logger.error(f"cannot generate subconverter config file for target: {t[2]}")
                continue

            if subconverter.convert(binname=subconverter_bin, artifact=t[0]):
                filepath = os.path.join(DATA_BASE, t[1])
                source_file = os.path.join(PATH, "subconverter", t[1])
                if not os.path.exists(source_file):
                    logger.error(f"converted artifact not found: {source_file}")
                    continue
                try:
                    shutil.move(source_file, filepath)
                except OSError as e:
                    logger.error(f"cannot move converted artifact {source_file} -> {filepath}: {e}")
                    continue

                records[t[1]] = filepath

        if len(records) > 0:
            os.remove(supplier)
        else:
            logger.error(f"all targets convert failed, you can view the temporary file: {supplier}")
            cleanup_workspace()
            sys.exit(1)

        logger.info(f"found {len(nodes)} proxies, save it to {list(records.values())}")

        life, traffic = max(0, args.life), max(0, args.flow)
        if life > 0 or traffic > 0:
            # 过滤出新的订阅并检查剩余流量和过期时间是否满足要求
            new_subscriptions = [x for x in urls if x not in old_subscriptions]

            tasks = [[x, 2, traffic, life, 0, False] for x in new_subscriptions]
            results = utils.multi_thread_run(
                func=check_status,
                tasks=tasks,
                num_threads=args.num,
                show_progress=display,
            )

            total = len(urls)

            # 筛选出为符合要求的订阅
            urls = [
                new_subscriptions[i]
                for i in range(len(new_subscriptions))
                if results and i < len(results) and _keep_subscription(results[i])
            ]
            discard = len(tasks) - len(urls)

            # 合并新老订阅
            urls.extend(list(old_subscriptions))

            logger.info(f"filter subscriptions finished, total: {total}, found: {len(urls)}, discard: {discard}")

        urls = sorted(set(urls))
        utils.write_file(filename=os.path.join(DATA_BASE, subscribes_file), lines=urls, overwrite_empty=True)
        domains = sorted({pool_helpers.normalize_domain(x) for x in urls if pool_helpers.normalize_domain(x)})

        # 保存实际可使用的网站列表
        utils.write_file(filename=os.path.join(DATA_BASE, "valid-domains.txt"), lines=domains, overwrite_empty=True)

        # 如有必要，上传至 Gist
        if not args.no_push and gist_id and access_token:
            files, item = {}, StorageItem(gist_id=gist_id, filename=list(records.keys())[0])

            for k, v in records.items():
                if os.path.exists(v) and os.path.isfile(v):
                    lines = utils.trim(_read_text_file(v))
                    if lines:
                        files[k] = {"content": lines, "filename": k}

            if urls:
                files[subscribes_file] = {"content": "\n".join(urls), "filename": subscribes_file}

            domains_path = os.path.join(DATA_BASE, "domains.txt")
            if os.path.exists(domains_path) and os.path.isfile(domains_path):
                dom_text = utils.trim(_read_text_file(domains_path))
                if dom_text:
                    files["domains.txt"] = {"content": dom_text, "filename": "domains.txt"}

            if files:
                push_client = push.PushToGist(token=access_token)

                # 上传
                success = push_client.push_to(content="", item=item, payload={"files": files}, group="collect")
                if success:
                    logger.info(f"upload proxies and subscriptions to gist successed")
                else:
                    logger.error(f"upload proxies and subscriptions to gist failed")
                    cleanup_workspace()
                    sys.exit(1)

        # 清理工作空间
        cleanup_workspace()

    finally:
        cleanup_workspace()

class CustomHelpFormatter(argparse.HelpFormatter):
    def _format_action_invocation(self, action: argparse.Action) -> str:
        if action.choices:
            parts = []
            if action.option_strings:
                parts.extend(action.option_strings)

                # 移除使用帮助信息中 -t 或 --targets 附带的过长的可选项信息
                if action.nargs != 0 and action.option_strings != ["-t", "--targets"]:
                    default = action.dest.upper()
                    args_string = self._format_args(action, default)
                    parts[-1] += " " + args_string
            else:
                args_string = self._format_args(action, action.dest)
                parts.append(args_string)
            return ", ".join(parts)
        else:
            return super()._format_action_invocation(action)


if __name__ == "__main__":
    env_parser = argparse.ArgumentParser(add_help=False)
    env_parser.add_argument(
        "--environment",
        type=str,
        default=".env",
        help="environment file name",
    )
    env_args, _ = env_parser.parse_known_args()
    utils.load_dotenv(env_args.environment)

    parser = argparse.ArgumentParser(formatter_class=CustomHelpFormatter, parents=[env_parser])
    parser.add_argument(
        "-a",
        "--all",
        dest="all",
        action="store_true",
        default=False,
        help="generate full configuration for clash",
    )

    parser.add_argument(
        "-c",
        "--skip-captcha",
        dest="skip_captcha",
        action="store_true",
        default=False,
        help="discard candidate sites that may require human-authentication",
    )

    parser.add_argument(
        "-d",
        "--delay",
        type=int,
        required=False,
        default=5000,
        help="proxies max delay allowed",
    )

    parser.add_argument(
        "-e",
        "--easygoing",
        dest="easygoing",
        action="store_true",
        default=False,
        help="try registering with a gmail alias when you encounter a whitelisted mailbox",
    )

    parser.add_argument(
        "-f",
        "--flow",
        type=int,
        required=False,
        default=0,
        help="remaining traffic available for use, unit: GB",
    )

    parser.add_argument(
        "-g",
        "--gist",
        type=str,
        required=False,
        default=os.environ.get("GIST_LINK", ""),
        help="github username and gist id, separated by '/'",
    )

    parser.add_argument(
        "-i",
        "--invisible",
        dest="invisible",
        action="store_true",
        default=False,
        help="don't show check progress bar",
    )

    parser.add_argument(
        "-k",
        "--key",
        type=str,
        required=False,
        default=os.environ.get("GIST_PAT", ""),
        help="github personal access token for editing gist",
    )

    parser.add_argument(
        "-l",
        "--life",
        type=int,
        required=False,
        default=0,
        help="remaining life time, unit: hours",
    )

    parser.add_argument(
        "-n",
        "--num",
        type=int,
        required=False,
        default=64,
        help="threads num for check proxy",
    )

    parser.add_argument(
        "-o",
        "--overwrite",
        dest="overwrite",
        action="store_true",
        default=False,
        help="overwrite domains",
    )

    parser.add_argument(
        "-p",
        "--pages",
        type=int,
        required=False,
        default=sys.maxsize,
        help="max page number when crawling telegram",
    )

    parser.add_argument(
        "-r",
        "--refresh",
        dest="refresh",
        action="store_true",
        default=False,
        help="refresh and remove expired proxies with existing subscriptions",
    )

    parser.add_argument(
        "-s",
        "--skip",
        dest="skip",
        action=argparse.BooleanOptionalAction,
        default=utils.env_bool("SKIP_ALIVE_CHECK", False),
        help="skip usability checks",
    )

    parser.add_argument(
        "-t",
        "--targets",
        nargs="+",
        choices=subconverter.CONVERT_TARGETS,
        default=["clash", "v2ray", "singbox"],
        help=f"choose one or more generated profile type. default to clash, v2ray and singbox. supported: {subconverter.CONVERT_TARGETS}",
    )

    parser.add_argument(
        "-u",
        "--url",
        type=str,
        required=False,
        default="https://www.google.com/generate_204",
        help="test url",
    )

    parser.add_argument(
        "-v",
        "--ignore-default-filters",
        dest="ignore_default_filters",
        action="store_true",
        default=False,
        help="ignoring default proxies filter rules",
    )

    parser.add_argument(
        "-y",
        "--custom-sites",
        type=str,
        required=False,
        default=os.environ.get("CUSTOMIZE_LINK", ""),
        help="the url to the list of airports that you maintain yourself",
    )

    parser.add_argument(
        "--skip-discover",
        dest="skip_discover",
        action="store_true",
        default=False,
        help="reuse persisted domains.txt without crawling new airport candidates",
    )

    parser.add_argument(
        "--discover-only",
        dest="discover_only",
        action="store_true",
        default=False,
        help="only discover and persist domains.txt without registering accounts",
    )

    parser.add_argument(
        "--skip-existing-subs",
        dest="skip_existing_subs",
        action="store_true",
        default=False,
        help="skip loading existing subscribes.txt from gist (used by sharded workers)",
    )

    parser.add_argument(
        "--shard-index",
        dest="shard_index",
        type=int,
        default=0,
        help="0-based shard index for matrix parallel runs",
    )

    parser.add_argument(
        "--shard-count",
        dest="shard_count",
        type=int,
        default=1,
        help="total shard count for matrix parallel runs",
    )

    parser.add_argument(
        "--threads",
        dest="threads",
        type=int,
        default=0,
        help="worker thread count for airport registration (0=auto via COLLECT_THREADS/24)",
    )

    parser.add_argument(
        "--retry",
        dest="retry",
        type=int,
        default=_env_int("COLLECT_RETRY", 2),
        help="retry count per airport task",
    )

    parser.add_argument(
        "--dump-raw",
        dest="dump_raw",
        action="store_true",
        default=False,
        help="write raw-proxies.yaml/subscribes.txt/valid-domains.txt without subconverter",
    )

    parser.add_argument(
        "--no-push",
        dest="no_push",
        action="store_true",
        default=False,
        help="skip uploading outputs to gist",
    )

    aggregate(args=parser.parse_args())
