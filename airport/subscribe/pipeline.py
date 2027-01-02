# -*- coding: utf-8 -*-

import os
import subprocess
import threading
import time
import uuid

import utils
import workflow
import yaml
from airport import AirPort
from config.models import GroupConfig, NodeInput, SiteConfig
from logger import logger
from origin import Origin
from workflow import TaskConfig, exists

import clash
import subconverter

_CONVERT_WORKSPACE_LOCK = threading.Lock()


def _register_push_targets(
    grouped: dict[str, list[int]],
    groups: dict[str, GroupConfig],
    push_names: list[str],
    taskid: int,
    site_name: str,
) -> None:
    for push_name in push_names or []:
        if push_name not in groups:
            logger.error(f"cannot found push config, name=[{push_name}]\tsite=[{site_name}]")
            continue
        targets = grouped.setdefault(push_name, [])
        if taskid not in targets:
            targets.append(taskid)


def assign_sites(
    sites: list[SiteConfig],
    groups: dict[str, GroupConfig],
    retry: int,
    bin_name: str,
    allow_gmail_alias: bool = False,
    special_protocols: bool | None = None,
) -> tuple[list[TaskConfig], dict[str, list[int]]]:
    tasks, grouped = [], {}
    retry, globalid = max(1, retry), 0
    if special_protocols is None:
        special_protocols = AirPort.enable_special_protocols()

    for site in sites or []:
        if not isinstance(site, SiteConfig) or not site.enable:
            continue
        name = utils.trim(site.name).lower()
        domain = utils.trim(site.domain).lower()
        subscribe = site.nodes.subscribe_list()
        if len(subscribe) >= 2:
            subscribe = list(dict.fromkeys(subscribe))

        accounts = site.renew.accounts if site.renew else []
        count = min(max(1, int(site.count)), 10)
        if subscribe or accounts:
            count = max(len(subscribe), len(accounts), 1)
        jobs = site.renew.jobs(coupon=site.coupon, api_prefix=site.api_prefix) if site.renew else []

        source = site.origin
        if not source:
            source = Origin.TEMPORARY.name if not domain else Origin.OWNED.name

        if not name or (not domain and site.nodes.empty()) or count <= 0:
            continue

        if site.nodes.uris or site.nodes.proxies:
            renew_jobs = jobs if jobs else [None]
            for renew in renew_jobs:
                task = TaskConfig(
                    name=name,
                    taskid=0,
                    domain=domain,
                    nodes=NodeInput(
                        subscribe=list(subscribe),
                        uris=list(site.nodes.uris),
                        proxies=list(site.nodes.proxies),
                    ),
                    index=-1,
                    retry=retry,
                    max_rate=site.max_rate,
                    bin_name=bin_name,
                    renew=renew,
                    rename=site.rename,
                    exclude=site.exclude,
                    include=site.include,
                    check_alive=site.check_alive,
                    coupon=site.coupon,
                    require_tls=site.require_tls,
                    ignore_default_exclude=site.ignore_default_exclude,
                    allow_gmail_alias=allow_gmail_alias,
                    skip_captcha=site.skip_captcha,
                    special_protocols=special_protocols,
                    invite_code=site.invite_code,
                    api_prefix=site.api_prefix,
                )
                existing = workflow.find_existing(tasks=tasks, task=task)
                if existing is not None:
                    workflow.exists(tasks=tasks, task=task)
                    _register_push_targets(grouped, groups, site.push_to, existing.taskid, name)
                    continue
                globalid += 1
                task.taskid = globalid
                tasks.append(task)
                _register_push_targets(grouped, groups, site.push_to, globalid, name)
            continue

        for index in range(count):
            sub = subscribe[index] if index < len(subscribe) else ""
            renew = jobs[index] if index < len(jobs) else None
            task = TaskConfig(
                name=name,
                taskid=0,
                domain=domain,
                nodes=NodeInput(subscribe=sub),
                index=-1 if count == 1 else index + 1,
                retry=retry,
                max_rate=site.max_rate,
                bin_name=bin_name,
                renew=renew,
                rename=site.rename,
                exclude=site.exclude,
                include=site.include,
                check_alive=site.check_alive,
                coupon=site.coupon,
                require_tls=site.require_tls,
                ignore_default_exclude=site.ignore_default_exclude,
                allow_gmail_alias=allow_gmail_alias,
                skip_captcha=site.skip_captcha,
                special_protocols=special_protocols,
                invite_code=site.invite_code,
                api_prefix=site.api_prefix,
            )
            existing = workflow.find_existing(tasks=tasks, task=task)
            if existing is not None:
                workflow.exists(tasks=tasks, task=task)
                _register_push_targets(grouped, groups, site.push_to, existing.taskid, name)
                continue
            globalid += 1
            task.taskid = globalid
            tasks.append(task)
            _register_push_targets(grouped, groups, site.push_to, globalid, name)

    return tasks, grouped


def execute_tasks(
    tasks: list[TaskConfig],
    num_threads: int = 0,
) -> list[tuple[int, list[dict[str, object]]]]:
    if utils.env_bool("COLLECT_USE_MULTIPROCESS", False):
        return utils.multi_process_run(func=workflow.executewrapper, tasks=tasks)
    if num_threads <= 0:
        try:
            num_threads = int(utils.trim(os.environ.get("COLLECT_THREADS", "")) or 24)
        except ValueError:
            num_threads = 24
    num_threads = max(1, min(num_threads, len(tasks) or 1))
    return utils.multi_thread_run(
        func=workflow.executewrapper,
        tasks=tasks,
        num_threads=num_threads,
        show_progress=True,
        description="Register/Fetch",
        default=(-1, []),
    )


def check_alive_proxies(
    proxies: list[dict[str, object]],
    clash_bin: str,
    workspace: str,
    filename: str = "config.yaml",
    timeout: int = 5000,
    test_url: str = "https://www.google.com/generate_204",
    delay: int = 5000,
    num_threads: int = 64,
    display: bool = True,
    skip: bool = False,
    group: str = "",
) -> list[dict[str, object]]:
    if not proxies:
        return []

    controller_port = clash.allocate_port()
    mixed_port = clash.allocate_port()
    while mixed_port == controller_port:
        mixed_port = clash.allocate_port()
    controller = f"127.0.0.1:{controller_port}"
    proxies = clash.generate_config(workspace, proxies, filename, controller=controller, mixed_port=mixed_port)
    if skip:
        return [
            {k: v for k, v in item.items() if k not in ("sub", "liveness", "_source_sub")}
            for item in proxies
            if isinstance(item, dict)
        ]

    checks, nochecks = workflow.liveness_fillter(proxies=proxies)
    if not checks:
        return nochecks

    binpath = os.path.join(workspace, clash_bin)
    try:
        utils.chmod(binpath)
    except Exception as e:
        logger.error(f"cannot prepare clash binary, workspace: {workspace}, error: {e}")
        return nochecks

    logger.info(f"startup clash now, workspace: {workspace}, config: {filename}, controller: {controller}")
    process = subprocess.Popen(
        [binpath, "-d", workspace, "-f", os.path.join(workspace, filename)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = False
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            if utils.http_get(
                url=f"http://{controller}/version",
                retry=1,
                timeout=1,
                allow_local_controller=True,
            ):
                ready = True
                break
            time.sleep(0.5)
        if not ready:
            logger.error(f"clash controller not ready, workspace: {workspace}, controller: {controller}")
            return nochecks

        logger.info(f"clash start success, begin check proxies, group: {group}\tcount: {len(checks)}")
        params = [
            [item, controller, timeout, test_url, delay, False] for item in checks if isinstance(item, dict)
        ]
        masks = utils.multi_thread_run(
            func=clash.check,
            tasks=params,
            num_threads=num_threads,
            show_progress=display,
            default=False,
        )
        availables = [checks[i] for i in range(len(checks)) if masks[i]]
        nochecks.extend(availables)
        logger.info(
            f"proxies check finished, total: {len(checks)}, alive: {len(availables)}, dead: {len(checks) - len(availables)}"
        )
        return nochecks
    finally:
        try:
            process.terminate()
            process.wait(timeout=5)
        except Exception:
            try:
                process.kill()
                process.wait(timeout=3)
            except Exception:
                logger.error(f"terminate clash process error, group: {group}")


def convert_proxies(
    proxies: list[dict[str, object]],
    subconverter_bin: str,
    workspace: str,
    source_file: str,
    dest_file: str,
    artifact: str,
    target: str,
    emoji: bool = True,
    list_only: bool = True,
    ignore_exclude: bool = False,
) -> str:
    if not subconverter._is_safe_relative_path(source_file) or not subconverter._is_safe_relative_path(dest_file):
        logger.error(f"rejected unsafe convert path, source: {source_file!r}, dest: {dest_file!r}")
        return ""
    try:
        workspace_root = os.path.realpath(workspace)
        filepath = os.path.realpath(os.path.join(workspace_root, source_file))
        generate_conf = os.path.realpath(os.path.join(workspace_root, "generate.ini"))
        converted = os.path.realpath(os.path.join(workspace_root, dest_file))
        for path in (filepath, generate_conf, converted):
            if os.path.commonpath([workspace_root, path]) != workspace_root:
                logger.error(f"rejected convert path escaping workspace: {path}")
                return ""
    except (OSError, ValueError) as e:
        logger.error(f"rejected invalid convert path, source: {source_file!r}, dest: {dest_file!r}, error: {e}")
        return ""
    try:
        os.makedirs(workspace_root, exist_ok=True)
        tmp = f"{filepath}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        try:
            with open(tmp, "w", encoding="utf8") as handle:
                yaml.add_representer(clash.QuotedStr, clash.quoted_scalar)
                yaml.dump({"proxies": proxies}, handle, allow_unicode=True)
            os.replace(tmp, filepath)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass

        with _CONVERT_WORKSPACE_LOCK:
            if os.path.exists(generate_conf) and os.path.isfile(generate_conf):
                os.remove(generate_conf)

            success = subconverter.generate_conf(
                filepath=generate_conf,
                name=artifact,
                source=source_file,
                dest=dest_file,
                target=target,
                emoji=emoji,
                list_only=list_only,
                ignore_exclude=ignore_exclude,
            )
            if not success:
                return ""
            if not subconverter.convert(binname=subconverter_bin, artifact=artifact, cwd=workspace_root):
                return ""

            if not os.path.exists(converted) or not os.path.isfile(converted):
                return ""
            try:
                with open(converted, "r", encoding="utf8") as handle:
                    return handle.read()
            except OSError as e:
                logger.error(f"cannot read converted file, artifact: {artifact}, error: {e}")
                return ""
            finally:
                if os.path.exists(generate_conf) and os.path.isfile(generate_conf):
                    try:
                        os.remove(generate_conf)
                    except OSError:
                        pass
    finally:
        for path in (filepath, converted):
            if os.path.exists(path) and os.path.isfile(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
