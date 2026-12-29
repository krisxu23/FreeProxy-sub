# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import os
import re
from pathlib import PurePosixPath
from threading import Lock

import utils
from config.models import CONVERT_TARGETS
from logger import logger

PATH = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))

FILE_LOCK = Lock()
CONVERT_LOCK = Lock()
CONVERT_TARGET_SET = frozenset(CONVERT_TARGETS)


def _is_safe_relative_path(value: str) -> bool:
    """B12: 仅接受纯相对路径 (POSIX 语义): 拒绝 ..、绝对路径、反斜杠、Windows 盘符 (C:foo) 与冒号。"""
    if not value or "\\" in value or ":" in value or value.startswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    try:
        p = PurePosixPath(value)
    except (TypeError, ValueError):
        return False
    if p.is_absolute():
        return False
    parts = [part for part in p.parts if part not in ("", ".")]
    return bool(parts) and all(part != ".." for part in parts)


def get_filename(target: str) -> str:
    target = utils.trim(target).lower()

    if target not in CONVERT_TARGET_SET:
        return ""

    if "clash" in target:
        extension = "yaml"
    elif target == "singbox":
        extension = "json"
    elif target == "v2ray" or target == "mixed":
        extension = "txt"
    else:
        extension = "conf"

    name = target.replace("&", "-").replace("=", "-")
    return f"{name}.{extension}"


def generate_conf(
    filepath: str,
    name: str,
    source: str,
    dest: str,
    target: str,
    emoji: bool = True,
    list_only: bool = True,
    ignore_exclude: bool = True,
) -> bool:
    if not filepath or not name or not source or not dest or not target:
        logger.error("invalidate arguments, so cannot execute subconverter")
        return False

    try:
        raw_name = name.strip()
        raw_dest = dest.strip()
        raw_source = source.strip()
        raw_target = target.strip()
        for fld_val in (raw_name, raw_dest, raw_source, raw_target):
            if any(ch in fld_val for ch in ("\r", "\n", "\x00")):
                logger.error("rejected subconverter config value containing control characters")
                return False
        if "[" in raw_name or "]" in raw_name:
            logger.error("rejected subconverter section name containing brackets")
            return False
        if not _is_safe_relative_path(raw_dest):
            logger.error("rejected unsafe subconverter dest path")
            return False
        if "://" in raw_source and not raw_source.lower().startswith(("http://", "https://")):
            logger.error("rejected unsafe subconverter source scheme")
            return False
        if "://" not in raw_source and not _is_safe_relative_path(raw_source):
            logger.error("rejected unsafe subconverter relative source path")
            return False

        name = f"[{raw_name}]"
        path = f"path={raw_dest}"
        url = f"url={raw_source}"
        goal, version = "", None

        if "&" not in raw_target:
            goal = raw_target
        else:
            words = raw_target.split("&", maxsplit=1)
            goal = words[0].strip()

            array = words[1].strip().split("=", maxsplit=1)
            if len(array) == 2 and utils.is_number(array[1]):
                version = int(float(array[1]))

        if goal == "surge":
            version = max(4, version or 5)

        remove_rules = f"expand={str(not list_only).lower()}"
        lines = [name, path, url, remove_rules]
        lines.append(f"target={goal}")

        if version is not None:
            lines.append(f"ver={version}")

        if list_only:
            lines.append("list=true")
        else:
            lines.append("list=false")

        if emoji:
            lines.extend(["emoji=true", "add_emoji=true"])
        else:
            lines.extend(["emoji=false", "add_emoji=false"])

        if ignore_exclude:
            lines.append("exclude=[到过]期|Expire|Traffic|剩余流量|时间|官网|产品|联系")

        lines.append("\n")
        content = "\n".join(lines)

        acquired = FILE_LOCK.acquire(timeout=30)
        if not acquired:
            return False
        try:
            with open(filepath, "a+", encoding="utf8") as f:
                f.write(content)
                f.flush()
        finally:
            FILE_LOCK.release()

        return True
    except Exception as e:
        logger.error(f"generate subconverter config failed: {e}")
        return False


def convert(binname: str, artifact: str = "", cwd: str | None = None) -> bool:
    # B12: 只接受 subconverter 目录下的纯文件名, 拒绝路径分隔符/.. (os.path.join 可被绝对路径或 .. 逃逸)
    if not binname or not isinstance(binname, str) or os.path.basename(binname) != binname or binname in (".", ".."):
        logger.error(f"rejected unsafe subconverter binary name: {binname!r}")
        return False
    base_dir = os.path.abspath(os.path.join(PATH, "subconverter"))
    binpath = os.path.abspath(os.path.join(base_dir, binname))
    if os.path.dirname(binpath) != base_dir:
        logger.error(f"rejected subconverter binary outside base dir: {binname!r}")
        return False
    if not os.path.isfile(binpath):
        logger.error(f"subconverter binary not found: {binpath}")
        return False
    try:
        utils.chmod(binpath)
        args = [binpath, "-g"]
        if artifact is not None and "" != artifact:
            args.append("--artifact")
            args.append(artifact)

        with CONVERT_LOCK:
            success, _ = utils.cmd(args, timeout=60, cwd=cwd)
        return success
    except Exception as e:
        logger.error(f"subconverter execution failed, binary: {binpath}, error: {e}")
        return False


def getpath() -> str:
    return os.path.join(PATH, "subconverter")
