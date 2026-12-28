# -*- coding: utf-8 -*-

from __future__ import annotations

import utils
from .base import OutboundVerifier, VerifyContext
from .common import wrap

SNELL_OBFS_MODES = ("", "http", "tls", "shadow-tls", "restls", "jls")


class SnellVerifier(OutboundVerifier):
    type_name = "snell"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        # A21: version 可能是 "3.5" 之类非整数字符串, 先严格转 int, 失败按不合法处理 (原 int() 会抛 ValueError)
        raw_version = item.get("version", 1)
        if isinstance(raw_version, bool):
            return False
        try:
            if isinstance(raw_version, int):
                version = raw_version
            elif isinstance(raw_version, float):
                if raw_version != raw_version or raw_version in (float("inf"), float("-inf")):
                    return False
                if raw_version != int(raw_version):
                    return False
                version = int(raw_version)
            else:
                version = int(wrap(raw_version))
        except (TypeError, ValueError, OverflowError):
            return False
        max_version = 6 if ctx.is_mihomo else 3
        if version < 1 or version > max_version:
            return False
        item["version"] = version

        # v1/v2 do not support UDP; v3+ do
        if version < 3:
            item.pop("udp", None)

        if "obfs-opts" not in item:
            return True

        obfs_opts = item.get("obfs-opts", {})
        if type(obfs_opts) != dict:
            return False
        if not obfs_opts:
            item.pop("obfs-opts", None)
            return True
        if "mode" not in obfs_opts:
            return True

        mode = obfs_opts.get("mode")
        if mode is None:
            obfs_opts.pop("mode", None)
            return True
        mode = wrap(mode)
        return mode in SNELL_OBFS_MODES

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "psk"
