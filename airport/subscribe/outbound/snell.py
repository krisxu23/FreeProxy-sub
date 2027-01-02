# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, strict_str, verify_ech_opts, verify_fingerprint, wrap

SNELL_OBFS_MODES = ("", "http", "tls", "shadow-tls", "restls", "jls")
CLASH_SNELL_OBFS_MODES = ("", "http", "tls")
SNELL_V6_MODES = ("", "default", "unshaped", "unsafe-raw")


def _non_empty_str(opts: dict[str, object], key: str) -> bool:
    value = opts.get(key)
    return isinstance(value, str) and bool(value.strip())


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
        if version == 0:
            version = 1
        if version == 5:
            version = 4
        max_version = 6 if ctx.is_mihomo else 3
        if version < 1 or version > max_version:
            return False
        item["version"] = version

        if "userkey" in item:
            userkey = item.get("userkey")
            if not isinstance(userkey, str):
                return False
            if len(userkey.encode("utf-8")) > 255:
                return False
            if userkey and version != 6:
                return False
            item["userkey"] = userkey

        if version == 6:
            psk = item.get("psk")
            if not isinstance(psk, str):
                return False
            psk = psk.strip()
            item["psk"] = psk
            psk_len = len(psk.encode("utf-8"))
            if psk_len < 12 or psk_len > 255:
                return False

        # v1/v2 do not support UDP; v3+ do
        if version < 3:
            item.pop("udp", None)

        if not ensure_bool(item, "reuse"):
            return False
        if "client-fingerprint" in item and not isinstance(item.get("client-fingerprint"), str):
            return False
        if "mode" in item:
            mode_v6 = strict_str(item.get("mode"), allow_none=True)
            if mode_v6 is None:
                return False
            if version != 6:
                if mode_v6:
                    return False
                item.pop("mode", None)
            else:
                if mode_v6 not in SNELL_V6_MODES:
                    return False
                if mode_v6:
                    item["mode"] = mode_v6
                else:
                    item.pop("mode", None)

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
        mode = strict_str(mode)
        if mode is None:
            return False
        allowed_modes = SNELL_OBFS_MODES if ctx.is_mihomo else CLASH_SNELL_OBFS_MODES
        if mode not in allowed_modes:
            return False
        if version == 6 and mode in ("tls", "http"):
            return False
        if mode:
            obfs_opts["mode"] = mode
        else:
            obfs_opts.pop("mode", None)
            return True

        if "alpn" in obfs_opts:
            alpn = obfs_opts.get("alpn")
            if type(alpn) != list or not all(isinstance(part, str) and part.strip() for part in alpn):
                return False
            obfs_opts["alpn"] = [part.strip() for part in alpn]
        for key in ("skip-cert-verify", "force-tls12"):
            if key in obfs_opts and type(obfs_opts[key]) != bool:
                return False
        for key in (
            "fingerprint",
            "sni",
            "servername",
            "certificate",
            "private-key",
            "restls-script",
            "name-cert-verify",
            "client-fingerprint",
        ):
            if key in obfs_opts:
                value = obfs_opts.get(key)
                if not isinstance(value, str) or not value.strip():
                    return False
                obfs_opts[key] = value.strip()
        if "fingerprint" in obfs_opts and not verify_fingerprint(obfs_opts):
            return False
        if not verify_ech_opts(obfs_opts):
            return False

        if mode == "shadow-tls":
            if not _non_empty_str(obfs_opts, "host"):
                return False
            if not _non_empty_str(obfs_opts, "password"):
                return False
            version_value = obfs_opts.get("version")
            if version_value is None:
                shadow_version = 2
            elif isinstance(version_value, bool):
                return False
            elif isinstance(version_value, int):
                shadow_version = version_value
            elif isinstance(version_value, str) and version_value.strip().isascii() and version_value.strip().isdigit():
                shadow_version = int(version_value.strip())
            else:
                return False
            if shadow_version == 0:
                shadow_version = 2
            if not 1 <= shadow_version <= 3:
                return False
            obfs_opts["version"] = shadow_version
            if "host" in obfs_opts:
                obfs_opts["host"] = str(obfs_opts["host"]).strip()
            obfs_opts["password"] = str(obfs_opts["password"]).strip()
        elif mode == "restls":
            if not all(_non_empty_str(obfs_opts, key) for key in ("host", "password", "version-hint")):
                return False
            for key in ("host", "password", "version-hint"):
                obfs_opts[key] = str(obfs_opts[key]).strip()
        elif mode == "jls":
            if not all(_non_empty_str(obfs_opts, key) for key in ("host", "username", "password")):
                return False
            for key in ("host", "username", "password"):
                obfs_opts[key] = str(obfs_opts[key]).strip()
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "psk"

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        return (
            self.type_name,
            str(item.get("psk") or ""),
            item.get("version", 1),
        )
