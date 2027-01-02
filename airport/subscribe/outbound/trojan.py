# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import canonical_key_value, strict_str, verify_ech_opts, wrap
from .shadowsocks import (
    MIHOMO_SS_SUPPORTED_CIPHERS,
    MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN,
    verify_ss_2022_password,
)

TROJAN_SS_UNSUPPORTED = {
    "none",
    "aes-128-gcm-siv",
    "aes-256-gcm-siv",
    "lea-128-gcm",
    "lea-192-gcm",
    "lea-256-gcm",
    "rabbit128-poly1305",
    "aegis-128l",
    "aegis-256",
    "aez-384",
    "deoxys-ii-256-128",
}
TROJAN_SS_CIPHERS = tuple(c for c in MIHOMO_SS_SUPPORTED_CIPHERS if c not in TROJAN_SS_UNSUPPORTED)
from .tls import verify_reality_opts, verify_security_modes
from .transport import normalize_httpupgrade, verify_grpc_opts, verify_ws_opts


class TrojanVerifier(OutboundVerifier):
    type_name = "trojan"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        network = normalize_httpupgrade(item)
        if network is None:
            return False
        if network and network not in ("tcp", "ws", "grpc"):
            return False

        # Trojan outbound no longer has flow; drop leftover XTLS values
        item.pop("flow", None)

        for field in ("name-cert-verify", "certificate", "private-key", "client-fingerprint"):
            if field in item and not isinstance(item[field], str):
                return False
        if not verify_ech_opts(item):
            return False
        if not verify_ws_opts(item, network):
            return False
        if not verify_grpc_opts(item, network):
            return False
        if ctx.is_mihomo:
            if not verify_reality_opts(item):
                return False
            if not verify_security_modes(item, require_tls=False):
                return False
        else:
            # R4-17: 非 mihomo 分支统一清理全部安全模式字段
            for field in ("reality-opts", "shadow-tls-opts", "restls-opts", "jls-opts", "tlsmirror-opts"):
                item.pop(field, None)

        if "ss-opts" in item:
            ss_opts = item.get("ss-opts")
            if type(ss_opts) != dict:
                return False
            enabled = ss_opts.get("enabled", False)
            if type(enabled) != bool:
                return False
            if "password" in ss_opts:
                if not isinstance(ss_opts["password"], str):
                    return False
                ss_opts["password"] = ss_opts["password"].strip()
            if "method" in ss_opts and not isinstance(ss_opts["method"], str):
                return False
            if enabled:
                password = ss_opts.get("password", "")
                raw_method = strict_str(ss_opts.get("method", "")) if "method" in ss_opts else ""
                if raw_method is None:
                    return False
                method = raw_method.lower()
                if not isinstance(password, str) or not password:
                    return False
                if not method:
                    method = "aes-128-gcm"
                if method not in TROJAN_SS_CIPHERS:
                    return False
                if method in MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN and not verify_ss_2022_password(method, password):
                    return False
                ss_opts["method"] = method
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        ss_opts = item.get("ss-opts")
        ss_key = canonical_key_value(ss_opts) if isinstance(ss_opts, dict) and ss_opts.get("enabled") else ()
        return (
            self.type_name,
            str(item.get("password") or ""),
            wrap(item.get("network", "tcp")).lower() or "tcp",
            ss_key,
        )
