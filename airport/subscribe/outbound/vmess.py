# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, strict_str, verify_ech_opts, wrap
from .tls import verify_reality_opts, verify_security_modes
from .transport import (
    normalize_httpupgrade,
    verify_grpc_opts,
    verify_h2_opts,
    verify_http_opts,
    verify_mekya_opts,
    verify_mkcp_opts,
    verify_ws_opts,
)

VMESS_CIPHERS = ["auto", "aes-128-gcm", "chacha20-poly1305", "none"]
VMESS_NETWORKS = ("tcp", "ws", "h2", "http", "grpc", "mkcp", "kcp", "mekya")


class VmessVerifier(OutboundVerifier):
    type_name = "vmess"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        network = normalize_httpupgrade(item)
        if network is None:
            return False
        if not network:
            for key, value in (
                ("ws-opts", "ws"),
                ("http-opts", "http"),
                ("h2-opts", "h2"),
                ("grpc-opts", "grpc"),
                ("mkcp-opts", "mkcp"),
                ("mekya-opts", "mekya"),
            ):
                if key in item:
                    network = value
                    break
            else:
                network = "tcp"
            item["network"] = network

        allowed = VMESS_NETWORKS if ctx.is_mihomo else ("tcp", "ws", "h2", "http", "grpc")
        if network not in allowed:
            return False

        ciphers = VMESS_CIPHERS + ["zero"] if ctx.is_mihomo else VMESS_CIPHERS
        raw_cipher = item.get("cipher")
        if raw_cipher is None:
            cipher = "auto"
        else:
            parsed_cipher = strict_str(raw_cipher)
            if parsed_cipher is None:
                return False
            cipher = parsed_cipher.lower()
        if cipher not in ciphers:
            return False
        item["cipher"] = cipher
        if "alterId" not in item:
            item["alterId"] = 0
        alter_id = item.get("alterId")
        if isinstance(alter_id, bool):
            return False
        if isinstance(alter_id, int):
            value = alter_id
        elif isinstance(alter_id, float):
            if not alter_id.is_integer():
                return False
            value = int(alter_id)
        elif isinstance(alter_id, str):
            text = alter_id.strip()
            if not text or not text.isascii() or not text.isdigit():
                return False
            value = int(text)
        else:
            return False
        if value < 0:
            return False
        item["alterId"] = value

        if not verify_h2_opts(item, network):
            return False
        if not verify_http_opts(item, network):
            return False
        if not verify_ws_opts(item, network):
            return False
        if "grpc-opts" in item:
            if not verify_grpc_opts(item, network):
                return False
        for field in ("packet-addr", "xudp", "global-padding", "authenticated-length"):
            if not ensure_bool(item, field):
                return False
        for field in ("packet-encoding", "name-cert-verify", "certificate", "private-key", "client-fingerprint"):
            if field in item and not isinstance(item[field], str):
                return False
        if not verify_ech_opts(item):
            return False
        if ctx.is_mihomo:
            if not verify_mkcp_opts(item, network):
                return False
            if not verify_mekya_opts(item, network):
                return False
            if not verify_reality_opts(item):
                return False
            if not verify_security_modes(item, require_tls=True):
                return False
            if network in ("mkcp", "kcp") and any(
                field in item for field in ("shadow-tls-opts", "restls-opts", "jls-opts")
            ):
                return False
        else:
            item.pop("reality-opts", None)
            item.pop("mkcp-opts", None)
            item.pop("mekya-opts", None)
            # R4-17: 非 mihomo 分支统一清理全部安全模式字段
            for field in ("shadow-tls-opts", "restls-opts", "jls-opts", "tlsmirror-opts"):
                item.pop(field, None)
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "uuid"

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        return (
            self.type_name,
            str(item.get("uuid") or ""),
            wrap(item.get("cipher", "auto")).lower() or "auto",
            wrap(item.get("network", "tcp")).lower() or "tcp",
        )
