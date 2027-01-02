# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

from .base import OutboundVerifier, VerifyContext
from .common import canonical_key_value, ensure_bool, ensure_integer, strict_str, verify_ech_opts, wrap
from .tls import verify_reality_opts, verify_security_modes
from .transport import (
    normalize_httpupgrade,
    verify_grpc_opts,
    verify_h2_opts,
    verify_http_opts,
    verify_ws_opts,
    verify_xhttp_opts,
)

VLESS_MLKEM_X25519_PLUS_PREFIX = "mlkem768x25519plus"
VLESS_MLKEM_X25519_PLUS_MODES = ("native", "xorpub", "random")
VLESS_MLKEM_X25519_PLUS_RTTS = ("1rtt", "0rtt")
VLESS_MLKEM_X25519_PLUS_PADDING_LIMIT = 20
VLESS_MLKEM_X25519_PLUS_KEY_SIZES = (32, 1184)
VLESS_VISION_FLOW = "xtls-rprx-vision"


def verify_vless_encryption(encryption: str) -> bool:
    if not encryption or encryption == "none":
        return True

    parts = encryption.split(".")
    if (
        len(parts) < 4
        or parts[0] != VLESS_MLKEM_X25519_PLUS_PREFIX
        or parts[1] not in VLESS_MLKEM_X25519_PLUS_MODES
        or parts[2] not in VLESS_MLKEM_X25519_PLUS_RTTS
    ):
        return False

    key_count = 0
    padding_index = 0
    max_padding = 0
    for key in parts[3:]:
        if not key or not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            return False
        if len(key) < VLESS_MLKEM_X25519_PLUS_PADDING_LIMIT:
            pieces = key.split("-")
            if len(pieces) < 3 or any(not piece or not re.fullmatch(r"[0-9]+", piece) for piece in pieces[:3]):
                return False
            y0, y1, y2 = int(pieces[0]), int(pieces[1]), int(pieces[2])
            if padding_index == 0 and (y0 < 100 or y1 < 35 or y2 < 35):
                return False
            if padding_index % 2 == 0:
                max_padding += max(y1, y2)
            padding_index += 1
            continue

        try:
            content = key + "=" * (-len(key) % 4)
            decoded = base64.urlsafe_b64decode(content)
        except Exception:
            return False

        if len(decoded) not in VLESS_MLKEM_X25519_PLUS_KEY_SIZES:
            return False
        if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != key:
            return False
        key_count += 1

    if key_count == 0 or max_padding > 65553:
        return False
    return True


class VlessVerifier(OutboundVerifier):
    type_name = "vless"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if "encryption" in item:
            encryption = strict_str(item.get("encryption"), allow_none=True)
            if encryption is None:
                return False
        else:
            encryption = ""
        if not verify_vless_encryption(encryption):
            return False
        if "encryption" in item:
            if encryption:
                item["encryption"] = encryption
            else:
                item.pop("encryption", None)

        network = normalize_httpupgrade(item)
        if network is None:
            return False
        if not network:
            network = "tcp"
        if network not in ("ws", "tcp", "grpc", "http", "h2", "xhttp"):
            return False

        if "flow" in item:
            flow = strict_str(item.get("flow"), allow_none=True)
            if flow is None:
                return False
            if not flow or len(flow) < 16:
                item.pop("flow", None)
            else:
                # mihomo truncates flow to 16 chars, so vision-udp443 is valid
                if flow[:16] != VLESS_VISION_FLOW:
                    return False
                item["flow"] = VLESS_VISION_FLOW

        for field in ("packet-addr", "xudp"):
            if not ensure_bool(item, field):
                return False
        for field in ("packet-encoding", "name-cert-verify", "certificate", "private-key", "client-fingerprint"):
            if field in item and not isinstance(item[field], str):
                return False
        if "ws-headers" in item:
            ws_headers = item.get("ws-headers")
            if type(ws_headers) != dict or not all(
                isinstance(key, str) and isinstance(value, str) for key, value in ws_headers.items()
            ):
                return False
        if not verify_ech_opts(item):
            return False
        if not verify_ws_opts(item, network):
            return False
        if not verify_grpc_opts(item, network):
            return False
        if not verify_http_opts(item, network):
            return False
        if not verify_h2_opts(item, network):
            return False
        if not verify_reality_opts(item):
            return False
        if not verify_security_modes(item, require_tls=True):
            return False
        if "max-receive-buffer-per-stream" in item:
            if not ensure_integer(item, "max-receive-buffer-per-stream"):
                return False
            if not 0 <= item["max-receive-buffer-per-stream"] <= 2147483647:
                return False
        if not verify_xhttp_opts(item, network):
            return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "uuid"

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        security: tuple[object, ...] = ("tls", bool(item.get("tls", False)))
        for field in ("reality-opts", "shadow-tls-opts", "restls-opts", "jls-opts", "tlsmirror-opts"):
            if item.get(field):
                security = (field, canonical_key_value(item.get(field)))
                break
        return (
            self.type_name,
            str(item.get("uuid") or ""),
            wrap(item.get("network", "tcp")).lower() or "tcp",
            wrap(item.get("flow", "")),
            security,
        )
