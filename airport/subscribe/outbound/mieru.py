# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

from .base import OutboundVerifier, VerifyContext
from .common import quote_numeric_fields, wrap

MIERU_TRANSPORTS = ("TCP", "UDP")
MIERU_MULTIPLEXING = (
    "",
    "MULTIPLEXING_OFF",
    "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE",
    "MULTIPLEXING_HIGH",
)
MIERU_HANDSHAKE = ("", "HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT")


def _valid_port_range(text: str) -> bool:
    match = re.fullmatch(r"([0-9]+)-([0-9]+)(?:-[0-9]+)*", text)
    if not match:
        return False
    begin, end = int(match.group(1)), int(match.group(2))
    return 1 <= begin <= end <= 65535


class MieruVerifier(OutboundVerifier):
    type_name = "mieru"
    mihomo_only = True
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        port_value = item.get("port")
        if isinstance(port_value, str) and not port_value.strip():
            item.pop("port", None)
        has_port = "port" in item and item.get("port") is not None
        has_range = False
        if "port-range" in item:
            port_range = item.get("port-range")
            if not isinstance(port_range, str):
                return False
            port_range = port_range.strip()
            if not port_range:
                item.pop("port-range", None)
            else:
                if not _valid_port_range(port_range):
                    return False
                item["port-range"] = port_range
                has_range = True
        if has_port == has_range:
            return False
        if "traffic-pattern" in item:
            pattern = item.get("traffic-pattern")
            if not isinstance(pattern, str):
                return False
            pattern = pattern.strip()
            if not pattern:
                item.pop("traffic-pattern", None)
            else:
                try:
                    decoded = base64.b64decode(pattern, validate=True)
                except Exception:
                    return False
                if not decoded or len(decoded) > 4096:
                    return False
                if base64.b64encode(decoded).decode("ascii") != pattern:
                    return False
                item["traffic-pattern"] = pattern
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))

        transport = wrap(item.get("transport", "TCP")).upper() or "TCP"
        if transport not in MIERU_TRANSPORTS:
            return False
        item["transport"] = transport
        if "multiplexing" in item:
            multiplexing = wrap(item.get("multiplexing", ""))
            if multiplexing not in MIERU_MULTIPLEXING:
                return False
            if multiplexing:
                item["multiplexing"] = multiplexing
            else:
                item.pop("multiplexing", None)
        if "handshake-mode" in item:
            handshake = wrap(item.get("handshake-mode", ""))
            if handshake not in MIERU_HANDSHAKE:
                return False
            if handshake:
                item["handshake-mode"] = handshake
            else:
                item.pop("handshake-mode", None)
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("username", ""), item.get("password", ""))
