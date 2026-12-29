# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

from .base import OutboundVerifier, VerifyContext
from .common import (
    ensure_bool,
    ensure_integer,
    ensure_str,
    parse_port_ranges,
    verify_bbr_profile,
    verify_hop_interval,
    verify_traffic,
    wrap,
)

HYSTERIA_PROTOCOLS = ("udp", "wechat-video", "faketcp")
HYSTERIA2_OBFS = ("salamander", "gecko")


HYSTERIA_TRAFFIC_RE = re.compile(r"^[0-9]+(?:\s*[KMGT]?[Bb]ps)?$")


def _traffic_positive(value: object) -> bool:
    text = wrap(value)
    if not HYSTERIA_TRAFFIC_RE.fullmatch(text):
        return False
    match = re.match(r"^([0-9]+)", text)
    return bool(match and int(match.group(1)) > 0)


class HysteriaVerifier(OutboundVerifier):
    type_name = "hysteria"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("up", "down"):
            if field not in item:
                return False
            if not verify_traffic(item, field) or not _traffic_positive(item.get(field)):
                return False
        if "auth_str" in item:
            alias = item.get("auth_str")
            if not isinstance(alias, str):
                return False
            if not wrap(item.get("auth-str", "")) and wrap(alias):
                item["auth-str"] = alias
            item.pop("auth_str", None)
        for field in ("ca", "ca-str", "auth-str", "obfs"):
            if not ensure_str(item, field):
                return False
        if "disable_mtu_discovery" in item:
            if "disable-mtu-discovery" not in item:
                item["disable-mtu-discovery"] = item["disable_mtu_discovery"]
            item.pop("disable_mtu_discovery", None)
        for field in ("disable-mtu-discovery", "fast-open"):
            if not ensure_bool(item, field):
                return False
        if "protocol" in item:
            protocol = wrap(item.get("protocol", ""))
            if protocol not in HYSTERIA_PROTOCOLS:
                return False
            item["protocol"] = protocol
        if "obfs-protocol" in item:
            obfs_protocol = wrap(item.get("obfs-protocol", ""))
            if not obfs_protocol:
                item.pop("obfs-protocol", None)
            elif obfs_protocol not in HYSTERIA_PROTOCOLS:
                return False
            else:
                item["obfs-protocol"] = obfs_protocol
        if "auth" in item:
            auth = wrap(item.get("auth", ""))
            if not auth:
                item.pop("auth", None)
            else:
                try:
                    base64.b64decode(auth, validate=True)
                except Exception:
                    return False
                item["auth"] = auth
        if "ports" in item and not parse_port_ranges(item.get("ports")):
            return False
        if not verify_hop_interval(item, allow_range=False):
            return False
        for field in ("recv_window_conn", "recv-window-conn", "recv_window", "recv-window"):
            if not ensure_integer(item, field):
                return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        if wrap(item.get("auth-str", "")):
            return "auth-str"
        if wrap(item.get("auth", "")):
            return "auth"
        return "auth-str"

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        field = self.auth_field(item)
        return (self.type_name, item.get(field, ""))


class Hysteria2Verifier(OutboundVerifier):
    type_name = "hysteria2"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not verify_traffic(item, "up") or not verify_traffic(item, "down"):
            return False
        for field in ("ca", "ca-str", "obfs-password"):
            if not ensure_str(item, field):
                return False
        if "ports" in item and not parse_port_ranges(item.get("ports")):
            return False
        if not verify_hop_interval(item) or not verify_bbr_profile(item):
            return False

        obfs = wrap(item.get("obfs", ""))
        if obfs:
            if obfs not in HYSTERIA2_OBFS:
                return False
            if not wrap(item.get("obfs-password", "")):
                return False
            item["obfs"] = obfs
        elif "obfs" in item:
            item.pop("obfs", None)
        return True
