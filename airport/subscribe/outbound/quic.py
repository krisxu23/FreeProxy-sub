# -*- coding: utf-8 -*-

from __future__ import annotations

import utils
from .base import OutboundVerifier, VerifyContext
from .common import (
    ensure_bool,
    ensure_integer,
    ensure_non_negative_number,
    is_valid_ip,
    quote_numeric_fields,
    strict_str,
    verify_bbr_profile,
    verify_congestion_controller,
    verify_ech_opts,
    verify_strict_traffic,
    wrap,
)

SHADOWQUIC_VERSION_ALIASES = {
    "v1": "v1",
    "1": "v1",
    "rfc9000": "v1",
    "rfc-9000": "v1",
    "v2": "v2",
    "2": "v2",
    "rfc9369": "v2",
    "rfc-9369": "v2",
}


class TuicVerifier(OutboundVerifier):
    type_name = "tuic"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("token", "uuid", "password"):
            if field not in item:
                continue
            value = item[field]
            if isinstance(value, bool):
                return False
            if not isinstance(value, str) and not utils.is_number(value):
                return False
        token = wrap(item.get("token", ""))
        uuid = wrap(item.get("uuid", ""))
        password = wrap(item.get("password", ""))

        if token:
            item["token"] = token
            item.pop("uuid", None)
            item.pop("password", None)
        elif uuid:
            if not password:
                return False
            item["password"] = password
            item.pop("token", None)
        else:
            return False

        for field in ("disable-sni", "reduce-rtt", "fast-open", "disable-mtu-discovery", "udp-over-stream"):
            if not ensure_bool(item, field):
                return False
        for field in ("heartbeat-interval", "request-timeout", "max-udp-relay-packet-size", "max-open-streams"):
            if not ensure_non_negative_number(item, field):
                return False
        for field in ("cwnd", "recv-window-conn", "recv-window", "max-datagram-frame-size"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        if "udp-over-stream-version" in item:
            if not ensure_integer(item, "udp-over-stream-version") or item["udp-over-stream-version"] not in (0, 1, 2):
                return False
        for field in ("name-cert-verify", "certificate", "private-key"):
            if field in item and not isinstance(item[field], str):
                return False
        if not verify_ech_opts(item):
            return False
        if "udp-relay-mode" in item:
            relay_mode = strict_str(item.get("udp-relay-mode"), allow_none=True)
            if relay_mode is None:
                return False
            if relay_mode:
                item["udp-relay-mode"] = relay_mode
            else:
                item.pop("udp-relay-mode", None)
        if not verify_congestion_controller(item) or not verify_bbr_profile(item):
            return False
        if "ip" in item:
            ip_text = strict_str(item.get("ip"))
            if ip_text is None or not is_valid_ip(ip_text):
                return False
            item["ip"] = ip_text
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "token" if wrap(item.get("token", "")) else "uuid"

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        if wrap(item.get("token", "")):
            return (self.type_name, item.get("token", ""))
        return (self.type_name, item.get("uuid", ""))


class ShadowQuicVerifier(OutboundVerifier):
    type_name = "shadowquic"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))
        for field in ("udp-over-stream", "zero-rtt", "disable-mtu-discovery"):
            if not ensure_bool(item, field):
                return False
        for field in (
            "keep-alive-interval",
            "cwnd",
            "recv-window-conn",
            "recv-window",
            "max-datagram-frame-size",
            "max-open-streams",
        ):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        if not verify_congestion_controller(item) or not verify_bbr_profile(item):
            return False
        if not verify_strict_traffic(item, "up") or not verify_strict_traffic(item, "down"):
            return False
        if not verify_ech_opts(item):
            return False
        if "quic-versions" in item:
            versions = item.get("quic-versions")
            if type(versions) != list:
                return False
            normalized = []
            for version in versions:
                raw_ver = strict_str(version, allow_number=True)
                if raw_ver is None:
                    return False
                key = raw_ver.lower().replace("_", "-")
                if key not in SHADOWQUIC_VERSION_ALIASES:
                    return False
                normalized.append(SHADOWQUIC_VERSION_ALIASES[key])
            item["quic-versions"] = normalized
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("username", ""), item.get("password", ""))
