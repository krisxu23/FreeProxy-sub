# -*- coding: utf-8 -*-

from __future__ import annotations

import utils
from .base import OutboundVerifier, VerifyContext
from .common import (
    ensure_bool,
    ensure_integer,
    ensure_str,
    quote_numeric_fields,
    verify_bbr_profile,
    verify_congestion_controller,
    verify_ech_opts,
    wrap,
)


class TrustTunnelVerifier(OutboundVerifier):
    type_name = "trusttunnel"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))
        if "password" not in item or not wrap(item.get("password", "")):
            return False
        quote_numeric_fields(item, ("password",))
        for field in ("quic", "health-check"):
            if not ensure_bool(item, field):
                return False
        for field in ("max-connections", "min-streams", "max-streams", "cwnd"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        if not verify_congestion_controller(item) or not verify_bbr_profile(item):
            return False
        if "quic" in item:
            alpn = item.get("alpn")
            values = [part.strip().lower() for part in alpn] if isinstance(alpn, list) else []
            if item["quic"] is True and "h3" not in values:
                return False
            if item["quic"] is False and "h2" not in values:
                return False
        for field in ("client-fingerprint", "name-cert-verify", "certificate", "private-key"):
            if field in item and not isinstance(item[field], str):
                return False
        if not verify_ech_opts(item):
            return False
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("username", ""), item.get("password", ""))


class GostRelayVerifier(OutboundVerifier):
    type_name = "gost-relay"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("username", "password"):
            if field not in item:
                continue
            value = item.get(field)
            if isinstance(value, bool) or not (isinstance(value, str) or utils.is_number(value)):
                return False
            if isinstance(value, str):
                value = value.strip()
                if not value:
                    item.pop(field, None)
                    continue
                item[field] = value
        quote_numeric_fields(item, ("username", "password"))
        for field in ("forward", "ws", "mux", "tls", "skip-cert-verify"):
            if not ensure_bool(item, field):
                return False
        for field in ("sni", "name-cert-verify", "fingerprint", "certificate", "private-key", "client-fingerprint"):
            if not ensure_str(item, field):
                return False
        if "ws-opts" in item:
            ws_opts = item.get("ws-opts")
            if type(ws_opts) != dict:
                return False
            if "path" in ws_opts and not isinstance(ws_opts["path"], str):
                return False
            if "headers" in ws_opts:
                headers = ws_opts.get("headers")
                if type(headers) != dict:
                    return False
                for key, value in headers.items():
                    if not isinstance(key, str) or not isinstance(value, str):
                        return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("username", ""), item.get("password", ""))
