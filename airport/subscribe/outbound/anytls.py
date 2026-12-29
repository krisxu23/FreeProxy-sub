# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, ensure_non_negative_number, ensure_str, verify_ech_opts
from .tls import verify_security_modes


class AnyTLSVerifier(OutboundVerifier):
    type_name = "anytls"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("idle-session-check-interval", "idle-session-timeout", "min-idle-session"):
            if not ensure_non_negative_number(item, field):
                return False
        if not ensure_bool(item, "disable-reuse"):
            return False
        for field in ("client-metadata", "certificate", "private-key", "client-fingerprint", "name-cert-verify"):
            if not ensure_str(item, field):
                return False
        if not verify_ech_opts(item):
            return False
        item.pop("reality-opts", None)
        if not verify_security_modes(item, require_tls=False):
            return False
        return True
