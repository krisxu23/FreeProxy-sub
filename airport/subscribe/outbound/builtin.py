# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import wrap


class _BuiltinVerifier(OutboundVerifier):
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("name", ""))


class DirectVerifier(_BuiltinVerifier):
    type_name = "direct"


class DnsVerifier(_BuiltinVerifier):
    type_name = "dns"


class RejectVerifier(_BuiltinVerifier):
    type_name = "reject"


class RematchVerifier(_BuiltinVerifier):
    type_name = "rematch"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for key in ("target-rematch-name", "target-sub-rule"):
            if key in item and not isinstance(item.get(key), str):
                return False
        return bool(wrap(item.get("target-rematch-name", "")) or wrap(item.get("target-sub-rule", "")))
