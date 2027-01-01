# -*- coding: utf-8 -*-

from __future__ import annotations

import utils
from .base import OutboundVerifier, VerifyContext
from .common import QuotedStr


class _UserPassVerifier(OutboundVerifier):
    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("username", "password"):
            if field not in item:
                continue
            value = item.get(field)
            if value is None:
                continue
            if isinstance(value, bool):
                return False
            if isinstance(value, (int, float)):
                if not utils.is_number(value):
                    return False
                item[field] = QuotedStr(str(value))
            elif isinstance(value, str):
                text = value.strip()
                if not text:
                    item.pop(field, None)
                    continue
                item[field] = QuotedStr(text) if utils.is_number(text) else text
            else:
                return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        # R4-09: 同端点不同账号密码是不同节点, 去重键必须包含凭据
        return (self.type_name, str(item.get("username") or ""), str(item.get("password") or ""))


class HttpVerifier(_UserPassVerifier):
    type_name = "http"


class Socks5Verifier(_UserPassVerifier):
    type_name = "socks5"
