# -*- coding: utf-8 -*-

from __future__ import annotations

import re

import utils
from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, quote_numeric_fields, wrap

SUDOKU_AEAD = ("", "chacha20-poly1305", "aes-128-gcm", "none")
SUDOKU_TABLES = ("", "prefer_ascii", "prefer_entropy", "up_ascii_down_entropy", "up_entropy_down_ascii")
SUDOKU_MULTIPLEX = ("", "off", "auto", "on")
HTTPMASK_MODES = ("", "legacy", "stream", "poll", "auto", "ws")


class SudokuVerifier(OutboundVerifier):
    type_name = "sudoku"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("key", "")):
            return False
        quote_numeric_fields(item, ("key",))
        if "aead-method" in item:
            aead = wrap(item.get("aead-method", ""))
            if aead not in SUDOKU_AEAD:
                return False
            if aead:
                item["aead-method"] = aead
            else:
                item.pop("aead-method", None)
        if "table-type" in item:
            table = wrap(item.get("table-type", ""))
            if table not in SUDOKU_TABLES:
                return False
            if table:
                item["table-type"] = table
            else:
                item.pop("table-type", None)
        if "multiplex" in item:
            multiplex = wrap(item.get("multiplex", ""))
            if multiplex not in SUDOKU_MULTIPLEX:
                return False
            if multiplex:
                item["multiplex"] = multiplex
            else:
                item.pop("multiplex", None)
        def _int_value(value: object) -> int | None:
            if isinstance(value, bool):
                return None
            if isinstance(value, int):
                return value
            if isinstance(value, float):
                return int(value) if value.is_integer() else None
            if isinstance(value, str):
                text = value.strip()
                if not text or not re.fullmatch(r"[+-]?\d+", text):
                    return None
                return int(text)
            return None

        for field in ("padding-min", "padding-max"):
            if field in item:
                value = _int_value(item[field])
                if value is None or value < 0 or value > 100:
                    return False
                item[field] = value
        if "padding-min" in item and "padding-max" in item and item["padding-min"] > item["padding-max"]:
            return False
        if not ensure_bool(item, "enable-pure-downlink"):
            return False
        if "httpmask" in item:
            httpmask = item.get("httpmask")
            if type(httpmask) != dict:
                return False
            if "mode" in httpmask:
                if httpmask.get("mode") is None:
                    httpmask.pop("mode", None)
                else:
                    mode = wrap(httpmask.get("mode", ""))
                    if mode not in HTTPMASK_MODES:
                        return False
                    if mode:
                        httpmask["mode"] = mode
                    else:
                        httpmask.pop("mode", None)
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "key"
