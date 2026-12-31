# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

import utils
from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, quote_numeric_fields, wrap

SUDOKU_AEAD = ("", "chacha20-poly1305", "aes-128-gcm", "none")
SUDOKU_TABLES = ("", "prefer_ascii", "prefer_entropy", "up_ascii_down_entropy", "up_entropy_down_ascii")
SUDOKU_TABLE_ALIASES = {"ascii": "prefer_ascii", "entropy": "prefer_entropy"}
SUDOKU_UDP_MODES = ("", "on", "off", "force")
SUDOKU_MULTIPLEX = ("", "off", "auto", "on")
HTTPMASK_MODES = ("", "legacy", "stream", "poll", "auto", "ws")


def _valid_x25519_key(text: str) -> bool:
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        return False
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:
        return False
    if len(raw) != 32:
        return False
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == text


def _valid_path_root(value: str) -> str | None:
    text = value.strip().strip("/")
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        return None
    return text


def _valid_custom_pattern(text: str) -> bool:
    cleaned = text.strip().replace(" ", "").lower()
    if len(cleaned) != 8:
        return False
    if any(ch not in "xpv" for ch in cleaned):
        return False
    return cleaned.count("x") == 2 and cleaned.count("p") == 2 and cleaned.count("v") == 4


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

        server_key = ""
        if "server-key" in item:
            raw_server_key = item.get("server-key")
            if not isinstance(raw_server_key, str):
                return False
            server_key = raw_server_key.strip()
            if not server_key:
                item.pop("server-key", None)
            else:
                if not _valid_x25519_key(server_key):
                    return False
                item["server-key"] = server_key
        is_v2 = bool(server_key)
        if is_v2 and not _valid_x25519_key(wrap(item.get("key", ""))):
            return False

        table_type = ""
        if "table-type" in item:
            table = wrap(item.get("table-type", "")).lower()
            table = SUDOKU_TABLE_ALIASES.get(table, table)
            if table not in SUDOKU_TABLES:
                return False
            if is_v2 and table not in ("", "prefer_ascii", "prefer_entropy"):
                return False
            if table:
                item["table-type"] = table
            else:
                item.pop("table-type", None)
            table_type = table
        if "multiplex" in item:
            multiplex = wrap(item.get("multiplex", "")).lower()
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
                if not text or not re.fullmatch(r"[+-]?[0-9]+", text):
                    return None
                return int(text)
            return None

        if "padding-rate" in item:
            value = item.get("padding-rate")
            if isinstance(value, bool):
                return False
            if isinstance(value, str):
                text = value.strip()
                if not text:
                    return False
                try:
                    rate = float(text)
                except ValueError:
                    return False
            elif isinstance(value, (int, float)):
                rate = float(value)
            else:
                return False
            if rate != rate or rate in (float("inf"), float("-inf")) or not 0 <= rate <= 1:
                return False
            item["padding-rate"] = rate
        if not ensure_bool(item, "enable-pure-downlink"):
            return False
        for field in ("http-mask", "http-mask-tls"):
            if not ensure_bool(item, field):
                return False
        if "http-mask-mode" in item:
            mode = wrap(item.get("http-mask-mode", "")).lower()
            if mode not in HTTPMASK_MODES:
                return False
            if mode:
                item["http-mask-mode"] = mode
            else:
                item.pop("http-mask-mode", None)
        if "http-mask-host" in item:
            host = item.get("http-mask-host")
            if not isinstance(host, str):
                return False
            host = host.strip()
            if host:
                item["http-mask-host"] = host
            else:
                item.pop("http-mask-host", None)
        if "path-root" in item:
            root = item.get("path-root")
            if not isinstance(root, str):
                return False
            if not root.strip():
                item.pop("path-root", None)
            else:
                normalized = _valid_path_root(root)
                if normalized is None:
                    return False
                item["path-root"] = normalized
        if "http-mask-multiplex" in item:
            multiplex = wrap(item.get("http-mask-multiplex", "")).lower()
            if multiplex not in SUDOKU_MULTIPLEX:
                return False
            if multiplex:
                item["http-mask-multiplex"] = multiplex
            else:
                item.pop("http-mask-multiplex", None)
        if "udp-mode" in item:
            udp_mode = wrap(item.get("udp-mode", "")).lower()
            if udp_mode not in SUDOKU_UDP_MODES:
                return False
            if not is_v2 and udp_mode:
                return False
            if udp_mode:
                item["udp-mode"] = udp_mode
            else:
                item.pop("udp-mode", None)
        if "conns" in item:
            conns = _int_value(item.get("conns"))
            if conns is None or conns < 0:
                return False
            if not is_v2 and conns != 0:
                return False
            item["conns"] = conns
        custom_tables = []
        if "custom-tables" in item:
            tables = item.get("custom-tables")
            if not isinstance(tables, list) or not all(isinstance(part, str) and part.strip() for part in tables):
                return False
            custom_tables = [part.strip() for part in tables]
            item["custom-tables"] = custom_tables
        custom_table = ""
        if "custom-table" in item:
            table = item.get("custom-table")
            if not isinstance(table, str):
                return False
            table = table.strip()
            if table:
                item["custom-table"] = table
                custom_table = table
            else:
                item.pop("custom-table", None)
        if table_type != "prefer_ascii":
            if custom_tables:
                if not all(_valid_custom_pattern(part) for part in custom_tables):
                    return False
            elif custom_table and not _valid_custom_pattern(custom_table):
                return False
        if "httpmask" in item:
            httpmask = item.get("httpmask")
            if type(httpmask) != dict:
                return False
            if "disable" in httpmask and type(httpmask["disable"]) != bool:
                return False
            if "tls" in httpmask and type(httpmask["tls"]) != bool:
                return False
            disabled = httpmask.get("disable") is True
            if "host" in httpmask:
                host = httpmask.get("host")
                if not isinstance(host, str):
                    return False
                host = host.strip()
                if host:
                    if not disabled and "/" in host:
                        return False
                    httpmask["host"] = host
                else:
                    httpmask.pop("host", None)
            if not disabled:
                if "mode" in httpmask:
                    if httpmask.get("mode") is None:
                        httpmask.pop("mode", None)
                    else:
                        mode = wrap(httpmask.get("mode", "")).lower()
                        if mode not in HTTPMASK_MODES:
                            return False
                        if is_v2 and mode:
                            return False
                        if mode:
                            httpmask["mode"] = mode
                        else:
                            httpmask.pop("mode", None)
                if "path-root" in httpmask:
                    root = httpmask.get("path-root")
                    if not isinstance(root, str):
                        return False
                    if not root.strip():
                        httpmask.pop("path-root", None)
                    else:
                        normalized = _valid_path_root(root)
                        if normalized is None:
                            return False
                        if is_v2:
                            return False
                        httpmask["path-root"] = normalized
                if "multiplex" in httpmask:
                    multiplex = wrap(httpmask.get("multiplex", "")).lower()
                    if multiplex not in SUDOKU_MULTIPLEX:
                        return False
                    if is_v2 and multiplex:
                        return False
                    if multiplex:
                        httpmask["multiplex"] = multiplex
                    else:
                        httpmask.pop("multiplex", None)
            if not disabled and is_v2 and item.get("udp-mode") == "force" and httpmask.get("tls") is not True:
                return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "key"
