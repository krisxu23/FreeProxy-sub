# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import ipaddress
import os
import re

import utils

BOOL_FIELDS = ("udp", "tls", "skip-cert-verify", "tfo", "mptcp")
BUILTIN_TYPES = ("direct", "dns", "reject", "rematch")
IP_VERSIONS = ("dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer")
CONGESTION_CONTROLLERS = ("cubic", "bbr", "new_reno", "bbr_meta_v1", "bbr_meta_v2", "reno", "bbr3")
BBR_PROFILES = ("", "standard", "conservative", "aggressive")
TRAFFIC_PATTERN = re.compile(r"^\d+(\.\d+)?(\s+)?([kmgt]?bps)?$", re.I)
STRICT_TRAFFIC_PATTERN = re.compile(r"^[0-9]+(?:\s*[KMGT]?[Bb]ps)?$")
SHA256_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_INT_STR_RE = re.compile(r"^[+-]?[0-9]+$")


class QuotedStr(str):
    pass


def quoted_scalar(dumper: object, data: object) -> object:
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')


def wrap(text: object) -> str:
    if utils.is_number(text):
        return str(text).strip()
    if isinstance(text, str):
        return text.strip()
    return ""


def strict_str(value: object, *, allow_number: bool = False, allow_none: bool = False) -> str | None:
    if value is None:
        return "" if allow_none else None
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        return value.strip()
    if allow_number and utils.is_number(value):
        return str(value).strip()
    return None


def is_safe_relative_path(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or os.path.isabs(text):
        return False
    if "\\" in text or ":" in text or text.startswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return bool(parts) and all(part != ".." for part in parts)


def canonical_key_value(value: object) -> object:
    if isinstance(value, dict):
        return tuple(sorted((str(k), canonical_key_value(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(canonical_key_value(v) for v in value)
    if isinstance(value, str):
        return str(value)
    return value


def normalize_name(item: dict[str, object]) -> bool:
    raw = item.get("name")
    if not isinstance(raw, str):
        return False
    name = raw.strip()
    if not name:
        return False
    item["name"] = name
    return True


def normalize_server(item: dict[str, object]) -> bool:
    raw = item.get("server")
    if not isinstance(raw, str):
        return False
    server = raw.strip().lower()
    if not server:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in server):
        return False

    if server.startswith("[") and server.endswith("]"):
        server = server[1:-1].strip()
        if not server:
            return False
        try:
            ipaddress.IPv6Address(server)
        except Exception:
            return False
    elif "[" in server or "]" in server:
        return False
    elif ":" in server:
        # Must be a valid unbracketed IPv6 literal, not host:port or malformed IPv6 like "1:2"
        try:
            ipaddress.IPv6Address(server)
        except Exception:
            return False

    if server.startswith("::"):
        # ipv6 addresses starting with "::" can break yaml loading
        try:
            server = ipaddress.IPv6Address(server).exploded
        except Exception:
            return False

    item["server"] = server
    return True


def _parse_port(port: object) -> int | None:
    if isinstance(port, bool) or port is None:
        return None
    if isinstance(port, int):
        value = port
    elif isinstance(port, float):
        if not port.is_integer():
            return None
        value = int(port)
    elif isinstance(port, str):
        text = port.strip()
        if not text or not text.isascii() or not text.isdigit():
            return None
        value = int(text)
    else:
        return None
    return value if 0 < value <= 65535 else None


def check_ports(port: object, ranges: object, protocol: str) -> bool:
    protocol = utils.trim(protocol).lower()
    flag = _parse_port(port) is not None

    if protocol not in ("hysteria", "hysteria2") or not ranges:
        return flag

    # C2: hysteria/hysteria2 端口跳跃 (ports) — 校验端口段; 仅写 ports 未写 port 时视为通过
    if not parse_port_ranges(ranges):
        return False
    if flag:
        return True
    if not (port is None or (isinstance(port, str) and not port.strip())):
        return False
    return _has_concrete_port_range(ranges)


UINT64_MAX = 2**64 - 1


def _parse_uint_bound(text: str, max_value: int | None = None, min_value: int = 0) -> int | None:
    value = text.strip().strip("[]").strip()
    if not re.fullmatch(r"[0-9]+", value):
        return None
    number = int(value)
    if number < min_value:
        return None
    if max_value is not None and number > max_value:
        return None
    return number


def _has_concrete_port_range(ranges: object) -> bool:
    text = wrap(ranges)
    if not text or text == "*":
        return False
    return any(re.search(r"\d", part) for part in re.split(r"/|,", text))


def parse_port_ranges(ranges: object) -> bool:
    if ranges is None or isinstance(ranges, bool) or not isinstance(ranges, (str, int, float)):
        return False
    if isinstance(ranges, float):
        if ranges != ranges or ranges in (float("inf"), float("-inf")) or not ranges.is_integer():
            return False
        ranges = int(ranges)
    text = str(ranges).strip()
    if not text or text == "*":
        return True

    nums = [num.strip() for num in re.split(r"/|,", text)]
    nums = [num for num in nums if num]
    if len(nums) > 28:
        return False

    for num in nums:
        if "-" in num:
            parts = num.split("-", maxsplit=1)
            start_text, end_text = parts[0].strip(), parts[1].strip()
            if not start_text or not end_text:
                return False
        else:
            start_text = end_text = num
        if (
            _parse_uint_bound(start_text, 65535, min_value=1) is None
            or _parse_uint_bound(end_text, 65535, min_value=1) is None
        ):
            return False

    return True


def _normalize_port(item: dict[str, object]) -> None:
    if "port" not in item:
        return
    value = item.get("port")
    if value is None or (isinstance(value, str) and not value.strip()):
        item.pop("port", None)
        return
    parsed = _parse_port(value)
    if parsed is not None:
        item["port"] = parsed


def check_required_port(item: dict[str, object], protocol: str) -> bool:
    if not check_ports(item.get("port", ""), item.get("ports", None), protocol):
        return False
    _normalize_port(item)
    return True


def check_optional_port(item: dict[str, object], protocol: str) -> bool:
    if "port" not in item:
        return True
    value = item.get("port")
    if value is None or (isinstance(value, str) and not value.strip()):
        item.pop("port", None)
        return True
    if not check_ports(value, item.get("ports", None), protocol):
        return False
    _normalize_port(item)
    return True


def check_common_optional(item: dict[str, object]) -> bool:
    if "uuid" in item and not utils.verify_uuid(item.get("uuid")):
        if not (utils.trim(str(item.get("type", ""))).lower() == "tuic" and wrap(item.get("token", ""))):
            return False

    for attribute in ["servername", "sni"]:
        if attribute in item and not isinstance(item[attribute], str):
            return False

    for attribute in BOOL_FIELDS:
        if attribute in item and type(item[attribute]) != bool:
            return False

    if "ip-version" in item:
        version = strict_str(item.get("ip-version"), allow_none=True)
        if version is None:
            return False
        if version:
            if version not in IP_VERSIONS:
                return False
            item["ip-version"] = version
        else:
            item.pop("ip-version", None)

    if "alpn" in item:
        alpn = item.get("alpn")
        if type(alpn) != list:
            return False
        if not all(isinstance(part, str) and part.strip() for part in alpn):
            return False
        item["alpn"] = [part.strip() for part in alpn]

    return True


def verify_fingerprint(item: dict[str, object]) -> bool:
    # mihomo treats a malformed certificate pin as a fatal configuration error.
    if "fingerprint" not in item:
        return True

    fingerprint = item.get("fingerprint")
    if fingerprint in (None, ""):
        item.pop("fingerprint", None)
        return True

    if not isinstance(fingerprint, str):
        if not utils.is_number(fingerprint):
            return False
        fingerprint = str(fingerprint)

    fingerprint = utils.trim(fingerprint).replace(":", "").lower()
    if not SHA256_FINGERPRINT_PATTERN.fullmatch(fingerprint):
        return False

    item["fingerprint"] = fingerprint
    return True


def finalize_auth(item: dict[str, object], field: str | None) -> bool:
    if not field:
        return True
    value = item.get(field)
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return False
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return False
        item[field] = QuotedStr(value) if utils.is_number(value) else value
        return True
    if not utils.is_number(value):
        return False
    item[field] = QuotedStr(str(value))
    return True


def quote_numeric_fields(item: dict[str, object], fields: tuple[str, ...]) -> None:
    for field in fields:
        if field not in item:
            continue
        value = item.get(field)
        if isinstance(value, str):
            value = value.strip()
            if not value:
                item.pop(field, None)
                continue
            item[field] = value
        if utils.is_number(item[field]):
            item[field] = QuotedStr(str(item[field]).strip())


def ensure_non_negative_number(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    value = item[field]
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, str):
        text = value.strip()
        if _INT_STR_RE.fullmatch(text):
            number = int(text)
            if number < 0:
                return False
            item[field] = number
            return True
    if not utils.is_number(value):
        return False
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    if number != number or number in (float("inf"), float("-inf")) or number < 0:
        return False
    if not number.is_integer():
        return False
    item[field] = int(number)
    return True


def ensure_number(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    value = item[field]
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, str):
        text = value.strip()
        if _INT_STR_RE.fullmatch(text):
            item[field] = int(text)
            return True
    if not utils.is_number(value):
        return False
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    if number != number or number in (float("inf"), float("-inf")):
        return False
    item[field] = int(number) if number.is_integer() else number
    return True


def ensure_integer(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    value = item[field]
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, str):
        text = value.strip()
        if _INT_STR_RE.fullmatch(text):
            item[field] = int(text)
            return True
    if not utils.is_number(value):
        return False
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    if number != number or number in (float("inf"), float("-inf")) or not number.is_integer():
        return False
    item[field] = int(number)
    return True


def ensure_bool(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    return type(item[field]) == bool


def ensure_str(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    return isinstance(item[field], str)


def is_valid_ip(text: str) -> bool:
    text = utils.trim(text)
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except Exception:
        return False


def verify_strict_traffic(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True

    traffic = item.get(field, "")
    if traffic is None or (isinstance(traffic, str) and traffic.strip().lower() == "null"):
        item.pop(field)
        return True

    if utils.is_number(traffic):
        traffic = str(traffic)
    text = utils.trim(traffic)
    if not STRICT_TRAFFIC_PATTERN.fullmatch(text):
        return False
    item[field] = text
    return True


def verify_ech_opts(item: dict[str, object], field: str = "ech-opts") -> bool:
    if field not in item:
        return True
    ech = item.get(field)
    if type(ech) != dict:
        return False
    if "enable" in ech and type(ech["enable"]) != bool:
        return False
    for key in ("config", "query-server-name"):
        if key in ech and not isinstance(ech[key], str):
            return False
    if ech.get("enable") is True and isinstance(ech.get("config"), str) and ech["config"].strip():
        try:
            base64.b64decode(ech["config"].strip(), validate=True)
        except Exception:
            return False
    return True


def normalize_ports_field(item: dict[str, object]) -> bool:
    if "ports" not in item:
        return True
    ranges = item.get("ports")
    if not parse_port_ranges(ranges):
        return False
    if isinstance(ranges, bool):
        return False
    if isinstance(ranges, float):
        item["ports"] = str(int(ranges))
    elif isinstance(ranges, int):
        item["ports"] = str(ranges)
    elif isinstance(ranges, str):
        item["ports"] = ranges.strip()
    return True


def verify_traffic(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True

    traffic = item.get(field, "")
    if traffic is None or (isinstance(traffic, str) and traffic.strip().lower() == "null"):
        item.pop(field)
        return True

    if utils.is_number(traffic):
        traffic = str(traffic)
    text = utils.trim(traffic)
    if not TRAFFIC_PATTERN.match(text):
        return False
    item[field] = text
    return True


def verify_congestion_controller(item: dict[str, object]) -> bool:
    if "congestion-controller" not in item:
        return True
    value = item.get("congestion-controller")
    if value is None:
        item.pop("congestion-controller", None)
        return True
    if not isinstance(value, str):
        return False
    return value in CONGESTION_CONTROLLERS


def verify_bbr_profile(item: dict[str, object]) -> bool:
    if "bbr-profile" not in item:
        return True
    value = item.get("bbr-profile")
    if value is None:
        item.pop("bbr-profile", None)
        return True
    profile = strict_str(value)
    if profile is None or profile not in BBR_PROFILES:
        return False
    if profile:
        item["bbr-profile"] = profile
    else:
        item.pop("bbr-profile", None)
    return True


def verify_hop_interval(item: dict[str, object], allow_range: bool = True, max_value: int = UINT64_MAX) -> bool:
    if "hop-interval" not in item:
        return True
    value = item.get("hop-interval")
    if value is None:
        item.pop("hop-interval", None)
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        if value < 0 or value > max_value:
            return False
        item["hop-interval"] = str(value) if allow_range else value
        return True
    if isinstance(value, float):
        if not value.is_integer() or value < 0 or value > max_value:
            return False
        item["hop-interval"] = str(int(value)) if allow_range else int(value)
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        if allow_range:
            item["hop-interval"] = ""
            return True
        return False
    if re.fullmatch(r"[0-9]+", text):
        number = _parse_uint_bound(text, max_value)
        if number is None:
            return False
        item["hop-interval"] = str(number) if allow_range else number
        return True
    if not allow_range:
        return False
    if "-" in text:
        parts = text.split("-", maxsplit=1)
        start = _parse_uint_bound(parts[0], max_value)
        end = _parse_uint_bound(parts[1], max_value)
        if start is None or end is None:
            return False
        if start > end:
            start, end = end, start
        item["hop-interval"] = f"{start}-{end}"
        return True
    number = _parse_uint_bound(text, max_value)
    if number is None:
        return False
    item["hop-interval"] = str(number)
    return True


def endpoint_key(item: dict[str, object]) -> str:
    server = item.get("server")
    port = item.get("port")
    if server:
        if port is not None and port != "":
            return f"{server}:{port}"
        port_span = item.get("ports") or item.get("port-range") or ""
        return f"{server}:{port_span}"
    protocol = str(item.get("type") or "").strip().lower()
    if protocol in BUILTIN_TYPES:
        return f"{protocol}:{item.get('name')}"
    return protocol
