# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

from .base import OutboundVerifier, VerifyContext
from .common import quote_numeric_fields, strict_str, wrap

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
    match = re.fullmatch(r"\s*([+-]?[0-9]+)-([+-]?[0-9]+)\s*", text)
    if not match:
        return False
    begin, end = int(match.group(1)), int(match.group(2))
    return 1 <= begin <= end <= 65535


def _read_varint(data: bytes, index: int) -> tuple[int, int] | None:
    value = 0
    for i in range(10):
        if index >= len(data):
            return None
        byte = data[index]
        index += 1
        if i == 9 and byte > 1:
            return None
        value |= (byte & 0x7F) << (7 * i)
        if not (byte & 0x80):
            return value, index
    return None


def _parse_protobuf_fields(data: bytes) -> list[tuple[int, int, object]] | None:
    fields: list[tuple[int, int, object]] = []
    index = 0
    size = len(data)
    while index < size:
        parsed = _read_varint(data, index)
        if parsed is None:
            return None
        tag, index = parsed
        field_number = tag >> 3
        wire_type = tag & 7
        if field_number <= 0 or field_number > 536870911:
            return None
        if wire_type == 0:
            parsed = _read_varint(data, index)
            if parsed is None:
                return None
            value, index = parsed
            fields.append((field_number, wire_type, value))
        elif wire_type == 1:
            if index + 8 > size:
                return None
            fields.append((field_number, wire_type, data[index : index + 8]))
            index += 8
        elif wire_type == 2:
            parsed = _read_varint(data, index)
            if parsed is None:
                return None
            length, index = parsed
            if length < 0 or index + length > size:
                return None
            fields.append((field_number, wire_type, data[index : index + length]))
            index += length
        elif wire_type == 5:
            if index + 4 > size:
                return None
            fields.append((field_number, wire_type, data[index : index + 4]))
            index += 4
        else:
            return None
    return fields


def _to_int32(value: int) -> int | None:
    if value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        return None
    if value <= 0x7FFFFFFF:
        return value
    if value >= 0xFFFFFFFF80000000:
        return value - 0x10000000000000000
    return None


def _decode_utf8(value: object) -> str | None:
    if not isinstance(value, bytes):
        return None
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _validate_tcp_fragment(data: bytes) -> bool:
    fields = _parse_protobuf_fields(data)
    if fields is None:
        return False
    values: dict[int, int] = {}
    for number, wire_type, value in fields:
        if number in (1, 2, 3, 4, 5, 6) and wire_type != 0:
            return False
        if number == 1:
            values[1] = 1 if value else 0
        elif number == 2:
            max_sleep = _to_int32(value)
            if max_sleep is None or not 0 <= max_sleep <= 100:
                return False
            values[2] = max_sleep
        elif number == 3:
            target = _to_int32(value)
            if target is None or target not in (0, 1):
                return False
            values[3] = target
        elif number == 4:
            min_len = _to_int32(value)
            if min_len is None or not 0 <= min_len <= 1024:
                return False
            values[4] = min_len
        elif number == 5:
            max_len = _to_int32(value)
            if max_len is None or not 0 <= max_len <= 1024:
                return False
            values[5] = max_len
        elif number == 6:
            max_fragments = _to_int32(value)
            if max_fragments is None or max_fragments < 0 or max_fragments > 16 or max_fragments == 1:
                return False
            values[6] = max_fragments
    if values.get(4, 0) > 0 and values.get(5, 0) > 0 and values[4] > values[5]:
        return False
    return True


def _validate_nonce_pattern(data: bytes) -> bool:
    fields = _parse_protobuf_fields(data)
    if fields is None:
        return False
    values: dict[int, int] = {}
    for number, wire_type, value in fields:
        if number in (1, 2, 3, 4) and wire_type != 0:
            return False
        if number == 1:
            nonce_type = _to_int32(value)
            if nonce_type is None or nonce_type not in (0, 1, 2, 3):
                return False
            values[1] = nonce_type
        elif number == 2:
            values[2] = 1 if value else 0
        elif number == 3:
            min_len = _to_int32(value)
            if min_len is None or not 0 <= min_len <= 12:
                return False
            values[3] = min_len
        elif number == 4:
            max_len = _to_int32(value)
            if max_len is None or not 0 <= max_len <= 12:
                return False
            values[4] = max_len
        elif number == 5:
            if wire_type != 2:
                return False
            text = _decode_utf8(value)
            if text is None:
                return False
            if not re.fullmatch(r"[0-9a-fA-F]*", text) or len(text) % 2 != 0:
                return False
            if len(text) // 2 > 12:
                return False
    if 3 in values and 4 in values and values[3] > values[4]:
        return False
    return True


def _validate_padding_pattern(data: bytes) -> bool:
    fields = _parse_protobuf_fields(data)
    if fields is None:
        return False
    for number, wire_type, value in fields:
        if number in (1, 2):
            if wire_type != 0:
                return False
            padding_len = _to_int32(value)
            if padding_len is None or not 0 <= padding_len <= 255:
                return False
    return True


def _validate_low_entropy_pattern(data: bytes) -> bool:
    fields = _parse_protobuf_fields(data)
    if fields is None:
        return False
    for number, wire_type, value in fields:
        if number == 1:
            if wire_type != 0:
                return False
            mode = _to_int32(value)
            if mode is None or mode not in (0, 1, 2, 3, 4):
                return False
        elif number == 2:
            if wire_type != 0:
                return False
            rotation = _to_int32(value)
            if rotation is None or not (0 <= rotation <= 15 or (16 <= rotation <= 240 and rotation % 16 == 0)):
                return False
    return True


def _valid_protobuf(data: bytes) -> bool:
    fields = _parse_protobuf_fields(data)
    if fields is None:
        return False
    for number, wire_type, value in fields:
        if number in (1, 2):
            if wire_type != 0:
                return False
        elif number == 3:
            if wire_type != 2 or not _validate_tcp_fragment(value):
                return False
        elif number == 4:
            if wire_type != 2 or not _validate_nonce_pattern(value):
                return False
        elif number == 5:
            if wire_type != 2 or not _validate_padding_pattern(value):
                return False
        elif number == 6:
            if wire_type != 2 or not _validate_low_entropy_pattern(value):
                return False
    return True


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
        if not has_port and not has_range:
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
                if not _valid_protobuf(decoded):
                    return False
                item["traffic-pattern"] = pattern
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))

        if "transport" in item:
            raw_transport = strict_str(item.get("transport"), allow_none=True)
            if raw_transport is None:
                return False
            transport = raw_transport.upper() or "TCP"
        else:
            transport = "TCP"
        if transport not in MIERU_TRANSPORTS:
            return False
        item["transport"] = transport
        if "multiplexing" in item:
            multiplexing = strict_str(item.get("multiplexing"), allow_none=True)
            if multiplexing is None or multiplexing not in MIERU_MULTIPLEXING:
                return False
            if multiplexing:
                item["multiplexing"] = multiplexing
            else:
                item.pop("multiplexing", None)
        if "handshake-mode" in item:
            handshake = strict_str(item.get("handshake-mode"), allow_none=True)
            if handshake is None or handshake not in MIERU_HANDSHAKE:
                return False
            if handshake:
                item["handshake-mode"] = handshake
            else:
                item.pop("handshake-mode", None)
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        return (
            self.type_name,
            str(item.get("username") or ""),
            str(item.get("password") or ""),
            wrap(item.get("transport", "TCP")).upper() or "TCP",
            wrap(item.get("port-range", "")),
        )
