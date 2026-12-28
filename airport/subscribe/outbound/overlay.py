# -*- coding: utf-8 -*-

from __future__ import annotations

import re

from .base import OutboundVerifier, VerifyContext
from .common import wrap


class EasyTierVerifier(OutboundVerifier):
    type_name = "easytier"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("network-name", "")):
            return False
        peers = item.get("peers")
        listeners = item.get("listeners")

        def _valid_peer(peer: object) -> bool:
            if isinstance(peer, dict):
                return any(isinstance(peer.get(k), str) and peer.get(k, "").strip() for k in ("uri", "address"))
            return bool(wrap(peer))

        has_peers = isinstance(peers, list) and any(_valid_peer(peer) for peer in peers)
        has_listeners = isinstance(listeners, list) and any(
            isinstance(listener, str) and listener.strip() for listener in listeners
        )
        return bool(has_peers or has_listeners)

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("network-name", ""), item.get("network-secret", ""))


class TailscaleVerifier(OutboundVerifier):
    type_name = "tailscale"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("auth-key", ""), item.get("hostname", ""), item.get("control-url", ""))


class ZeroTierVerifier(OutboundVerifier):
    type_name = "zerotier"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        network = item.get("network")
        if not isinstance(network, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", network):
            return False
        item["network"] = network.lower()
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("network", ""), item.get("identity-secret", ""))
