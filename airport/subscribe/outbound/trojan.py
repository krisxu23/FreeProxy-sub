# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import wrap
from .tls import verify_reality_opts
from .transport import normalize_httpupgrade, verify_grpc_opts, verify_ws_opts


class TrojanVerifier(OutboundVerifier):
    type_name = "trojan"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        network = normalize_httpupgrade(item)
        if network and network not in ("tcp", "ws", "grpc"):
            return False

        # Trojan outbound no longer has flow; drop leftover XTLS values
        item.pop("flow", None)

        if not verify_ws_opts(item, network):
            return False
        if not verify_grpc_opts(item, network):
            return False
        if ctx.is_mihomo:
            if not verify_reality_opts(item):
                return False
        else:
            item.pop("reality-opts", None)

        if "ss-opts" in item:
            ss_opts = item.get("ss-opts")
            if type(ss_opts) != dict:
                return False
        return True
