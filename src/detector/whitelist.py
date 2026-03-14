"""
Whitelist manager.

Requests from trusted sources (CDNs, internal health-checkers, well-known
crawlers) are fast-passed without anomaly scoring.  The whitelist is loaded
from a YAML/JSON configuration and kept in memory with optional Redis-backed
refresh.

Reference: Section 3 of the paper – "Three-Layer Defence: Layer 1 Whitelist".
"""

from __future__ import annotations

import ipaddress
import re
from typing import Set

from src.detector.anomaly import RequestFeatures


class WhitelistManager:
    """
    Checks whether a request can be fast-passed.

    Three sub-lists are maintained:
    - CIDR ranges for trusted IP blocks
    - Exact or prefix URI paths (static assets, health endpoints)
    - User-Agent substring patterns (known-good crawlers / CDN probes)
    """

    def __init__(self, config: dict) -> None:
        wl = config.get("whitelist", {})
        self._ip_ranges: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
            ipaddress.ip_network(cidr, strict=False)
            for cidr in wl.get("ip_ranges", [])
        ]
        self._uri_prefixes: Set[str] = set(wl.get("uri_prefixes", []))
        self._ua_patterns: list[re.Pattern] = [
            re.compile(p, re.IGNORECASE) for p in wl.get("user_agent_patterns", [])
        ]

    def is_whitelisted(self, request: RequestFeatures) -> bool:
        """Return *True* if the request should be fast-passed."""
        # 1. IP whitelist
        try:
            addr = ipaddress.ip_address(request.client_ip)
            if any(addr in net for net in self._ip_ranges):
                return True
        except ValueError:
            pass

        # 2. URI prefix whitelist (static assets, health probes)
        if any(request.uri.startswith(prefix) for prefix in self._uri_prefixes):
            return True

        # 3. User-Agent whitelist
        if any(pat.search(request.user_agent) for pat in self._ua_patterns):
            return True

        return False
