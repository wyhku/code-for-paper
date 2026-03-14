"""
Tests for the whitelist manager.
"""

from __future__ import annotations

import pytest

from src.detector.anomaly import RequestFeatures
from src.detector.whitelist import WhitelistManager


CONFIG_WITH_WHITELIST = {
    "whitelist": {
        "ip_ranges": ["192.168.0.0/16", "10.0.0.0/8"],
        "uri_prefixes": ["/static/", "/health", "/favicon.ico"],
        "user_agent_patterns": [r"Googlebot", r"Bingbot"],
    }
}

CONFIG_NO_WHITELIST = {}


def req(uri="/api/test", ip="5.6.7.8", ua=""):
    return RequestFeatures(uri=uri, method="GET", params={}, client_ip=ip, user_agent=ua)


class TestWhitelistManager:
    def setup_method(self):
        self.wl = WhitelistManager(CONFIG_WITH_WHITELIST)

    def test_private_ip_allowed(self):
        assert self.wl.is_whitelisted(req(ip="192.168.1.100"))
        assert self.wl.is_whitelisted(req(ip="10.0.0.1"))

    def test_public_ip_not_allowed(self):
        assert not self.wl.is_whitelisted(req(ip="203.0.113.10"))

    def test_static_uri_allowed(self):
        assert self.wl.is_whitelisted(req(uri="/static/app.js"))

    def test_health_uri_allowed(self):
        assert self.wl.is_whitelisted(req(uri="/health"))

    def test_api_uri_not_allowed(self):
        assert not self.wl.is_whitelisted(req(uri="/api/users"))

    def test_googlebot_allowed(self):
        assert self.wl.is_whitelisted(req(ua="Mozilla/5.0 (compatible; Googlebot/2.1)"))

    def test_unknown_ua_not_allowed(self):
        assert not self.wl.is_whitelisted(req(ua="curl/7.68.0"))

    def test_invalid_ip_not_allowed(self):
        assert not self.wl.is_whitelisted(req(ip="not-an-ip"))

    def test_empty_config(self):
        wl = WhitelistManager(CONFIG_NO_WHITELIST)
        assert not wl.is_whitelisted(req(ip="192.168.1.1"))
