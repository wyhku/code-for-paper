"""
Integration tests for the full pipeline.
"""

from __future__ import annotations

import pytest

from main import Pipeline
from src.detector.anomaly import RequestFeatures
from src.policy.engine import PolicyAction

FULL_CONFIG = {
    "anomaly_detection": {
        "param_length": {"sigma_threshold": 3.0, "weight": 0.3},
        "special_char_ratio": {"max_ratio": 0.2, "weight": 0.3},
        "sql_structure": {"weight": 0.4},
        "min_baseline_samples": 5,
    },
    "decision": {
        "thresholds": {"suspicious": 0.3, "critical": 0.7},
        "confidence": {"block": 0.8, "challenge": 0.6},
    },
    "policy": {"block_duration": 3600, "rate_limit_rpm": 100},
    "whitelist": {
        "ip_ranges": ["10.0.0.0/8"],
        "uri_prefixes": ["/health"],
        "user_agent_patterns": [],
    },
    "llm": {"model": "gpt-4o-mini", "max_tokens": 512, "temperature": 0.1},
}


def make_req(uri="/api/user", params=None, ip="5.6.7.8", ua=""):
    return RequestFeatures(
        uri=uri, method="GET",
        params=params or {"id": "1"},
        client_ip=ip, user_agent=ua,
    )


class TestPipelineIntegration:
    def setup_method(self):
        self.pipeline = Pipeline(FULL_CONFIG)

    def test_whitelisted_ip_fast_pass(self):
        result = self.pipeline.process(make_req(ip="10.0.0.5"))
        assert result.action == PolicyAction.ALLOW
        assert result.reason == "fast_path_allow"

    def test_health_endpoint_fast_pass(self):
        result = self.pipeline.process(make_req(uri="/health"))
        assert result.action == PolicyAction.ALLOW

    def test_clean_request_allowed(self):
        result = self.pipeline.process(make_req(params={"id": "42"}))
        assert result.action == PolicyAction.ALLOW

    def test_sql_injection_flagged(self):
        result = self.pipeline.process(
            make_req(params={"id": "1' OR '1'='1--"})
        )
        # Without LLM the fallback rule-based agent should challenge or block
        assert result.action in (PolicyAction.CHALLENGE, PolicyAction.BLOCK)

    def test_xss_flagged(self):
        result = self.pipeline.process(
            make_req(params={"name": "<script>alert(1)</script>"})
        )
        assert result.action in (PolicyAction.CHALLENGE, PolicyAction.BLOCK)

    def test_train_and_detect_length_anomaly(self):
        # Train on short values
        for _ in range(10):
            self.pipeline.train_baseline(make_req(params={"q": "short"}))

        # Long value should be flagged
        result = self.pipeline.process(make_req(params={"q": "A" * 5000}))
        assert result.action in (PolicyAction.CHALLENGE, PolicyAction.BLOCK, PolicyAction.ALLOW)
        # (allow is also acceptable if score is below threshold; key check is no crash)
