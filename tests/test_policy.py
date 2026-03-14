"""
Tests for the policy engine.
"""

from __future__ import annotations

import pytest

from src.agent.llm_agent import AgentDecision
from src.detector.anomaly import RequestFeatures
from src.policy.engine import PolicyAction, PolicyEngine


POLICY_CONFIG = {
    "decision": {
        "thresholds": {"suspicious": 0.3, "critical": 0.7},
        "confidence": {"block": 0.8, "challenge": 0.6},
    },
    "policy": {
        "block_duration": 3600,
        "rate_limit_rpm": 100,
    },
}


def make_request(ip="1.2.3.4", uri="/api/user"):
    return RequestFeatures(uri=uri, method="GET", params={}, client_ip=ip)


def make_decision(action="allow", confidence=0.9, attack_type=None):
    return AgentDecision(action=action, confidence=confidence, attack_type=attack_type)


class TestPolicyEngine:
    def setup_method(self):
        self.engine = PolicyEngine(POLICY_CONFIG)

    def test_fast_allow(self):
        result = self.engine.fast_allow(make_request())
        assert result.action == PolicyAction.ALLOW
        assert result.reason == "fast_path_allow"

    def test_agent_allow(self):
        result = self.engine.execute(make_request(), make_decision("allow", 0.95))
        assert result.action == PolicyAction.ALLOW

    def test_block_high_confidence(self):
        result = self.engine.execute(
            make_request(), make_decision("block", 0.85, "sql_injection")
        )
        assert result.action == PolicyAction.BLOCK
        assert "sql_injection" in result.reason

    def test_block_downgraded_to_challenge(self):
        # confidence < 0.8 → block should be downgraded
        result = self.engine.execute(
            make_request(), make_decision("block", 0.70)
        )
        assert result.action == PolicyAction.CHALLENGE
        assert result.metadata["downgraded_from_block"] is True

    def test_challenge(self):
        result = self.engine.execute(
            make_request(), make_decision("challenge", 0.65)
        )
        assert result.action == PolicyAction.CHALLENGE
        assert result.metadata["downgraded_from_block"] is False

    def test_result_as_dict(self):
        result = self.engine.fast_allow(make_request())
        d = result.as_dict()
        assert "action" in d
        assert d["action"] == "allow"
