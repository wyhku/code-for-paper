"""
Tests for MCP tools.
"""

from __future__ import annotations

from src.agent.tools import MCPTools, parse_syntax, query_ip_reputation, get_user_behavior
from src.detector.anomaly import AnomalyResult, RequestFeatures


def make_req(params=None, ip="5.6.7.8"):
    return RequestFeatures(
        uri="/api/test", method="GET",
        params=params or {"id": "1"},
        client_ip=ip,
    )


def make_anomaly(score=0.5, details=None):
    return AnomalyResult(score=score, details=details or {"syntax_structure": 0.4},
                         is_suspicious=True)


class TestParseSyntax:
    def test_sql_detected(self):
        result = parse_syntax("1' UNION SELECT * FROM users--")
        assert result.success
        assert any("sql_keywords" in i for i in result.data["indicators"])
        assert result.data["risk_score"] > 0

    def test_js_event_detected(self):
        result = parse_syntax("onerror=alert(1)")
        assert result.success
        assert any("js_event" in i for i in result.data["indicators"])

    def test_path_traversal_detected(self):
        result = parse_syntax("../../etc/passwd")
        assert result.success
        assert "path_traversal" in result.data["indicators"]

    def test_clean_value(self):
        result = parse_syntax("john_doe_42")
        assert result.success
        assert result.data["indicators"] == []
        assert result.data["risk_score"] == 0.0


class TestQueryIPReputation:
    def test_valid_ip(self):
        result = query_ip_reputation("1.2.3.4")
        assert result.success
        assert "reputation_score" in result.data

    def test_invalid_ip(self):
        result = query_ip_reputation("not-an-ip")
        assert not result.success

    def test_loopback_flagged(self):
        result = query_ip_reputation("127.0.0.1")
        assert result.success
        assert "loopback" in result.data["flags"]


class TestMCPTools:
    def test_gather_returns_all_keys(self):
        tools = MCPTools()
        req = make_req(params={"id": "1' OR 1=1"})
        anomaly = make_anomaly(details={"syntax_structure": 0.4})
        results = tools.gather(req, anomaly)
        assert "ip_reputation" in results
        assert "user_behavior" in results
        assert "syntax_analysis" in results
        assert "vulnerability_db" in results

    def test_gather_no_syntax_analysis_for_clean(self):
        tools = MCPTools()
        req = make_req(params={"id": "42"})
        anomaly = make_anomaly(details={"param_length_deviation": 0.3})
        results = tools.gather(req, anomaly)
        # syntax_analysis should NOT be run when no relevant dimension
        assert "syntax_analysis" not in results
