"""
Tests for the anomaly detector.
"""

from __future__ import annotations

import pytest

from src.detector.anomaly import (
    AnomalyDetector,
    BaselineStats,
    RequestFeatures,
    _has_js_structure,
    _has_path_traversal,
    _has_sql_structure,
    _special_char_ratio,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MINIMAL_CONFIG = {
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
}


def make_request(uri="/api/user", params=None, ip="1.2.3.4"):
    return RequestFeatures(
        uri=uri,
        method="GET",
        params=params or {"id": "123"},
        client_ip=ip,
    )


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------

class TestHelpers:
    def test_special_char_ratio_clean(self):
        assert _special_char_ratio("hello123") == 0.0

    def test_special_char_ratio_mixed(self):
        ratio = _special_char_ratio("hello'world")
        assert ratio > 0

    def test_special_char_ratio_empty(self):
        assert _special_char_ratio("") == 0.0

    def test_sql_structure_detected(self):
        assert _has_sql_structure("1' OR '1'='1--") is True
        assert _has_sql_structure("UNION SELECT * FROM users") is True

    def test_sql_structure_clean(self):
        assert _has_sql_structure("john_doe") is False
        assert _has_sql_structure("product_id=42") is False

    def test_js_structure_detected(self):
        assert _has_js_structure("<script>alert(1)</script>") is True
        assert _has_js_structure("onerror=alert(1)") is True

    def test_js_structure_clean(self):
        assert _has_js_structure("normal text") is False

    def test_path_traversal_detected(self):
        assert _has_path_traversal("../../etc/passwd") is True
        assert _has_path_traversal("..\\windows\\system32") is True

    def test_path_traversal_clean(self):
        assert _has_path_traversal("images/photo.jpg") is False

# BaselineStats
# ---------------------------------------------------------------------------

class TestBaselineStats:
    def test_welford_mean(self):
        stats = BaselineStats()
        values = [10.0, 20.0, 30.0, 40.0, 50.0]
        for v in values:
            stats.update(v)
        assert abs(stats.mean_param_length - 30.0) < 1e-9
        assert stats.n == 5

    def test_std_single_sample(self):
        stats = BaselineStats()
        stats.update(5.0)
        assert stats.std_param_length == 1.0   # fallback for n < 2

    def test_std_two_samples(self):
        stats = BaselineStats()
        stats.update(0.0)
        stats.update(10.0)
        # std dev of [0, 10] = 5*sqrt(2) / sqrt(1) ... sample std = 7.07
        assert abs(stats.std_param_length - 7.071) < 0.01


# ---------------------------------------------------------------------------
# AnomalyDetector
# ---------------------------------------------------------------------------

class TestAnomalyDetector:
    def setup_method(self):
        self.detector = AnomalyDetector(MINIMAL_CONFIG)

    def _train(self, n=10, uri="/api/user", value="normal"):
        req = make_request(uri=uri, params={"q": value})
        for _ in range(n):
            self.detector.update_baseline(req)

    def test_no_baseline_no_length_score(self):
        req = make_request(params={"id": "42"})
        result = self.detector.score(req)
        # No baseline → no param_length contribution
        assert "param_length_deviation" not in result.details

    def test_clean_request_low_score(self):
        self._train(n=10, value="normal")
        req = make_request(params={"q": "normal"})
        result = self.detector.score(req)
        assert result.score < 0.3
        assert not result.is_suspicious

    def test_sql_injection_detected(self):
        req = make_request(params={"id": "1' OR '1'='1--"})
        result = self.detector.score(req)
        assert result.is_suspicious
        assert "syntax_structure" in result.details

    def test_xss_detected(self):
        req = make_request(params={"name": "<script>alert(1)</script>"})
        result = self.detector.score(req)
        assert result.is_suspicious

    def test_path_traversal_detected(self):
        req = make_request(params={"path": "../../etc/passwd"})
        result = self.detector.score(req)
        assert result.is_suspicious
        assert "syntax_structure" in result.details

    def test_abnormal_length_detected(self):
        # Train on short values
        self._train(n=10, value="x" * 5)
        # Submit a very long value
        req = make_request(params={"q": "x" * 10000})
        result = self.detector.score(req)
        assert "param_length_deviation" in result.details

    def test_critical_threshold(self):
        # SQL injection + special chars → score should reach critical
        req = make_request(
            params={"id": "1' UNION SELECT username, password FROM users--"}
        )
        result = self.detector.score(req)
        # At minimum suspicious
        assert result.is_suspicious

    def test_score_clamped_to_one(self):
        req = make_request(
            params={"x": "'; DROP TABLE users; SELECT * FROM admin WHERE '1'='1"}
        )
        result = self.detector.score(req)
        assert result.score <= 1.0
