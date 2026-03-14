"""
Anomaly detection module.

Implements baseline-based anomaly scoring for HTTP request parameters
without relying on blacklists.  The core idea is that legitimate traffic
follows statistical norms; any significant deviation raises an anomaly
score that may trigger LLM-agent analysis (see agent/).

Reference: Section 3 of the paper – "Anomaly Detection Without Blacklists".
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Dict, Optional


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class RequestFeatures:
    """Extracted features for a single HTTP request."""
    uri: str
    method: str
    params: Dict[str, str]
    client_ip: str
    user_agent: str = ""


@dataclass
class AnomalyResult:
    """Result of anomaly detection for one request."""
    score: float                        # 0.0 (normal) – 1.0 (highly anomalous)
    details: Dict[str, float] = field(default_factory=dict)
    is_suspicious: bool = False
    is_critical: bool = False


@dataclass
class BaselineStats:
    """Running statistics for a URI endpoint."""
    n: int = 0
    mean_param_length: float = 0.0
    m2_param_length: float = 0.0        # Welford's online variance accumulator

    @property
    def std_param_length(self) -> float:
        if self.n < 2:
            return 1.0                  # avoid division by zero
        return math.sqrt(self.m2_param_length / (self.n - 1))

    def update(self, param_length: float) -> None:
        """Welford's online algorithm for mean and variance."""
        self.n += 1
        delta = param_length - self.mean_param_length
        self.mean_param_length += delta / self.n
        delta2 = param_length - self.mean_param_length
        self.m2_param_length += delta * delta2


# ---------------------------------------------------------------------------
# Special-character and SQL-structure detectors
# ---------------------------------------------------------------------------

# Characters that are uncommon in legitimate parameter values
_SPECIAL_CHARS_RE = re.compile(r"['\";`\\<>()\[\]{}|&$]")

# Crude structural SQL keyword detector (NOT a blacklist – checks structure)
_SQL_STRUCTURE_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|FROM|WHERE|OR|AND)\b",
    re.IGNORECASE,
)

_JS_STRUCTURE_RE = re.compile(
    r"(<script|javascript:|onerror\s*=|onload\s*=|alert\s*\()",
    re.IGNORECASE,
)

# Path-traversal sequences (structural, not a blacklist)
_PATH_TRAVERSAL_RE = re.compile(r"\.\.[\\/]")


def _special_char_ratio(value: str) -> float:
    if not value:
        return 0.0
    return len(_SPECIAL_CHARS_RE.findall(value)) / len(value)


def _has_sql_structure(value: str) -> bool:
    return bool(_SQL_STRUCTURE_RE.search(value))


def _has_js_structure(value: str) -> bool:
    return bool(_JS_STRUCTURE_RE.search(value))


def _has_path_traversal(value: str) -> bool:
    return bool(_PATH_TRAVERSAL_RE.search(value))

# Anomaly Detector
# ---------------------------------------------------------------------------

class AnomalyDetector:
    """
    Baseline-based anomaly detector.

    For each URI, it maintains a running mean and standard deviation of
    aggregated parameter lengths.  A 3-sigma deviation triggers a score
    contribution from the *param_length* dimension.  Additional dimensions
    cover special-character density and injection-like syntax structure.

    All weights and thresholds are read from the config dict supplied at
    construction time, making the detector fully configurable without code
    changes.
    """

    def __init__(self, config: dict) -> None:
        ad_cfg = config["anomaly_detection"]
        self._sigma_threshold: float = ad_cfg["param_length"]["sigma_threshold"]
        self._w_length: float = ad_cfg["param_length"]["weight"]
        self._max_special_ratio: float = ad_cfg["special_char_ratio"]["max_ratio"]
        self._w_special: float = ad_cfg["special_char_ratio"]["weight"]
        self._w_sql: float = ad_cfg["sql_structure"]["weight"]
        self._min_samples: int = ad_cfg.get("min_baseline_samples", 100)

        self._suspicious_threshold: float = config["decision"]["thresholds"]["suspicious"]
        self._critical_threshold: float = config["decision"]["thresholds"]["critical"]

        # In-memory baselines keyed by URI.  In production these live in Redis.
        self._baselines: Dict[str, BaselineStats] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def update_baseline(self, request: RequestFeatures) -> None:
        """Record a (known-clean) request to refine the baseline."""
        stats = self._baselines.setdefault(request.uri, BaselineStats())
        total_len = sum(len(v) for v in request.params.values())
        stats.update(float(total_len))

    def score(self, request: RequestFeatures) -> AnomalyResult:
        """
        Compute an anomaly score for *request*.

        Returns an :class:`AnomalyResult` with the composite score and a
        per-dimension breakdown so operators can explain every decision.
        """
        details: Dict[str, float] = {}
        anomaly_score = 0.0

        param_values = list(request.params.values())
        total_param_len = sum(len(v) for v in param_values)
        all_params_str = " ".join(param_values)

        # ------------------------------------------------------------------
        # Dimension 1: Parameter-length deviation from baseline (3-sigma rule)
        # ------------------------------------------------------------------
        stats = self._baselines.get(request.uri)
        if stats is not None and stats.n >= self._min_samples:
            deviation = abs(total_param_len - stats.mean_param_length) / max(
                stats.std_param_length, 1.0
            )
            if deviation > self._sigma_threshold:
                contrib = min(deviation / (self._sigma_threshold * 2), 1.0) * self._w_length
                anomaly_score += contrib
                details["param_length_deviation"] = round(contrib, 4)

        # ------------------------------------------------------------------
        # Dimension 2: Special-character density
        # ------------------------------------------------------------------
        sc_ratio = _special_char_ratio(all_params_str)
        if sc_ratio > self._max_special_ratio:
            contrib = min(sc_ratio / (self._max_special_ratio * 2), 1.0) * self._w_special
            anomaly_score += contrib
            details["special_char_ratio"] = round(contrib, 4)

        # ------------------------------------------------------------------
        # Dimension 3: Injection-like syntax structure (SQL, JS, path traversal)
        # ------------------------------------------------------------------
        if (
            _has_sql_structure(all_params_str)
            or _has_js_structure(all_params_str)
            or _has_path_traversal(all_params_str)
        ):
            anomaly_score += self._w_sql
            details["syntax_structure"] = round(self._w_sql, 4)

        anomaly_score = min(anomaly_score, 1.0)

        return AnomalyResult(
            score=round(anomaly_score, 4),
            details=details,
            is_suspicious=anomaly_score >= self._suspicious_threshold,
            is_critical=anomaly_score >= self._critical_threshold,
        )
