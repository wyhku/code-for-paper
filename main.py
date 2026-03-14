"""
Main detection pipeline.

Wires together the three-layer defence:
  Layer 1 – Whitelist fast-pass
  Layer 2 – Baseline anomaly detection
  Layer 3 – LLM agent reasoning

Usage:
    from main import Pipeline, load_config

    cfg = load_config()
    pipeline = Pipeline(cfg)
    result = pipeline.process(request)

Reference: Algorithm 1 in the paper.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from src.agent.llm_agent import LLMAgent
from src.agent.tools import MCPTools
from src.detector.anomaly import AnomalyDetector, AnomalyResult, RequestFeatures
from src.detector.whitelist import WhitelistManager
from src.policy.engine import PolicyEngine, PolicyResult


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------

def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """Load YAML configuration, falling back to sensible defaults."""
    if path is None:
        path = os.environ.get(
            "CONFIG_PATH",
            str(Path(__file__).parent / "config" / "config.yaml"),
        )
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

class Pipeline:
    """
    End-to-end request-processing pipeline.

    Thread-safe: all state is in the sub-components; the :meth:`process`
    method has no side effects on the pipeline object itself.
    """

    def __init__(self, config: Dict[str, Any]) -> None:
        tools = MCPTools()
        self.whitelist = WhitelistManager(config)
        self.detector = AnomalyDetector(config)
        self.agent = LLMAgent(config, tools=tools)
        self.policy = PolicyEngine(config)

    def train_baseline(self, request: RequestFeatures) -> None:
        """Feed a known-clean request into the anomaly detector's baseline."""
        self.detector.update_baseline(request)

    def process(self, request: RequestFeatures) -> PolicyResult:
        """
        Process one HTTP request through all three layers.

        Returns a :class:`~src.policy.engine.PolicyResult` that the caller
        (Nginx integration, test harness, etc.) translates into an actual
        HTTP response.
        """
        # Layer 1: whitelist fast-pass
        if self.whitelist.is_whitelisted(request):
            return self.policy.fast_allow(request)

        # Layer 2: anomaly detection
        anomaly: AnomalyResult = self.detector.score(request)

        # Fast-pass clean requests (score below suspicious threshold)
        if not anomaly.is_suspicious:
            self.detector.update_baseline(request)   # reinforce baseline
            return self.policy.fast_allow(request)

        # Layer 3: LLM agent reasoning
        decision = self.agent.analyse(request, anomaly)
        return self.policy.execute(request, decision)
