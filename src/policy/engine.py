"""
Policy engine.

Translates an :class:`~src.agent.llm_agent.AgentDecision` into a concrete
enforcement action: allow, issue CAPTCHA challenge, rate-limit, or block.

Reference: Section 5 of the paper – "Policy Execution".
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from src.agent.llm_agent import AgentDecision
from src.detector.anomaly import RequestFeatures


# ---------------------------------------------------------------------------
# Policy actions
# ---------------------------------------------------------------------------

class PolicyAction(str, Enum):
    ALLOW = "allow"
    CHALLENGE = "challenge"
    RATE_LIMIT = "rate_limit"
    BLOCK = "block"


@dataclass
class PolicyResult:
    action: PolicyAction
    reason: str
    metadata: Dict[str, Any]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action.value,
            "reason": self.reason,
            "metadata": self.metadata,
        }


# ---------------------------------------------------------------------------
# Policy Engine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """
    Converts agent decisions into enforcement actions.

    The engine also handles the *fast-path* for requests that never reach
    the agent (too-low anomaly score → immediate allow).
    """

    def __init__(self, config: dict) -> None:
        policy_cfg = config.get("policy", {})
        self._block_duration: int = policy_cfg.get("block_duration", 3600)
        self._rate_limit_rpm: int = policy_cfg.get("rate_limit_rpm", 100)

        decision_cfg = config.get("decision", {})
        self._block_confidence: float = decision_cfg["confidence"]["block"]
        self._challenge_confidence: float = decision_cfg["confidence"]["challenge"]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fast_allow(self, request: RequestFeatures) -> PolicyResult:
        """Fast-path for whitelisted or low-score requests."""
        return PolicyResult(
            action=PolicyAction.ALLOW,
            reason="fast_path_allow",
            metadata={"ip": request.client_ip, "uri": request.uri},
        )

    def execute(
        self,
        request: RequestFeatures,
        decision: AgentDecision,
    ) -> PolicyResult:
        """
        Map an *AgentDecision* to a concrete :class:`PolicyResult`.

        The mapping intentionally adds a safety margin: block actions
        require confidence ≥ block_threshold.  Below that, the engine
        downgrades to *challenge*.
        """
        if decision.action == "block":
            if decision.confidence >= self._block_confidence:
                return self._block(request, decision)
            return self._challenge(request, decision, downgraded=True)

        if decision.action == "challenge":
            return self._challenge(request, decision)

        # Default: allow
        return PolicyResult(
            action=PolicyAction.ALLOW,
            reason=f"agent_allow (confidence={decision.confidence:.2f})",
            metadata=self._base_meta(request, decision),
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _block(
        self, request: RequestFeatures, decision: AgentDecision
    ) -> PolicyResult:
        meta = self._base_meta(request, decision)
        meta["block_duration_seconds"] = self._block_duration
        return PolicyResult(
            action=PolicyAction.BLOCK,
            reason=f"agent_block: {decision.attack_type or 'unknown'} "
                   f"(confidence={decision.confidence:.2f})",
            metadata=meta,
        )

    def _challenge(
        self,
        request: RequestFeatures,
        decision: AgentDecision,
        downgraded: bool = False,
    ) -> PolicyResult:
        meta = self._base_meta(request, decision)
        meta["downgraded_from_block"] = downgraded
        return PolicyResult(
            action=PolicyAction.CHALLENGE,
            reason=f"agent_challenge: {decision.attack_type or 'suspicious'} "
                   f"(confidence={decision.confidence:.2f})",
            metadata=meta,
        )

    @staticmethod
    def _base_meta(
        request: RequestFeatures, decision: AgentDecision
    ) -> Dict[str, Any]:
        return {
            "ip": request.client_ip,
            "uri": request.uri,
            "attack_type": decision.attack_type,
            "confidence": decision.confidence,
            "evidence_keys": list(decision.evidence.keys()),
        }
