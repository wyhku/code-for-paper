"""
LLM Agent module.

The agent is the *slow path* in the three-layer defence.  When the anomaly
detector assigns a suspicious-or-higher score, the agent:
  1. Builds multi-dimensional context (current request + history).
  2. Calls the LLM for an initial assessment.
  3. Calls MCP tools if confidence is below threshold.
  4. Performs comprehensive reasoning and reconstructs the attack chain.
  5. Returns a :class:`AgentDecision` that drives the policy engine.

Reference: Section 4 of the paper – "LLM Agent Reasoning Pipeline".
"""

from __future__ import annotations

import json
import os
import textwrap
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.detector.anomaly import AnomalyResult, RequestFeatures


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class AgentDecision:
    """Final decision produced by the LLM agent."""
    action: str                         # "allow" | "challenge" | "block"
    confidence: float                   # 0.0 – 1.0
    attack_type: Optional[str] = None   # e.g. "sql_injection", "xss"
    attack_chain: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    reasoning: str = ""

    @property
    def should_block(self) -> bool:
        return self.action == "block"

    @property
    def should_challenge(self) -> bool:
        return self.action == "challenge"


# ---------------------------------------------------------------------------
# Prompt builder
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = textwrap.dedent("""\
    You are a web-application firewall analyst.  Your task is to decide
    whether an HTTP request is malicious and what action to take.

    Output ONLY a valid JSON object with the following keys:
    - action:       one of "allow", "challenge", "block"
    - confidence:   float 0.0-1.0
    - attack_type:  string or null (e.g. "sql_injection", "xss", "path_traversal")
    - attack_chain: list of reasoning steps (strings)
    - reasoning:    one-sentence summary

    Be conservative: prefer "challenge" over "block" when uncertain.
""")


def _build_user_prompt(
    request: RequestFeatures,
    anomaly: AnomalyResult,
    tool_results: Dict[str, Any],
) -> str:
    params_repr = json.dumps(request.params, ensure_ascii=False)
    tools_repr = json.dumps(tool_results, ensure_ascii=False, indent=2) if tool_results else "none"
    return textwrap.dedent(f"""\
        ## Request
        URI:      {request.uri}
        Method:   {request.method}
        Client:   {request.client_ip}
        Params:   {params_repr}
        UA:       {request.user_agent or "—"}

        ## Anomaly score
        Score:    {anomaly.score}
        Details:  {json.dumps(anomaly.details)}

        ## Tool results
        {tools_repr}

        Analyse and respond with the JSON decision object.
    """)


# ---------------------------------------------------------------------------
# LLM Agent
# ---------------------------------------------------------------------------

class LLMAgent:
    """
    Wraps an OpenAI-compatible chat completion endpoint.

    When ``openai`` is not installed or no API key is configured the agent
    falls back to a deterministic rule-based decision so the project can be
    run without any cloud credentials.
    """

    def __init__(self, config: dict, tools: Optional["MCPTools"] = None) -> None:  # noqa: F821
        self._cfg = config.get("llm", {})
        self._block_threshold: float = config["decision"]["confidence"]["block"]
        self._challenge_threshold: float = config["decision"]["confidence"]["challenge"]
        self._tools = tools
        self._client = self._build_client()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_client(self):
        try:
            import openai  # noqa: PLC0415
            api_key = os.environ.get("OPENAI_API_KEY", "")
            if not api_key:
                return None
            return openai.OpenAI(api_key=api_key)
        except ImportError:
            return None

    def _call_llm(self, user_prompt: str) -> Dict[str, Any]:
        if self._client is None:
            return {}
        try:
            resp = self._client.chat.completions.create(
                model=self._cfg.get("model", "gpt-4o-mini"),
                max_tokens=self._cfg.get("max_tokens", 512),
                temperature=self._cfg.get("temperature", 0.1),
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
            )
            raw = resp.choices[0].message.content or ""
            return json.loads(raw)
        except Exception:
            return {}

    def _rule_based_decision(
        self, anomaly: AnomalyResult
    ) -> AgentDecision:
        """Fallback deterministic decision when the LLM is unavailable."""
        if anomaly.is_critical:
            return AgentDecision(
                action="block",
                confidence=0.9,
                attack_type=_infer_attack_type(anomaly),
                reasoning="Rule-based: critical anomaly score without LLM.",
            )
        if anomaly.is_suspicious:
            return AgentDecision(
                action="challenge",
                confidence=0.65,
                attack_type=_infer_attack_type(anomaly),
                reasoning="Rule-based: suspicious anomaly score without LLM.",
            )
        return AgentDecision(action="allow", confidence=0.95, reasoning="Rule-based: low score.")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyse(
        self,
        request: RequestFeatures,
        anomaly: AnomalyResult,
    ) -> AgentDecision:
        """
        Perform agent reasoning for *request* with pre-computed *anomaly*.

        Steps:
        1. Initial LLM assessment.
        2. If confidence < block_threshold, call MCP tools for extra evidence.
        3. Second LLM pass with tool results.
        4. Map LLM output to :class:`AgentDecision`.
        """
        tool_results: Dict[str, Any] = {}

        prompt = _build_user_prompt(request, anomaly, tool_results)
        llm_out = self._call_llm(prompt)

        # If LLM not available, fall back to rules
        if not llm_out:
            return self._rule_based_decision(anomaly)

        confidence = float(llm_out.get("confidence", 0.5))

        # Call MCP tools for more evidence when confidence is insufficient
        if confidence < self._block_threshold and self._tools is not None:
            tool_results = self._tools.gather(request, anomaly)
            prompt = _build_user_prompt(request, anomaly, tool_results)
            llm_out = self._call_llm(prompt)
            if not llm_out:
                return self._rule_based_decision(anomaly)
            confidence = float(llm_out.get("confidence", 0.5))

        action = llm_out.get("action", "allow")
        # Safety clamp: never block with low confidence
        if action == "block" and confidence < self._block_threshold:
            action = "challenge"

        return AgentDecision(
            action=action,
            confidence=confidence,
            attack_type=llm_out.get("attack_type"),
            attack_chain=llm_out.get("attack_chain", []),
            evidence=tool_results,
            reasoning=llm_out.get("reasoning", ""),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _infer_attack_type(anomaly: AnomalyResult) -> Optional[str]:
    if "syntax_structure" in anomaly.details:
        return "sql_injection_or_xss"
    if "special_char_ratio" in anomaly.details:
        return "encoding_evasion"
    return None
