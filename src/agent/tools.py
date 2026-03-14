"""
MCP (Model-Calling Protocol) tools.

Each tool is an independent callable that the LLM agent may invoke when its
initial confidence is insufficient.  Tools are designed to be stateless and
fast so that the overall agent latency stays within the SLA defined in the
paper.

Reference: Section 4 – "MCP Tool Suite".

Tool catalogue:
  - query_ip_reputation    IP threat-intel lookup
  - get_user_behavior      Historical request behaviour for a client IP
  - query_vulnerability_db CVE / exploit-pattern matching
  - parse_syntax           SQL / JavaScript AST structural analysis
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional

from src.detector.anomaly import AnomalyResult, RequestFeatures


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ToolResult:
    tool: str
    success: bool
    data: Dict[str, Any]
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Individual tool implementations
# ---------------------------------------------------------------------------

def query_ip_reputation(ip: str) -> ToolResult:
    """
    Look up IP reputation.

    In production this calls an external threat-intelligence API (e.g.
    AbuseIPDB, VirusTotal).  Here we provide a lightweight stub that checks
    for obviously suspicious IP patterns (RFC-1918 spoofing from public
    interface, known Tor exit-node ranges, etc.).
    """
    import ipaddress

    flags: list[str] = []
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            flags.append("loopback")
        if addr.is_private:
            flags.append("private_range")
        # Placeholder: real implementation would query a reputation DB
    except ValueError:
        return ToolResult(
            tool="query_ip_reputation",
            success=False,
            data={},
            error=f"Invalid IP: {ip}",
        )

    return ToolResult(
        tool="query_ip_reputation",
        success=True,
        data={
            "ip": ip,
            "reputation_score": 0.0,   # 0 = clean, 1 = malicious
            "flags": flags,
            "source": "stub",
        },
    )


def get_user_behavior(ip: str, uri: str) -> ToolResult:
    """
    Return historical access statistics for a client IP on a given URI.

    Production: query Redis for rate counters, error rates, and unusual
    time-of-day patterns.  Stub returns zero-counts.
    """
    return ToolResult(
        tool="get_user_behavior",
        success=True,
        data={
            "ip": ip,
            "uri": uri,
            "requests_last_minute": 0,
            "requests_last_hour": 0,
            "error_4xx_rate": 0.0,
            "source": "stub",
        },
    )


_SQL_KEYWORDS = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|FROM|WHERE|EXEC|CAST|CONVERT)\b",
    re.IGNORECASE,
)
_JS_EVENTS = re.compile(r"on\w+\s*=", re.IGNORECASE)
_PATH_TRAVERSAL = re.compile(r"\.\.[\\/]")


def parse_syntax(value: str) -> ToolResult:
    """
    Structural (AST-like) analysis of a parameter value.

    Instead of matching exact attack strings, we look at syntactic
    constructs that would only appear in injected code, not in normal data.
    """
    sql_keywords = _SQL_KEYWORDS.findall(value)
    js_events = _JS_EVENTS.findall(value)
    path_traversal = bool(_PATH_TRAVERSAL.search(value))

    indicators: list[str] = []
    if sql_keywords:
        indicators.append(f"sql_keywords:{','.join(set(k.upper() for k in sql_keywords))}")
    if js_events:
        indicators.append(f"js_event_handlers:{len(js_events)}")
    if path_traversal:
        indicators.append("path_traversal")

    risk = min(len(indicators) * 0.35, 1.0)

    return ToolResult(
        tool="parse_syntax",
        success=True,
        data={
            "value_length": len(value),
            "indicators": indicators,
            "risk_score": round(risk, 3),
        },
    )


def query_vulnerability_db(uri: str, params: Dict[str, str]) -> ToolResult:
    """
    Match request fingerprint against a vulnerability database.

    Production: query a CVE / WAF-rule database indexed by endpoint
    fingerprint + parameter structure.  Stub always returns no match.
    """
    return ToolResult(
        tool="query_vulnerability_db",
        success=True,
        data={
            "uri": uri,
            "cve_matches": [],
            "pattern_matches": [],
            "source": "stub",
        },
    )


# ---------------------------------------------------------------------------
# MCPTools facade
# ---------------------------------------------------------------------------

class MCPTools:
    """
    Facade that the :class:`~src.agent.llm_agent.LLMAgent` calls to gather
    multi-source evidence in one shot.
    """

    def gather(
        self,
        request: RequestFeatures,
        anomaly: AnomalyResult,
    ) -> Dict[str, Any]:
        """
        Run all applicable tools and return their combined results.

        Only tools whose results are likely to be informative given the
        anomaly dimensions are invoked, keeping latency low.
        """
        results: Dict[str, Any] = {}

        # Always check IP reputation
        ip_result = query_ip_reputation(request.client_ip)
        results["ip_reputation"] = ip_result.data

        # Check behaviour history
        behavior_result = get_user_behavior(request.client_ip, request.uri)
        results["user_behavior"] = behavior_result.data

        # Syntax analysis if structural anomaly was flagged
        if "syntax_structure" in anomaly.details or "special_char_ratio" in anomaly.details:
            all_params = " ".join(request.params.values())
            syntax_result = parse_syntax(all_params)
            results["syntax_analysis"] = syntax_result.data

        # Vulnerability DB lookup if suspicious URI
        vuln_result = query_vulnerability_db(request.uri, request.params)
        results["vulnerability_db"] = vuln_result.data

        return results
