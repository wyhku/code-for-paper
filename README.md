# LLM-WAF: An LLM-Agent Web Application Firewall Without Blacklists

> Code reproduction for the research paper on baseline-based anomaly detection combined with LLM-agent reasoning for web-application protection.

[![Tests](https://img.shields.io/badge/tests-50%20passed-brightgreen)](#testing)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Overview

This repository contains the code reproduction for a paper proposing a **three-layer web application firewall (WAF)** that detects attacks without relying on static blacklists.  The key insight is that legitimate web traffic follows learnable statistical norms; any significant deviation from those norms is treated as anomalous and escalated to an LLM agent for reasoning.

### Three-Layer Defence

```
Incoming HTTP request
        │
        ▼
┌───────────────────────────────────┐
│  Layer 1 – Whitelist Fast-Pass    │  < 1 ms
│  CDN/crawler/internal IPs/URIs    │
└───────────────────────────────────┘
        │ (not whitelisted)
        ▼
┌───────────────────────────────────┐
│  Layer 2 – Anomaly Detection      │  < 5 ms
│  • Param-length 3-sigma rule      │
│  • Special-character density      │
│  • Injection syntax structure     │
└───────────────────────────────────┘
        │ (score ≥ suspicious threshold)
        ▼
┌───────────────────────────────────┐
│  Layer 3 – LLM Agent Reasoning    │  200–2000 ms (async)
│  1. Build multi-dim context       │
│  2. Initial LLM assessment        │
│  3. MCP tool calls (if needed)    │
│  4. Comprehensive reasoning       │
│  5. Policy generation             │
└───────────────────────────────────┘
        │
        ▼
  allow / challenge / block
```

---

## Key Contributions

| Contribution | Description |
|---|---|
| **Blacklist-free detection** | Detects 0-day and obfuscated attacks by learning normal traffic baselines rather than matching known-bad patterns |
| **Three-layer architecture** | Fast-paths ≈70 % of traffic in < 1 ms; only ≈5 % reaches the costly LLM agent |
| **MCP tool integration** | The agent can query IP reputation, behaviour history, a CVE database, and a syntax analyser in a single reasoning step |
| **Safety-margin policy** | Block actions are only executed above a configurable confidence threshold; uncertain cases are downgraded to CAPTCHA challenges |

---

## Repository Structure

```
code-for-paper/
├── main.py                   # End-to-end pipeline entry point
├── requirements.txt          # Python dependencies
├── config/
│   └── config.yaml           # All thresholds and knobs (no code changes needed)
├── src/
│   ├── detector/
│   │   ├── anomaly.py        # Layer 2: baseline anomaly scoring
│   │   └── whitelist.py      # Layer 1: whitelist manager
│   ├── agent/
│   │   ├── llm_agent.py      # Layer 3: LLM reasoning agent
│   │   └── tools.py          # MCP tools (IP reputation, syntax, CVE DB …)
│   └── policy/
│       └── engine.py         # Policy execution (allow/challenge/block)
├── tests/
│   ├── test_anomaly.py       # Unit tests – anomaly detector
│   ├── test_whitelist.py     # Unit tests – whitelist manager
│   ├── test_policy.py        # Unit tests – policy engine
│   ├── test_tools.py         # Unit tests – MCP tools
│   └── test_pipeline.py      # Integration tests – full pipeline
└── examples/
    └── demo.py               # Runnable demo with six traffic scenarios
```

---

## Algorithm Details

### Layer 2 – Anomaly Scoring

The anomaly score is a weighted sum of three dimensions:

```
score = w_len · D_len  +  w_sc · D_sc  +  w_syn · D_syn
```

| Dimension | Symbol | Method | Default Weight |
|---|---|---|---|
| Parameter-length deviation | D_len | 3-sigma rule over Welford running statistics | 0.3 |
| Special-character density | D_sc | Ratio of `'";` etc. against `max_ratio` | 0.3 |
| Injection syntax structure | D_syn | Regex structural check (SQL keywords, JS event handlers, path traversal) | 0.4 |

**Welford's online algorithm** is used for the baseline so memory usage is O(1) per endpoint:

```python
def update(self, x: float) -> None:
    self.n += 1
    delta = x - self.mean
    self.mean += delta / self.n
    self.m2  += delta * (x - self.mean)   # variance accumulator

@property
def std(self) -> float:
    return math.sqrt(self.m2 / (self.n - 1)) if self.n >= 2 else 1.0
```

The baseline accumulates over clean traffic.  Once `n ≥ min_baseline_samples` (default 100), a 3-sigma violation contributes to the score.

### Layer 3 – LLM Agent Pipeline

```
[request + anomaly_score]
        │
        ▼
  Initial LLM assessment  ──── confidence ≥ 0.8 ───→  Policy engine
        │
        │ confidence < 0.8
        ▼
  MCP tool calls:
    • query_ip_reputation(ip)
    • get_user_behavior(ip, uri)
    • parse_syntax(params)
    • query_vulnerability_db(uri, params)
        │
        ▼
  Second LLM assessment (with tool results)
        │
        ▼
  Policy engine
```

The LLM receives a structured prompt describing the request, the anomaly dimensions, and any tool results.  It returns a JSON object:

```json
{
  "action": "block",
  "confidence": 0.93,
  "attack_type": "sql_injection",
  "attack_chain": [
    "Parameter 'id' contains SQL keyword UNION",
    "Special-character ratio 0.31 exceeds baseline 0.05",
    "IP 198.51.100.5 has 12 recent 4xx errors"
  ],
  "reasoning": "Classic UNION-based SQLi attempt with high special-char density."
}
```

When no LLM API key is set, the pipeline falls back to deterministic rule-based decisions (still fully functional for development and testing).

---

## Installation

### Prerequisites

- Python 3.10 or later
- (Optional) OpenAI API key for LLM reasoning

```bash
git clone https://github.com/wyhku/code-for-paper.git
cd code-for-paper

# Install dependencies
pip install -r requirements.txt

# Optional: set your OpenAI key
export OPENAI_API_KEY="sk-..."
```

---

## Quick Start

### Run the demo

```bash
python examples/demo.py
```

Expected output:

```
======================================================================
 LLM-WAF Pipeline Demo
======================================================================

Scenario : Normal product search
  Action : ALLOW
  Reason : fast_path_allow

Scenario : SQL injection attempt
  Action : CHALLENGE
  Reason : agent_challenge: sql_injection_or_xss (confidence=0.65)

Scenario : XSS payload
  Action : CHALLENGE
  Reason : agent_challenge: sql_injection_or_xss (confidence=0.65)

Scenario : Path traversal
  Action : CHALLENGE
  Reason : agent_challenge: sql_injection_or_xss (confidence=0.65)

Scenario : Internal health check (whitelisted IP)
  Action : ALLOW
  Reason : fast_path_allow

Scenario : Googlebot crawl (whitelisted UA)
  Action : ALLOW
  Reason : fast_path_allow
```

### Use in your own code

```python
from main import Pipeline, load_config
from src.detector.anomaly import RequestFeatures

cfg = load_config()           # reads config/config.yaml
pipeline = Pipeline(cfg)

# Feed clean traffic to build the baseline
clean = RequestFeatures(uri="/api/products", method="GET",
                         params={"q": "laptop"}, client_ip="1.2.3.4")
for _ in range(200):
    pipeline.train_baseline(clean)

# Inspect a suspicious request
req = RequestFeatures(
    uri="/api/user",
    method="GET",
    params={"id": "1' OR '1'='1--"},
    client_ip="203.0.113.99",
)
result = pipeline.process(req)
print(result.action)    # PolicyAction.CHALLENGE
print(result.reason)    # "agent_challenge: sql_injection_or_xss (confidence=0.65)"
```

---

## Configuration

All knobs live in `config/config.yaml`; no code changes are needed to tune the system.

```yaml
anomaly_detection:
  param_length:
    sigma_threshold: 3.0   # 3-sigma → deviate 3× std before flagging
    weight: 0.3
  special_char_ratio:
    max_ratio: 0.2         # > 20% special chars is anomalous
    weight: 0.3
  sql_structure:
    weight: 0.4
  min_baseline_samples: 100  # baseline not used until this many clean samples

decision:
  thresholds:
    suspicious: 0.3        # score ≥ 0.3 → send to LLM agent
    critical:   0.7        # score ≥ 0.7 → also rate-limit immediately
  confidence:
    block:     0.8         # LLM confidence ≥ 0.8 → block
    challenge: 0.6         # LLM confidence in [0.6, 0.8) → CAPTCHA

policy:
  block_duration: 3600     # seconds to block a client IP
  rate_limit_rpm: 100      # requests per minute before rate-limiting

whitelist:
  ip_ranges:             ["10.0.0.0/8", "192.168.0.0/16"]
  uri_prefixes:          ["/static/", "/health", "/favicon.ico"]
  user_agent_patterns:   ["Googlebot", "Bingbot"]
```

---

## Testing

```bash
python -m pytest tests/ -v
```

50 tests covering:
- `test_anomaly.py` – Welford statistics, 3-sigma rule, SQL/XSS/path-traversal detection
- `test_whitelist.py` – CIDR matching, URI prefix, User-Agent patterns
- `test_policy.py` – allow/challenge/block mapping, confidence downgrade
- `test_tools.py` – syntax AST analysis, IP reputation, MCP tool facade
- `test_pipeline.py` – end-to-end integration for all six traffic scenarios

---

## MCP Tool Suite

| Tool | Function | Latency (stub) |
|---|---|---|
| `query_ip_reputation` | IP threat-intel; flags Tor exits, botnets | < 1 ms |
| `get_user_behavior` | Request rate, error rate, time-of-day pattern | < 1 ms |
| `parse_syntax` | SQL/JS/path-traversal AST structural analysis | < 1 ms |
| `query_vulnerability_db` | CVE / exploit-pattern fingerprint matching | < 1 ms |

In production, each tool calls an external service (AbuseIPDB, Redis, internal CVE DB).  The stubs allow the entire pipeline to run without any external dependencies.

---

## Performance Targets

| Layer | Latency | Traffic fraction |
|---|---|---|
| Layer 1 (whitelist) | < 1 ms | ≈ 70 % |
| Layer 2 (anomaly) | < 5 ms | ≈ 25 % |
| Layer 3 (LLM agent) | 200–2000 ms | ≈ 5 % |

The LLM agent runs **asynchronously** and does not block the business response path.

---

## License

[MIT License](LICENSE)
