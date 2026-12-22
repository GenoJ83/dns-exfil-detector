# DNS Tunneling & Exfiltration Detector

[![CI](https://github.com/GenoJ83/dns-exfil-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/dns-exfil-detector/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/dns-exfil-detector/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency threat-hunting CLI** that inspects DNS query logs for **DNS data exfiltration tunnels**, **high-entropy hex/base32 subdomain encoding**, **excessive TXT/NULL/CNAME ratios**, and **Domain Generation Algorithm (DGA) NXDOMAIN bursts**.

---

## Architecture

```mermaid
flowchart LR
    DNS["DNS Resolver JSONL Logs"] --> Entropy["Shannon Entropy & Label Length Scorer"]
    DNS --> Agg["DnsExfilAnalyzer (Apex & Client Grouping)"]
    Entropy --> Agg
    Agg --> Rules["DNS001–DNS004 Rules (T1048.003, T1071.004, T1568.002)"]
    Rules --> CLI["dns-exfil CLI (Table / JSON + Exit Code 1)"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/dns-exfil-detector.git
cd dns-exfil-detector
pip install -e ".[dev]"

# Analyze DNS query JSONL log (exits 1 when alerts trigger)
python -m src.cli analyze --input examples/sample_dns_queries.jsonl

# Score a single domain for tunneling indicators
python -m src.cli score-domain 4a7f9c1e8b2d5f0a9c3e7b1d4f8a2c6e.exfil.example
```

## Detection Rules (`DNS001`–`DNS004`)

| Rule ID | Severity | MITRE ATT&CK | Detection Signal |
|---|---|---|---|
| `DNS001` | `CRITICAL` | `T1048.003` | Repeated high-entropy (`>= 3.6` bits) / long-label encoded subdomains |
| `DNS002` | `HIGH` | `T1071.004` | High cardinality of unique subdomains under a single apex domain |
| `DNS003` | `HIGH` | `T1071.004` | `>= 60%` `TXT` / `NULL` / `CNAME` record ratio on a domain |
| `DNS004` | `HIGH` | `T1568.002` | Single client triggering `>= 4` `NXDOMAIN` responses (DGA burst) |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `dns-exfil-detector` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
