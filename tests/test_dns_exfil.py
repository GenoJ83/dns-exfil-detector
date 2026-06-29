"""Comprehensive unit and CLI E2E tests for dns-exfil-detector."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.entropy import score_domain_tunneling, shannon_entropy
from src.engine.analyzer import DnsExfilAnalyzer


def test_entropy_and_tunnel_scoring_separates_benign_from_encoded():
    assert shannon_entropy("") == 0.0
    benign = score_domain_tunneling("api.github.com")
    assert not benign["suspicious"]

    tunnel = score_domain_tunneling("4a7f9c1e8b2d5f0a9c3e7b1d4f8a2c6e.exfil.example")
    assert tunnel["suspicious"]
    assert tunnel["entropy_bits"] >= 3.6


def test_dns_analyzer_and_cli_detect_tunnel_txt_and_dga():
    recs = DnsExfilAnalyzer.load_jsonl("examples/sample_dns_queries.jsonl")
    rep = DnsExfilAnalyzer.analyze(recs)
    ids = {a["rule_id"] for a in rep["alerts"]}
    assert ids == {"DNS001", "DNS002", "DNS003", "DNS004"}

    p_an = subprocess.run([sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_dns_queries.jsonl", "--json"], capture_output=True, text=True)
    assert p_an.returncode == 1
    assert json.loads(p_an.stdout)["alert_count"] == 4

    p_sc_bad = subprocess.run([sys.executable, "-m", "src.cli", "score-domain", "4a7f9c1e8b2d5f0a9c3e7b1d4f8a2c6e.exfil.example", "--json"], capture_output=True, text=True)
    assert p_sc_bad.returncode == 1
    assert json.loads(p_sc_bad.stdout)["suspicious"] is True

    p_sc_ok = subprocess.run([sys.executable, "-m", "src.cli", "score-domain", "docs.python.org"], capture_output=True, text=True, check=True)
    assert "BENIGN" in p_sc_ok.stdout


def test_dns_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["analyze", "--input", "examples/sample_dns_queries.jsonl"]) == 1
    assert cli_main(["analyze", "--input", "examples/sample_dns_queries.jsonl", "--json"]) == 1
    assert cli_main(["score-domain", "4a7f9c1e8b2d5f0a9c3e7b1d4f8a2c6e.exfil.example"]) == 1
    assert cli_main(["score-domain", "4a7f9c1e8b2d5f0a9c3e7b1d4f8a2c6e.exfil.example", "--json"]) == 1
    assert cli_main(["score-domain", "docs.python.org"]) == 0
    clean = tmp_path / "clean.jsonl"
    clean.write_text('{"timestamp": "2026-12-20T10:00:01Z", "client_ip": "10.0.1.25", "qname": "www.example.com", "qtype": "A", "rcode": "NOERROR"}\n', encoding="utf-8")
    assert cli_main(["analyze", "--input", str(clean)]) == 0
