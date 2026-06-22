"""CLI entrypoint (`dns-exfil`) for DNS tunneling, entropy scoring, and DGA burst detection."""
from __future__ import annotations

import argparse
import json
import sys

from src import __version__
from src.core.entropy import score_domain_tunneling
from src.engine.analyzer import DnsExfilAnalyzer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns-exfil", description="Defensive DNS Tunneling & Exfiltration Detector")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sc = sub.add_parser("score-domain", help="Score a single FQDN for DNS tunneling entropy & encoding")
    p_sc.add_argument("qname")
    p_sc.add_argument("--json", action="store_true")

    p_an = sub.add_parser("analyze", help="Analyze DNS JSONL query logs for exfiltration & DGA bursts")
    p_an.add_argument("--input", "-i", required=True)
    p_an.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "score-domain":
        res = score_domain_tunneling(args.qname)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "SUSPICIOUS" if res["suspicious"] else "BENIGN"
            print(f"[{status}] {res['qname']} score={res['tunnel_score']} entropy={res['entropy_bits']} longest_label={res['longest_label']}")
        return 1 if res["suspicious"] else 0

    records = DnsExfilAnalyzer.load_jsonl(args.input)
    report = DnsExfilAnalyzer.analyze(records)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"DNS Exfiltration Report ({args.input} — {report['total_queries']} queries, {report['unique_apex_domains']} domains)")
        if not report["alerts"]:
            print("  CLEAR: 0 DNS tunneling or DGA alerts.")
        else:
            for a in report["alerts"]:
                print(f"  [{a['severity']:8s}] {a['rule_id']} ({a['mitre_technique']}) {a['message']}")
    return 1 if report["alerts"] else 0


if __name__ == "__main__":
    sys.exit(main())
