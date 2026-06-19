"""DNS log exfiltration, tunneling, and DGA NXDOMAIN burst detector (DNS001–DNS004)."""
from __future__ import annotations

import json
import pathlib
from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Any

from src.core.entropy import DnsQueryRecord, extract_apex_domain, score_domain_tunneling


@dataclass(frozen=True)
class DnsAlert:
    rule_id: str
    severity: str
    apex_domain: str
    mitre_technique: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


class DnsExfilAnalyzer:
    @staticmethod
    def load_jsonl(path: str | pathlib.Path) -> list[DnsQueryRecord]:
        return [
            DnsQueryRecord.from_dict(json.loads(line))
            for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    @staticmethod
    def analyze(records: list[DnsQueryRecord]) -> dict[str, Any]:
        by_apex: dict[str, list[DnsQueryRecord]] = defaultdict(list)
        by_client_nx: dict[str, int] = defaultdict(int)
        for rec in records:
            _, apex = extract_apex_domain(rec.qname)
            by_apex[apex].append(rec)
            if rec.rcode == "NXDOMAIN":
                by_client_nx[rec.client_ip] += 1

        alerts: list[DnsAlert] = []
        domain_stats: list[dict[str, Any]] = []

        for apex, recs in sorted(by_apex.items()):
            unique_subs = {extract_apex_domain(r.qname)[0] for r in recs if extract_apex_domain(r.qname)[0]}
            scores = [score_domain_tunneling(r.qname) for r in recs]
            max_ent = max((s["entropy_bits"] for s in scores), default=0.0)
            susp_count = sum(1 for s in scores if s["suspicious"])
            txt_null = sum(1 for r in recs if r.qtype in ("TXT", "NULL", "CNAME"))
            txt_ratio = txt_null / max(1, len(recs))

            if susp_count >= 2:
                alerts.append(DnsAlert(
                    "DNS001", "CRITICAL", apex, "T1048.003",
                    f"High-entropy DNS tunneling suspected on '{apex}' ({susp_count} suspicious queries, max_entropy={max_ent:.2f})",
                ))
            if len(unique_subs) >= 4:
                alerts.append(DnsAlert(
                    "DNS002", "HIGH", apex, "T1071.004",
                    f"Excessive unique encoded subdomains ({len(unique_subs)}) queried under '{apex}'",
                ))
            if len(recs) >= 3 and txt_ratio >= 0.6:
                alerts.append(DnsAlert(
                    "DNS003", "HIGH", apex, "T1071.004",
                    f"Abnormally high TXT/NULL/CNAME ratio ({txt_ratio:.0%}) on '{apex}'",
                ))

            domain_stats.append({
                "apex_domain": apex,
                "query_count": len(recs),
                "unique_subdomains": len(unique_subs),
                "max_entropy_bits": round(max_ent, 3),
                "txt_null_ratio": round(txt_ratio, 3),
            })

        for client_ip, nx_count in sorted(by_client_nx.items()):
            if nx_count >= 4:
                alerts.append(DnsAlert(
                    "DNS004", "HIGH", client_ip, "T1568.002",
                    f"Potential DGA burst: client {client_ip} triggered {nx_count} NXDOMAIN responses",
                ))

        return {
            "total_queries": len(records),
            "unique_apex_domains": len(by_apex),
            "alert_count": len(alerts),
            "alerts": [a.to_dict() for a in alerts],
            "domain_stats": sorted(domain_stats, key=lambda d: d["max_entropy_bits"], reverse=True),
        }
