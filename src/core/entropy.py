"""DNS query telemetry model and Shannon entropy / tunneling label scorer."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

HEX_OR_B32_RE = re.compile(r"^[a-z0-9]{18,}$", re.IGNORECASE)


@dataclass(frozen=True)
class DnsQueryRecord:
    timestamp: str
    client_ip: str
    qname: str
    qtype: str
    rcode: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DnsQueryRecord:
        return cls(
            timestamp=str(d["timestamp"]),
            client_ip=str(d["client_ip"]),
            qname=str(d["qname"]).rstrip(".").lower(),
            qtype=str(d.get("qtype", "A")).upper(),
            rcode=str(d.get("rcode", "NOERROR")).upper(),
        )


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_apex_domain(qname: str) -> tuple[str, str]:
    """Splits a FQDN into (subdomain_prefix, apex_domain)."""
    parts = [p for p in qname.strip(".").lower().split(".") if p]
    if len(parts) <= 2:
        return "", ".".join(parts)
    return ".".join(parts[:-2]), ".".join(parts[-2:])


def score_domain_tunneling(qname: str) -> dict[str, Any]:
    sub, apex = extract_apex_domain(qname)
    labels = sub.split(".") if sub else []
    longest_label = max((len(lbl) for lbl in labels), default=0)
    ent = shannon_entropy(sub.replace(".", "")) if sub else 0.0
    encoded_like = any(HEX_OR_B32_RE.match(lbl) for lbl in labels)

    score = 0
    reasons: list[str] = []
    if ent >= 3.6 and len(sub) >= 16:
        score += 45
        reasons.append(f"HIGH_SUBDOMAIN_ENTROPY ({ent:.2f} bits)")
    if longest_label >= 28:
        score += 35
        reasons.append(f"LONG_LABEL ({longest_label} chars)")
    if encoded_like:
        score += 20
        reasons.append("ENCODED_PAYLOAD_LABEL")

    score = min(100, score)
    return {
        "qname": qname.rstrip(".").lower(),
        "apex_domain": apex,
        "subdomain_length": len(sub),
        "longest_label": longest_label,
        "entropy_bits": round(ent, 3),
        "tunnel_score": score,
        "suspicious": score >= 50,
        "reasons": reasons,
    }
