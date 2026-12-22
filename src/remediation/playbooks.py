"""Domain-specific incident response playbook lookup and Markdown brief renderer for dns-exfil-detector."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1048.003': PlaybookStep('T1048.003', 'Sinkhole Suspected DNS Exfiltration Domain', 'Block apex domain at recursive resolver/RPZ and isolate originating endpoint.'),
    'T1071.004': PlaybookStep('T1071.004', 'Inspect High-TXT Tunneling Activity', 'Capture PCAP on client VLAN and restrict outbound UDP/TCP port 53 to internal resolvers only.'),
    'T1568.002': PlaybookStep('T1568.002', 'Investigate DGA NXDOMAIN Burst', 'Run EDR scan on client IP triggering high NXDOMAIN volume for malware beaconing.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
