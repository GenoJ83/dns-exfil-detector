"""Unit tests for MITRE ATT&CK Navigator layer generator."""
from __future__ import annotations

from src.threat_intel.attack_navigator import build_attack_layer


def test_builds_valid_attack_navigator_v45_layer() -> None:
    layer = build_attack_layer(['T1048.003', 'T1071.004', 'T1568.002'] + ['T1048.003', 'T1048.003'])
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id['T1048.003']["score"] == 3
    assert by_id['T1048.003']["color"] == "#dc2626"
