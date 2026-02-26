"""Tests for Bead Memory architecture and synthetic data generator."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.memory.bead_memory import BeadMemory, Bead
from src.data_gen.forensics_data_generator import generate_scenario, INCIDENT_TYPES


# ─── Bead Memory Tests ─────────────────────────────────────────

def test_bead_creation():
    bm = BeadMemory()
    bead = bm.add_bead(
        bead_type="process",
        details="Suspicious svchost.exe with injected code",
        source="memory_analyzer",
        case_id="TEST-001",
        mitre_technique="T1055",
        severity="high",
    )
    assert isinstance(bead, Bead)
    assert bead.bead_type == "process"
    assert bead.mitre_technique == "T1055"
    assert bead.severity == "high"


def test_bead_memory_stores_beads():
    bm = BeadMemory()
    bm.add_bead("network", "network_forensics", "C2 connection to 1.2.3.4", "TEST-002", mitre_technique="T1071")
    bm.add_bead("file", "disk_analyzer", "Encrypted .locked files", "TEST-002", mitre_technique="T1486")
    beads = bm.get_beads("TEST-002")
    assert len(beads) == 2


def test_attack_chain_correlation():
    bm = BeadMemory(correlation_threshold=0.3)
    bm.add_bead("email", "log_analyzer", "Phishing email with macro", "TEST-003",
                 mitre_technique="T1566", kill_chain_phase="initial_access")
    bm.add_bead("process", "memory_analyzer", "PowerShell execution", "TEST-003",
                 mitre_technique="T1059", kill_chain_phase="execution")
    bm.add_bead("persistence", "registry_parser", "Scheduled task created", "TEST-003",
                 mitre_technique="T1547", kill_chain_phase="persistence")

    chains = bm.get_chains("TEST-003")
    assert len(chains) >= 1, "Should correlate related beads into at least one chain"


def test_empty_memory():
    bm = BeadMemory()
    assert len(bm.get_beads("NONEXISTENT")) == 0
    assert len(bm.get_chains("NONEXISTENT")) == 0


def test_bead_eviction():
    bm = BeadMemory(max_beads=5)
    for i in range(10):
        bm.add_bead("test", "test_source", f"Bead {i}", "EVICT-001")
    # Should have evicted down to max_beads
    assert len(bm._beads) <= 5


# ─── Data Generator Tests ──────────────────────────────────────

def test_generate_scenario_random():
    scenario = generate_scenario()
    assert "incident_type" in scenario
    assert scenario["incident_type"] in INCIDENT_TYPES
    assert "description" in scenario
    assert len(scenario["evidence"]) > 0
    assert len(scenario["investigation_steps"]) > 0
    assert len(scenario["iocs"]) > 0
    assert len(scenario["mitre_techniques"]) > 0


def test_generate_scenario_specific_type():
    for itype in INCIDENT_TYPES:
        scenario = generate_scenario(itype)
        assert scenario["incident_type"] == itype


def test_scenario_has_react_trace():
    scenario = generate_scenario("ransomware")
    steps = scenario["investigation_steps"]
    types = {s["type"] for s in steps}
    assert "thought" in types, "Should have thought steps"
    assert "action" in types, "Should have action steps"
    assert "observation" in types, "Should have observation steps"


def test_scenario_actions_have_tools():
    scenario = generate_scenario()
    actions = [s for s in scenario["investigation_steps"] if s["type"] == "action"]
    for action in actions:
        assert "tool" in action, "Actions must specify a tool"
        assert "params" in action, "Actions must have parameters"


def test_scenario_iocs_format():
    scenario = generate_scenario()
    for ioc in scenario["iocs"]:
        assert isinstance(ioc, str)
        assert len(ioc) > 0


def test_all_incident_types_generate():
    for itype in INCIDENT_TYPES:
        scenario = generate_scenario(itype)
        assert len(scenario["investigation_steps"]) >= 3, \
            f"{itype} should have at least 3 investigation steps"


if __name__ == "__main__":
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    for test in tests:
        test()
        print(f"  ✓ {test.__name__}")
    print(f"\n{len(tests)} tests passed")
