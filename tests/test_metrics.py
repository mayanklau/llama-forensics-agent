"""Tests for forensics evaluation metrics."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.evaluation.metrics import (
    ForensicsMetrics,
    evaluate_tool_usage,
    evaluate_mitre_techniques,
    evaluate_iocs,
    evaluate_kill_chain,
    evaluate_investigation_efficiency,
    evaluate_confidence_calibration,
    evaluate_investigation,
    compute_overall_score,
)


def test_tool_usage_perfect():
    result = evaluate_tool_usage(
        ["disk_analyzer", "memory_analyzer"],
        ["disk_analyzer", "memory_analyzer"],
    )
    assert result["tool_precision"] == 1.0
    assert result["tool_recall"] == 1.0
    assert result["tool_f1"] == 1.0
    assert result["unnecessary_tool_calls"] == 0


def test_tool_usage_partial():
    result = evaluate_tool_usage(
        ["disk_analyzer", "network_forensics"],
        ["disk_analyzer", "memory_analyzer"],
    )
    assert result["tool_precision"] == 0.5
    assert result["tool_recall"] == 0.5
    assert result["unnecessary_tool_calls"] == 1


def test_tool_usage_empty():
    result = evaluate_tool_usage([], [])
    assert result["tool_f1"] == 1.0


def test_mitre_perfect():
    result = evaluate_mitre_techniques(
        ["T1566", "T1059.001", "T1486"],
        ["T1566", "T1059.001", "T1486"],
    )
    assert result["mitre_f1"] == 1.0


def test_mitre_partial():
    result = evaluate_mitre_techniques(
        ["T1566", "T1059.001"],
        ["T1566", "T1486", "T1490"],
    )
    assert result["mitre_precision"] == 0.5   # 1 correct out of 2 predicted
    assert abs(result["mitre_recall"] - 1/3) < 0.01  # 1 correct out of 3 expected


def test_ioc_metrics():
    result = evaluate_iocs(
        ["192.168.1.1", "evil.com", "abc123"],
        ["192.168.1.1", "evil.com", "malware.io"],
    )
    assert abs(result["ioc_precision"] - 2/3) < 0.01
    assert abs(result["ioc_recall"] - 2/3) < 0.01


def test_kill_chain_coverage():
    result = evaluate_kill_chain(
        ["initial_access", "execution", "persistence"],
        ["initial_access", "execution", "persistence", "impact"],
    )
    assert result["kill_chain_coverage"] == 0.75


def test_kill_chain_order():
    result = evaluate_kill_chain(
        ["initial_access", "execution"],
        ["initial_access", "execution"],
    )
    assert result["kill_chain_order_accuracy"] == 1.0


def test_efficiency():
    result = evaluate_investigation_efficiency(
        total_steps=10, optimal_steps=7, backtrack_count=2
    )
    assert result["efficiency_ratio"] == 0.7
    assert result["backtrack_count"] == 2


def test_confidence_calibration():
    result = evaluate_confidence_calibration(0.9, 0.85)
    assert abs(result["confidence_calibration"] - 0.95) < 0.01


def test_full_evaluation():
    predicted = {
        "tools_used": ["disk_analyzer", "memory_analyzer", "ioc_extractor"],
        "key_findings": ["ransomware detected"],
        "mitre_techniques": ["T1566", "T1486", "T1059"],
        "iocs": ["192.168.1.1", "evil.com"],
        "kill_chain_phases": ["initial_access", "execution", "impact"],
        "total_steps": 8,
        "backtrack_count": 1,
        "confidence": 0.85,
    }
    ground_truth = {
        "tools_used": ["disk_analyzer", "memory_analyzer", "network_forensics"],
        "key_findings": ["ransomware detected"],
        "mitre_techniques": ["T1566", "T1486", "T1490"],
        "iocs": ["192.168.1.1", "evil.com", "bad.net"],
        "kill_chain_phases": ["initial_access", "execution", "persistence", "impact"],
        "optimal_steps": 6,
    }

    metrics = evaluate_investigation(predicted, ground_truth)

    assert isinstance(metrics, ForensicsMetrics)
    assert 0 < metrics.overall_score <= 1.0
    assert metrics.tool_f1 > 0
    assert metrics.mitre_f1 > 0
    assert metrics.ioc_f1 > 0
    assert metrics.total_steps == 8


def test_overall_score_range():
    metrics = ForensicsMetrics(
        tool_f1=0.8, finding_completeness=0.9, mitre_f1=0.7,
        ioc_f1=0.6, kill_chain_coverage=0.75, efficiency_ratio=0.8,
        confidence_calibration=0.9,
    )
    score = compute_overall_score(metrics)
    assert 0 <= score <= 1.0


if __name__ == "__main__":
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    for test in tests:
        test()
        print(f"  ✓ {test.__name__}")
    print(f"\n{len(tests)} tests passed")
