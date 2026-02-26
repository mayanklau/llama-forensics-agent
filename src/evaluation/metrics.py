"""
Forensics Agent Evaluation Metrics — measures investigation quality across
multiple dimensions: tool selection accuracy, finding completeness, MITRE
technique coverage, IOC recall, timeline accuracy, and overall case resolution.
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ForensicsMetrics:
    """Aggregated evaluation metrics for a forensic investigation."""
    # Tool usage
    tool_precision: float = 0.0          # correct tools / total tools called
    tool_recall: float = 0.0             # correct tools / expected tools
    tool_f1: float = 0.0
    unnecessary_tool_calls: int = 0

    # Finding quality
    finding_completeness: float = 0.0    # key findings identified / expected
    finding_accuracy: float = 0.0        # correct findings / total findings
    false_positives: int = 0
    false_negatives: int = 0

    # MITRE ATT&CK
    mitre_precision: float = 0.0
    mitre_recall: float = 0.0
    mitre_f1: float = 0.0

    # IOC extraction
    ioc_precision: float = 0.0
    ioc_recall: float = 0.0
    ioc_f1: float = 0.0

    # Kill chain
    kill_chain_coverage: float = 0.0     # phases identified / actual phases
    kill_chain_order_accuracy: float = 0.0

    # Investigation efficiency
    total_steps: int = 0
    optimal_steps: int = 0
    efficiency_ratio: float = 0.0        # optimal / actual steps
    backtrack_count: int = 0

    # Confidence calibration
    confidence_score: float = 0.0
    confidence_calibration: float = 0.0  # how well confidence matches accuracy

    # Overall
    overall_score: float = 0.0

    def to_dict(self) -> dict:
        return {k: round(v, 4) if isinstance(v, float) else v
                for k, v in self.__dict__.items()}


def _f1(precision: float, recall: float) -> float:
    if precision + recall == 0:
        return 0.0
    return 2 * (precision * recall) / (precision + recall)


def _set_metrics(predicted: set, expected: set) -> tuple[float, float, float]:
    """Compute precision, recall, F1 for two sets."""
    if not predicted and not expected:
        return 1.0, 1.0, 1.0
    if not predicted:
        return 0.0, 0.0, 0.0
    if not expected:
        return 0.0, 1.0, 0.0

    tp = len(predicted & expected)
    precision = tp / len(predicted) if predicted else 0.0
    recall = tp / len(expected) if expected else 0.0
    return precision, recall, _f1(precision, recall)


def evaluate_tool_usage(
    predicted_tools: list[str],
    expected_tools: list[str],
) -> dict:
    """Evaluate tool selection accuracy."""
    pred_set = set(predicted_tools)
    exp_set = set(expected_tools)

    precision, recall, f1 = _set_metrics(pred_set, exp_set)
    unnecessary = len(pred_set - exp_set)

    return {
        "tool_precision": precision,
        "tool_recall": recall,
        "tool_f1": f1,
        "unnecessary_tool_calls": unnecessary,
    }


def evaluate_mitre_techniques(
    predicted: list[str],
    expected: list[str],
) -> dict:
    """Evaluate MITRE ATT&CK technique identification."""
    # Normalize technique IDs (handle sub-techniques)
    def normalize(t: str) -> str:
        return t.strip().upper()

    pred_set = {normalize(t) for t in predicted}
    exp_set = {normalize(t) for t in expected}

    precision, recall, f1 = _set_metrics(pred_set, exp_set)
    return {
        "mitre_precision": precision,
        "mitre_recall": recall,
        "mitre_f1": f1,
    }


def evaluate_iocs(
    predicted: list[str],
    expected: list[str],
) -> dict:
    """Evaluate IOC extraction quality."""
    pred_set = {i.strip().lower() for i in predicted}
    exp_set = {i.strip().lower() for i in expected}

    precision, recall, f1 = _set_metrics(pred_set, exp_set)
    return {
        "ioc_precision": precision,
        "ioc_recall": recall,
        "ioc_f1": f1,
    }


def evaluate_kill_chain(
    predicted_phases: list[str],
    expected_phases: list[str],
) -> dict:
    """Evaluate kill chain phase identification and ordering."""
    pred_set = set(predicted_phases)
    exp_set = set(expected_phases)

    coverage = len(pred_set & exp_set) / len(exp_set) if exp_set else 1.0

    # Order accuracy: Kendall tau-like measure
    order_score = 1.0
    if len(predicted_phases) >= 2 and len(expected_phases) >= 2:
        # Check pairwise ordering consistency
        exp_order = {phase: i for i, phase in enumerate(expected_phases)}
        concordant = 0
        total_pairs = 0
        common = [p for p in predicted_phases if p in exp_order]
        for i in range(len(common)):
            for j in range(i + 1, len(common)):
                total_pairs += 1
                if exp_order.get(common[i], 0) < exp_order.get(common[j], 0):
                    concordant += 1
        order_score = concordant / total_pairs if total_pairs > 0 else 1.0

    return {
        "kill_chain_coverage": coverage,
        "kill_chain_order_accuracy": order_score,
    }


def evaluate_investigation_efficiency(
    total_steps: int,
    optimal_steps: int,
    backtrack_count: int = 0,
) -> dict:
    """Evaluate investigation efficiency."""
    efficiency = optimal_steps / total_steps if total_steps > 0 else 0.0
    return {
        "total_steps": total_steps,
        "optimal_steps": optimal_steps,
        "efficiency_ratio": min(efficiency, 1.0),
        "backtrack_count": backtrack_count,
    }


def evaluate_confidence_calibration(
    predicted_confidence: float,
    actual_accuracy: float,
) -> dict:
    """Evaluate how well the agent's confidence matches actual accuracy."""
    calibration = 1.0 - abs(predicted_confidence - actual_accuracy)
    return {
        "confidence_score": predicted_confidence,
        "confidence_calibration": max(calibration, 0.0),
    }


def compute_overall_score(metrics: ForensicsMetrics) -> float:
    """
    Weighted overall score combining all dimensions.

    Weights:
        Tool usage:     15%
        Findings:       25%
        MITRE mapping:  20%
        IOC extraction: 15%
        Kill chain:     10%
        Efficiency:     10%
        Calibration:     5%
    """
    score = (
        0.15 * metrics.tool_f1
        + 0.25 * metrics.finding_completeness
        + 0.20 * metrics.mitre_f1
        + 0.15 * metrics.ioc_f1
        + 0.10 * metrics.kill_chain_coverage
        + 0.10 * metrics.efficiency_ratio
        + 0.05 * metrics.confidence_calibration
    )
    return round(score, 4)


def evaluate_investigation(
    result: dict,
    ground_truth: dict,
) -> ForensicsMetrics:
    """
    Full evaluation of an investigation result against ground truth.

    Args:
        result: Agent's investigation output containing tools_used, findings,
                mitre_techniques, iocs, kill_chain_phases, steps, confidence.
        ground_truth: Expected investigation with same fields.

    Returns:
        ForensicsMetrics with all dimensions computed.
    """
    metrics = ForensicsMetrics()

    # Tool usage
    tool_m = evaluate_tool_usage(
        result.get("tools_used", []),
        ground_truth.get("tools_used", []),
    )
    metrics.tool_precision = tool_m["tool_precision"]
    metrics.tool_recall = tool_m["tool_recall"]
    metrics.tool_f1 = tool_m["tool_f1"]
    metrics.unnecessary_tool_calls = tool_m["unnecessary_tool_calls"]

    # Findings (simplified: presence-based)
    pred_findings = set(result.get("key_findings", []))
    exp_findings = set(ground_truth.get("key_findings", []))
    if exp_findings:
        metrics.finding_completeness = len(pred_findings & exp_findings) / len(exp_findings)
    else:
        metrics.finding_completeness = 1.0 if not pred_findings else 0.0
    metrics.false_positives = len(pred_findings - exp_findings)
    metrics.false_negatives = len(exp_findings - pred_findings)

    # MITRE techniques
    mitre_m = evaluate_mitre_techniques(
        result.get("mitre_techniques", []),
        ground_truth.get("mitre_techniques", []),
    )
    metrics.mitre_precision = mitre_m["mitre_precision"]
    metrics.mitre_recall = mitre_m["mitre_recall"]
    metrics.mitre_f1 = mitre_m["mitre_f1"]

    # IOCs
    ioc_m = evaluate_iocs(
        result.get("iocs", []),
        ground_truth.get("iocs", []),
    )
    metrics.ioc_precision = ioc_m["ioc_precision"]
    metrics.ioc_recall = ioc_m["ioc_recall"]
    metrics.ioc_f1 = ioc_m["ioc_f1"]

    # Kill chain
    kc_m = evaluate_kill_chain(
        result.get("kill_chain_phases", []),
        ground_truth.get("kill_chain_phases", []),
    )
    metrics.kill_chain_coverage = kc_m["kill_chain_coverage"]
    metrics.kill_chain_order_accuracy = kc_m["kill_chain_order_accuracy"]

    # Efficiency
    eff_m = evaluate_investigation_efficiency(
        total_steps=result.get("total_steps", 0),
        optimal_steps=ground_truth.get("optimal_steps", result.get("total_steps", 1)),
        backtrack_count=result.get("backtrack_count", 0),
    )
    metrics.total_steps = eff_m["total_steps"]
    metrics.optimal_steps = eff_m["optimal_steps"]
    metrics.efficiency_ratio = eff_m["efficiency_ratio"]
    metrics.backtrack_count = eff_m["backtrack_count"]

    # Confidence calibration
    actual_accuracy = (metrics.finding_completeness + metrics.mitre_f1 + metrics.ioc_f1) / 3
    cal_m = evaluate_confidence_calibration(
        result.get("confidence", 0.5),
        actual_accuracy,
    )
    metrics.confidence_score = cal_m["confidence_score"]
    metrics.confidence_calibration = cal_m["confidence_calibration"]

    # Overall
    metrics.overall_score = compute_overall_score(metrics)

    return metrics
