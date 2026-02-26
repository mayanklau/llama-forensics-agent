"""
Forensics Agent Benchmark Runner — runs evaluation scenarios against the agent
and produces aggregate performance reports. Supports per-incident-type breakdown
and tracks performance over time.
"""

import json
import logging
import os
import time
from dataclasses import asdict
from datetime import datetime
from typing import Optional

from src.evaluation.metrics import ForensicsMetrics, evaluate_investigation

logger = logging.getLogger(__name__)


class BenchmarkRunner:
    """
    Runs forensic investigation benchmarks against the agent.

    Usage:
        runner = BenchmarkRunner(agent, eval_dataset="data/synthetic/forensics_eval.jsonl")
        report = await runner.run()
        runner.save_report(report, "reports/benchmark_v1.json")
    """

    def __init__(
        self,
        agent,
        eval_dataset: str,
        max_scenarios: Optional[int] = None,
        timeout_per_case: int = 300,
    ):
        self.agent = agent
        self.eval_dataset = eval_dataset
        self.max_scenarios = max_scenarios
        self.timeout_per_case = timeout_per_case

    def _load_scenarios(self) -> list[dict]:
        """Load evaluation scenarios from JSONL file."""
        scenarios = []
        with open(self.eval_dataset) as f:
            for line in f:
                scenarios.append(json.loads(line.strip()))
                if self.max_scenarios and len(scenarios) >= self.max_scenarios:
                    break
        logger.info(f"Loaded {len(scenarios)} evaluation scenarios")
        return scenarios

    def _extract_ground_truth(self, scenario: dict) -> dict:
        """Extract ground truth from a scenario for evaluation."""
        steps = scenario.get("investigation_steps", [])
        tools_used = [s["tool"] for s in steps if s.get("type") == "action"]

        return {
            "tools_used": tools_used,
            "key_findings": [scenario.get("findings", "")],
            "mitre_techniques": scenario.get("mitre_techniques", []),
            "iocs": scenario.get("iocs", []),
            "kill_chain_phases": scenario.get("kill_chain", []),
            "optimal_steps": len(steps),
        }

    async def _run_single(self, scenario: dict) -> dict:
        """Run a single evaluation scenario."""
        incident_type = scenario.get("incident_type", "unknown")
        description = scenario.get("description", "")
        evidence = scenario.get("evidence", [])

        start_time = time.time()
        try:
            result = await self.agent.investigate(
                case_id=f"EVAL-{int(time.time())}",
                incident_type=incident_type,
                evidence_paths=evidence,
                description=description,
            )

            elapsed = time.time() - start_time

            # Extract result fields for evaluation
            return {
                "success": True,
                "elapsed_seconds": elapsed,
                "incident_type": incident_type,
                "result": {
                    "tools_used": result.get("tools_used", []),
                    "key_findings": result.get("key_findings", []),
                    "mitre_techniques": result.get("mitre_techniques", []),
                    "iocs": result.get("iocs", []),
                    "kill_chain_phases": result.get("kill_chain_phases", []),
                    "total_steps": result.get("total_steps", 0),
                    "backtrack_count": result.get("backtrack_count", 0),
                    "confidence": result.get("confidence", 0.5),
                },
            }

        except Exception as e:
            elapsed = time.time() - start_time
            logger.error(f"Scenario failed ({incident_type}): {e}")
            return {
                "success": False,
                "elapsed_seconds": elapsed,
                "incident_type": incident_type,
                "error": str(e),
                "result": {},
            }

    async def run(self) -> dict:
        """Execute full benchmark suite and return report."""
        scenarios = self._load_scenarios()
        results = []
        all_metrics: list[ForensicsMetrics] = []
        per_type: dict[str, list[ForensicsMetrics]] = {}

        logger.info(f"Starting benchmark: {len(scenarios)} scenarios")

        for i, scenario in enumerate(scenarios):
            logger.info(f"Scenario {i + 1}/{len(scenarios)}: {scenario.get('incident_type')}")
            run_result = await self._run_single(scenario)
            results.append(run_result)

            if run_result["success"]:
                ground_truth = self._extract_ground_truth(scenario)
                metrics = evaluate_investigation(run_result["result"], ground_truth)
                all_metrics.append(metrics)

                itype = run_result["incident_type"]
                if itype not in per_type:
                    per_type[itype] = []
                per_type[itype].append(metrics)

        # Aggregate
        report = self._build_report(scenarios, results, all_metrics, per_type)
        return report

    def _aggregate_metrics(self, metrics_list: list[ForensicsMetrics]) -> dict:
        """Compute average metrics from a list."""
        if not metrics_list:
            return {}

        n = len(metrics_list)
        fields = [
            "tool_precision", "tool_recall", "tool_f1",
            "finding_completeness", "finding_accuracy",
            "mitre_precision", "mitre_recall", "mitre_f1",
            "ioc_precision", "ioc_recall", "ioc_f1",
            "kill_chain_coverage", "kill_chain_order_accuracy",
            "efficiency_ratio", "confidence_calibration",
            "overall_score",
        ]

        avg = {}
        for f in fields:
            values = [getattr(m, f, 0.0) for m in metrics_list]
            avg[f"avg_{f}"] = round(sum(values) / n, 4)
            avg[f"min_{f}"] = round(min(values), 4)
            avg[f"max_{f}"] = round(max(values), 4)

        return avg

    def _build_report(
        self,
        scenarios: list,
        results: list,
        all_metrics: list,
        per_type: dict,
    ) -> dict:
        """Build the final benchmark report."""
        successful = [r for r in results if r["success"]]
        failed = [r for r in results if not r["success"]]

        report = {
            "benchmark_metadata": {
                "timestamp": datetime.utcnow().isoformat(),
                "dataset": self.eval_dataset,
                "total_scenarios": len(scenarios),
                "successful": len(successful),
                "failed": len(failed),
                "success_rate": len(successful) / len(scenarios) if scenarios else 0,
                "avg_time_seconds": (
                    sum(r["elapsed_seconds"] for r in successful) / len(successful)
                    if successful else 0
                ),
            },
            "aggregate_metrics": self._aggregate_metrics(all_metrics),
            "per_incident_type": {},
            "failures": [
                {"incident_type": r["incident_type"], "error": r.get("error", "")}
                for r in failed
            ],
        }

        # Per-type breakdown
        for itype, type_metrics in per_type.items():
            report["per_incident_type"][itype] = {
                "count": len(type_metrics),
                "metrics": self._aggregate_metrics(type_metrics),
            }

        return report

    @staticmethod
    def save_report(report: dict, output_path: str):
        """Save benchmark report to JSON."""
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        logger.info(f"Report saved: {output_path}")

    @staticmethod
    def print_summary(report: dict):
        """Print a human-readable benchmark summary."""
        meta = report["benchmark_metadata"]
        agg = report.get("aggregate_metrics", {})

        print("\n" + "=" * 60)
        print("FORENSICS AGENT BENCHMARK REPORT")
        print("=" * 60)
        print(f"Date:       {meta['timestamp']}")
        print(f"Scenarios:  {meta['total_scenarios']} ({meta['successful']} passed, {meta['failed']} failed)")
        print(f"Success:    {meta['success_rate']:.1%}")
        print(f"Avg Time:   {meta['avg_time_seconds']:.1f}s per case")
        print()
        print("─── Aggregate Metrics ───")
        print(f"  Overall Score:      {agg.get('avg_overall_score', 0):.3f}")
        print(f"  Tool F1:            {agg.get('avg_tool_f1', 0):.3f}")
        print(f"  Finding Complete:   {agg.get('avg_finding_completeness', 0):.3f}")
        print(f"  MITRE F1:           {agg.get('avg_mitre_f1', 0):.3f}")
        print(f"  IOC F1:             {agg.get('avg_ioc_f1', 0):.3f}")
        print(f"  Kill Chain Cover:   {agg.get('avg_kill_chain_coverage', 0):.3f}")
        print(f"  Efficiency:         {agg.get('avg_efficiency_ratio', 0):.3f}")
        print(f"  Conf. Calibration:  {agg.get('avg_confidence_calibration', 0):.3f}")
        print()

        for itype, data in report.get("per_incident_type", {}).items():
            m = data["metrics"]
            print(f"  [{itype}] n={data['count']}  overall={m.get('avg_overall_score', 0):.3f}  "
                  f"mitre_f1={m.get('avg_mitre_f1', 0):.3f}  ioc_f1={m.get('avg_ioc_f1', 0):.3f}")

        print("=" * 60)
