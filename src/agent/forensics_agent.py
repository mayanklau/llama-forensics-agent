"""
Forensics Agent — Core agent with ReAct reasoning loop.
Orchestrates the Llama model, tool router, and memory systems
for autonomous cyber forensic investigations.
"""

import time
import logging
import yaml
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field

from src.agent.react_engine import ReActEngine, ReActStep, StepType, ReActTrace
from src.agent.tool_router import ToolRouter
from src.agent.prompt_templates import (
    FORENSICS_SYSTEM_PROMPT,
    build_tool_descriptions_prompt,
    format_react_prompt,
    format_tool_result,
)
from src.memory.bead_memory import BeadMemory
from src.memory.working_memory import WorkingMemory
from src.memory.case_memory import CaseMemory
from src.models.inference import ForensicsInference

logger = logging.getLogger(__name__)


@dataclass
class InvestigationContext:
    """Context for a forensic investigation session."""
    case_id: str
    incident_type: str
    evidence_paths: list[str] = field(default_factory=list)
    description: str = ""
    priority: str = "medium"
    assigned_by: str = "soc_orchestrator"
    start_time: float = field(default_factory=time.time)
    status: str = "active"


class ForensicsAgent:
    """
    Llama-based Cyber Forensics Agent for Agentic SOC.
    
    This agent conducts autonomous digital forensic investigations
    using a fine-tuned Llama model with ReAct reasoning, specialized
    forensic tools, and Bead Memory for attack chain correlation.
    
    Usage:
        agent = ForensicsAgent.from_config("configs/agent_config.yaml")
        result = await agent.investigate(
            case_id="INC-2025-001",
            incident_type="ransomware",
            evidence_paths=["/evidence/disk.E01", "/evidence/memory.raw"],
            description="Suspected ransomware infection on finance-ws-04"
        )
    """

    def __init__(
        self,
        inference_engine: ForensicsInference,
        tool_router: ToolRouter,
        bead_memory: BeadMemory,
        working_memory: WorkingMemory,
        case_memory: CaseMemory,
        react_config: Optional[dict] = None,
    ):
        self.inference = inference_engine
        self.tool_router = tool_router
        self.bead_memory = bead_memory
        self.working_memory = working_memory
        self.case_memory = case_memory

        react_config = react_config or {}
        self.react_engine = ReActEngine(
            max_iterations=react_config.get("max_iterations", 15),
            max_retries=react_config.get("max_retries", 3),
            thought_budget=react_config.get("thought_budget", 5),
            confidence_threshold=react_config.get("confidence_threshold", 0.85),
            enable_self_reflection=react_config.get("enable_self_reflection", True),
            enable_backtracking=react_config.get("enable_backtracking", True),
        )

        self._investigation_context: Optional[InvestigationContext] = None

    @classmethod
    def from_config(cls, config_path: str) -> "ForensicsAgent":
        """Create a ForensicsAgent from a YAML configuration file."""
        with open(config_path) as f:
            config = yaml.safe_load(f)

        agent_config = config["agent"]

        # Initialize inference engine
        inference = ForensicsInference(
            model_path=agent_config["model"]["base_model"],
            lora_path=agent_config["model"].get("lora_path"),
            quantization=agent_config["model"].get("quantization", "none"),
            max_seq_length=agent_config["model"].get("max_seq_length", 8192),
            temperature=agent_config["model"].get("temperature", 0.1),
            top_p=agent_config["model"].get("top_p", 0.9),
            max_new_tokens=agent_config["model"].get("max_new_tokens", 2048),
        )

        # Initialize tool router
        tool_router = ToolRouter(
            timeout_seconds=agent_config["tools"].get("timeout_seconds", 300),
            max_concurrent=agent_config["tools"].get("max_concurrent", 4),
        )
        tool_router.register_all_tools()

        # Initialize memory systems
        mem_config = agent_config.get("memory", {})
        bead_memory = BeadMemory(
            max_beads=mem_config.get("bead_memory", {}).get("max_beads", 1000),
            max_chains=mem_config.get("bead_memory", {}).get("max_chains", 100),
            correlation_threshold=mem_config.get("bead_memory", {}).get("correlation_threshold", 0.7),
        )
        working_memory = WorkingMemory(
            max_entries=mem_config.get("working_memory", {}).get("max_entries", 50),
            ttl_seconds=mem_config.get("working_memory", {}).get("ttl_seconds", 3600),
        )
        case_memory = CaseMemory(
            db_path=mem_config.get("case_memory", {}).get("db_path", "data/case_memory.db"),
        )

        return cls(
            inference_engine=inference,
            tool_router=tool_router,
            bead_memory=bead_memory,
            working_memory=working_memory,
            case_memory=case_memory,
            react_config=agent_config.get("react", {}),
        )

    async def investigate(
        self,
        case_id: str,
        incident_type: str,
        evidence_paths: list[str],
        description: str = "",
        priority: str = "medium",
    ) -> dict:
        """
        Conduct a forensic investigation using the ReAct reasoning loop.
        
        Args:
            case_id: Unique case identifier
            incident_type: Type of incident (ransomware, breach, insider_threat, etc.)
            evidence_paths: Paths to evidence files
            description: Free-text description of the incident
            priority: Investigation priority (critical, high, medium, low)
            
        Returns:
            Investigation results dict with findings, timeline, IOCs, and recommendations
        """
        start_time = time.time()
        self._investigation_context = InvestigationContext(
            case_id=case_id,
            incident_type=incident_type,
            evidence_paths=evidence_paths,
            description=description,
            priority=priority,
        )

        # Reset agent state
        self.react_engine.reset()
        self.working_memory.clear()

        # Load relevant case history
        historical_context = self.case_memory.get_similar_cases(
            incident_type=incident_type, limit=3
        )

        # Build initial prompt
        evidence_summary = "\n".join(f"- {p}" for p in evidence_paths)
        system_prompt = self._build_system_prompt()
        initial_prompt = format_react_prompt(
            case_id=case_id,
            incident_type=incident_type,
            evidence_summary=evidence_summary,
            investigation_history=f"Historical similar cases:\n{historical_context}" if historical_context else "No prior similar cases.",
            current_task=f"Investigate: {description}\nPriority: {priority}",
        )

        # Run ReAct loop
        conversation = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": initial_prompt},
        ]

        logger.info(f"Starting investigation {case_id}: {incident_type}")

        while self.react_engine.should_continue():
            self.react_engine.increment_iteration()
            iteration = self.react_engine.trace.total_iterations

            logger.info(f"Investigation {case_id} - Iteration {iteration}")

            # Generate next reasoning step
            model_output = self.inference.generate(conversation)

            # Parse the output into steps
            steps = self.react_engine.parse_model_output(model_output)

            if not steps:
                logger.warning(f"No parseable steps in iteration {iteration}")
                conversation.append({"role": "assistant", "content": model_output})
                conversation.append({
                    "role": "user",
                    "content": "Please structure your response using [THOUGHT], [ACTION] with [TOOL_CALL], or [CONCLUSION] tags.",
                })
                continue

            # Process each step
            for step in steps:
                self.react_engine.add_step(step)

                if step.step_type == StepType.ACTION and step.tool_name:
                    # Execute tool call
                    tool_result = self.tool_router.execute_tool(
                        step.tool_name, step.tool_params or {}
                    )

                    # Add observation
                    observation_text = tool_result.to_observation_text()
                    self.react_engine.add_observation(step.tool_name, observation_text)

                    # Store artifact in bead memory
                    self.bead_memory.add_bead(
                        bead_type=step.tool_name,
                        source=step.tool_name,
                        details=observation_text[:500],
                        case_id=case_id,
                    )

                    # Store in working memory
                    self.working_memory.store(
                        key=f"{step.tool_name}_{iteration}",
                        value=observation_text,
                        metadata={"tool": step.tool_name, "iteration": iteration},
                    )

                    # Inject observation into conversation
                    conversation.append({"role": "assistant", "content": model_output})
                    conversation.append({
                        "role": "user",
                        "content": format_tool_result(
                            tool_name=step.tool_name,
                            status=tool_result.status,
                            results=observation_text,
                        ),
                    })

                elif step.step_type == StepType.CONCLUSION:
                    logger.info(f"Investigation {case_id} reached conclusion at iteration {iteration}")
                    break

            # Self-reflection check (every 5 iterations)
            if (
                self.react_engine.enable_self_reflection
                and iteration % 5 == 0
                and self.react_engine.should_continue()
            ):
                reflection_prompt = self.react_engine.generate_reflection_prompt()
                conversation.append({"role": "user", "content": reflection_prompt})

        # Build final report
        elapsed = time.time() - start_time
        self.react_engine.trace.elapsed_seconds = elapsed

        report = self._build_investigation_report()

        # Store in case memory
        self.case_memory.store_case(
            case_id=case_id,
            incident_type=incident_type,
            findings=report,
            trace=self.react_engine.trace,
        )

        logger.info(
            f"Investigation {case_id} completed in {elapsed:.1f}s "
            f"({self.react_engine.trace.total_iterations} iterations)"
        )

        return report

    def _build_system_prompt(self) -> str:
        """Build the complete system prompt with tool descriptions."""
        tool_descriptions = build_tool_descriptions_prompt()
        return f"{FORENSICS_SYSTEM_PROMPT}\n\n{tool_descriptions}"

    def _build_investigation_report(self) -> dict:
        """Build the final investigation report from the ReAct trace."""
        trace = self.react_engine.trace
        context = self._investigation_context

        # Extract findings from conclusion
        findings = trace.final_conclusion or "Investigation did not reach a conclusion."

        # Get all observations
        observations = [
            s for s in trace.steps if s.step_type == StepType.OBSERVATION
        ]

        # Get attack chains from bead memory
        attack_chains = self.bead_memory.get_chains(context.case_id)

        # Get tool execution stats
        tool_stats = self.tool_router.get_execution_stats()

        return {
            "case_id": context.case_id,
            "incident_type": context.incident_type,
            "status": "completed",
            "findings": findings,
            "confidence": trace.final_confidence,
            "attack_chains": attack_chains,
            "observations": [
                {
                    "tool": s.tool_name,
                    "content": s.content[:200],
                    "iteration": s.iteration,
                }
                for s in observations
            ],
            "trace_summary": {
                "total_iterations": trace.total_iterations,
                "total_steps": len(trace.steps),
                "terminated_reason": trace.terminated_reason,
                "elapsed_seconds": trace.elapsed_seconds,
            },
            "tool_stats": tool_stats,
            "bead_count": len(self.bead_memory.get_beads(context.case_id)),
        }

    async def process_soc_dispatch(self, dispatch_message: dict) -> dict:
        """
        Handle a dispatch message from the SOC orchestrator.
        This is the primary entry point for the agent within the Agentic SOC.
        """
        return await self.investigate(
            case_id=dispatch_message["case_id"],
            incident_type=dispatch_message["incident_type"],
            evidence_paths=dispatch_message.get("evidence_paths", []),
            description=dispatch_message.get("description", ""),
            priority=dispatch_message.get("priority", "medium"),
        )


# CLI entry point
if __name__ == "__main__":
    import asyncio
    import argparse

    parser = argparse.ArgumentParser(description="Forensics Agent CLI")
    parser.add_argument("--config", default="configs/agent_config.yaml")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--incident-type", required=True)
    parser.add_argument("--evidence", nargs="+", required=True)
    parser.add_argument("--description", default="")
    parser.add_argument("--priority", default="medium")
    args = parser.parse_args()

    agent = ForensicsAgent.from_config(args.config)
    result = asyncio.run(
        agent.investigate(
            case_id=args.case_id,
            incident_type=args.incident_type,
            evidence_paths=args.evidence,
            description=args.description,
            priority=args.priority,
        )
    )

    import json
    print(json.dumps(result, indent=2))
