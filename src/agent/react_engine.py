"""
ReAct (Reasoning + Acting) Engine for the Forensics Agent.
Implements the Thought → Action → Observation reasoning loop
with self-reflection, backtracking, and confidence-based termination.
"""

import re
import time
import logging
from enum import Enum
from typing import Optional
from dataclasses import dataclass, field
from pydantic import BaseModel

logger = logging.getLogger(__name__)


class StepType(str, Enum):
    THOUGHT = "thought"
    ACTION = "action"
    OBSERVATION = "observation"
    CONCLUSION = "conclusion"
    REFLECTION = "reflection"


@dataclass
class ReActStep:
    """A single step in the ReAct reasoning chain."""
    step_type: StepType
    content: str
    timestamp: float = field(default_factory=time.time)
    tool_name: Optional[str] = None
    tool_params: Optional[dict] = None
    confidence: float = 0.0
    iteration: int = 0


@dataclass
class ReActTrace:
    """Complete trace of a ReAct reasoning session."""
    steps: list[ReActStep] = field(default_factory=list)
    total_iterations: int = 0
    final_conclusion: Optional[str] = None
    final_confidence: float = 0.0
    terminated_reason: str = ""
    elapsed_seconds: float = 0.0

    def get_history_text(self) -> str:
        """Format the trace as text for context injection."""
        lines = []
        for step in self.steps:
            tag = step.step_type.value.upper()
            lines.append(f"[{tag}] {step.content}")
            if step.tool_name:
                lines.append(f"  Tool: {step.tool_name}")
        return "\n".join(lines)

    def get_last_n_steps(self, n: int = 5) -> str:
        """Get the last N steps as formatted text."""
        recent = self.steps[-n:]
        lines = []
        for step in recent:
            tag = step.step_type.value.upper()
            lines.append(f"[{tag}] {step.content}")
        return "\n".join(lines)


class ToolCall(BaseModel):
    """Parsed tool call from model output."""
    tool_name: str
    parameters: dict


class ReActEngine:
    """
    ReAct reasoning engine that drives the forensic investigation loop.
    
    The engine manages the Thought → Action → Observation cycle,
    with support for self-reflection, backtracking, and confidence-based
    termination.
    """

    def __init__(
        self,
        max_iterations: int = 15,
        max_retries: int = 3,
        thought_budget: int = 5,
        confidence_threshold: float = 0.85,
        enable_self_reflection: bool = True,
        enable_backtracking: bool = True,
    ):
        self.max_iterations = max_iterations
        self.max_retries = max_retries
        self.thought_budget = thought_budget
        self.confidence_threshold = confidence_threshold
        self.enable_self_reflection = enable_self_reflection
        self.enable_backtracking = enable_backtracking
        self.trace = ReActTrace()
        self._consecutive_thoughts = 0

    def parse_model_output(self, output: str) -> list[ReActStep]:
        """
        Parse raw model output into structured ReAct steps.
        Handles [THOUGHT], [ACTION], [CONCLUSION], and [TOOL_CALL] blocks.
        """
        steps = []

        # Parse thoughts
        thought_matches = re.findall(
            r"\[THOUGHT\]\s*(.*?)(?=\[(?:ACTION|OBSERVATION|CONCLUSION|THOUGHT)\]|\[TOOL_CALL\]|$)",
            output,
            re.DOTALL,
        )
        for thought in thought_matches:
            steps.append(ReActStep(
                step_type=StepType.THOUGHT,
                content=thought.strip(),
                iteration=self.trace.total_iterations,
            ))

        # Parse tool calls
        tool_call_matches = re.findall(
            r"\[TOOL_CALL\]\s*(.*?)\[/TOOL_CALL\]",
            output,
            re.DOTALL,
        )
        for tc_block in tool_call_matches:
            tool_call = self._parse_tool_call_block(tc_block)
            if tool_call:
                steps.append(ReActStep(
                    step_type=StepType.ACTION,
                    content=f"Calling {tool_call.tool_name} with {tool_call.parameters}",
                    tool_name=tool_call.tool_name,
                    tool_params=tool_call.parameters,
                    iteration=self.trace.total_iterations,
                ))

        # Parse actions (non-tool-call format)
        action_matches = re.findall(
            r"\[ACTION\]\s*(.*?)(?=\[(?:THOUGHT|OBSERVATION|CONCLUSION)\]|\[TOOL_CALL\]|$)",
            output,
            re.DOTALL,
        )
        for action in action_matches:
            if not tool_call_matches:  # Don't duplicate if tool call already parsed
                steps.append(ReActStep(
                    step_type=StepType.ACTION,
                    content=action.strip(),
                    iteration=self.trace.total_iterations,
                ))

        # Parse conclusions
        conclusion_matches = re.findall(
            r"\[CONCLUSION\]\s*(.*?)\[/CONCLUSION\]",
            output,
            re.DOTALL,
        )
        for conclusion in conclusion_matches:
            confidence = self._extract_confidence(conclusion)
            steps.append(ReActStep(
                step_type=StepType.CONCLUSION,
                content=conclusion.strip(),
                confidence=confidence,
                iteration=self.trace.total_iterations,
            ))

        return steps

    def _parse_tool_call_block(self, block: str) -> Optional[ToolCall]:
        """Parse a [TOOL_CALL] block into a ToolCall object."""
        try:
            tool_match = re.search(r"tool:\s*(\S+)", block)
            if not tool_match:
                return None

            tool_name = tool_match.group(1)
            params = {}

            # Parse YAML-like parameters
            param_section = block[block.find("parameters:"):]
            param_lines = param_section.strip().split("\n")[1:]  # Skip 'parameters:' line

            for line in param_lines:
                line = line.strip()
                if ":" in line and not line.startswith("#"):
                    key, _, value = line.partition(":")
                    key = key.strip()
                    value = value.strip().strip('"').strip("'")
                    if value.lower() == "true":
                        value = True
                    elif value.lower() == "false":
                        value = False
                    elif value.startswith("[") and value.endswith("]"):
                        value = [v.strip().strip('"').strip("'") for v in value[1:-1].split(",")]
                    params[key] = value

            return ToolCall(tool_name=tool_name, parameters=params)

        except Exception as e:
            logger.warning(f"Failed to parse tool call block: {e}")
            return None

    def _extract_confidence(self, conclusion: str) -> float:
        """Extract confidence level from conclusion text."""
        conclusion_upper = conclusion.upper()
        if "HIGH" in conclusion_upper:
            return 0.9
        elif "MEDIUM" in conclusion_upper:
            return 0.7
        elif "LOW" in conclusion_upper:
            return 0.5
        return 0.6

    def should_continue(self) -> bool:
        """Determine if the reasoning loop should continue."""
        if self.trace.total_iterations >= self.max_iterations:
            self.trace.terminated_reason = "max_iterations_reached"
            return False

        # Check if we have a high-confidence conclusion
        for step in reversed(self.trace.steps):
            if step.step_type == StepType.CONCLUSION:
                if step.confidence >= self.confidence_threshold:
                    self.trace.terminated_reason = "confidence_threshold_met"
                    self.trace.final_conclusion = step.content
                    self.trace.final_confidence = step.confidence
                    return False

        # Check thought budget (prevent infinite thinking without action)
        if self._consecutive_thoughts >= self.thought_budget:
            logger.warning("Thought budget exceeded, forcing action")
            return True  # Continue but the agent should be prompted to act

        return True

    def add_step(self, step: ReActStep):
        """Add a step to the trace and update internal state."""
        self.trace.steps.append(step)

        if step.step_type == StepType.THOUGHT:
            self._consecutive_thoughts += 1
        else:
            self._consecutive_thoughts = 0

        if step.step_type == StepType.CONCLUSION:
            self.trace.final_conclusion = step.content
            self.trace.final_confidence = step.confidence

    def add_observation(self, tool_name: str, result: str):
        """Add a tool observation to the trace."""
        step = ReActStep(
            step_type=StepType.OBSERVATION,
            content=result,
            tool_name=tool_name,
            iteration=self.trace.total_iterations,
        )
        self.add_step(step)

    def increment_iteration(self):
        """Increment the iteration counter."""
        self.trace.total_iterations += 1

    def get_pending_tool_calls(self) -> list[ReActStep]:
        """Get all action steps that haven't been observed yet."""
        actions = [s for s in self.trace.steps if s.step_type == StepType.ACTION and s.tool_name]
        observations = {s.tool_name for s in self.trace.steps if s.step_type == StepType.OBSERVATION}
        # Simplified: return actions whose tools haven't been observed in the last iteration
        return [a for a in actions if a.iteration == self.trace.total_iterations]

    def generate_reflection_prompt(self) -> str:
        """Generate a self-reflection prompt based on current investigation state."""
        recent_steps = self.trace.get_last_n_steps(10)
        return f"""[REFLECTION]
Review your investigation progress so far:

{recent_steps}

Self-Assessment:
1. What evidence have you gathered?
2. What hypotheses have you confirmed or rejected?
3. Are there gaps in your analysis?
4. What should you investigate next?
5. How confident are you in your current conclusions?

Continue with your next [THOUGHT]:
"""

    def generate_backtrack_prompt(self, reason: str) -> str:
        """Generate a backtracking prompt when a line of investigation fails."""
        return f"""[REFLECTION]
The current line of investigation has reached a dead end: {reason}

Review the investigation trace and identify alternative approaches:
{self.trace.get_last_n_steps(5)}

Consider:
1. What assumptions may have been incorrect?
2. What other evidence sources should we examine?
3. Are there alternative attack vectors to consider?

Backtrack and try a different approach with your next [THOUGHT]:
"""

    def reset(self):
        """Reset the engine for a new investigation."""
        self.trace = ReActTrace()
        self._consecutive_thoughts = 0
