"""
Tool Router — dispatches forensic tool calls to their implementations.
Manages tool registration, parameter validation, timeout handling,
and result formatting.
"""

import time
import asyncio
import logging
from typing import Any, Optional
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)


@dataclass
class ToolResult:
    """Result from a forensic tool execution."""
    tool_name: str
    status: str  # success, error, timeout
    results: Any
    execution_time: float
    artifacts_produced: list[str] = field(default_factory=list)
    error_message: Optional[str] = None

    def to_observation_text(self) -> str:
        """Format result as observation text for the ReAct loop."""
        if self.status == "success":
            return (
                f"Tool '{self.tool_name}' executed successfully "
                f"({self.execution_time:.2f}s).\n"
                f"Results:\n{self.results}"
            )
        elif self.status == "timeout":
            return (
                f"Tool '{self.tool_name}' timed out after {self.execution_time:.2f}s. "
                f"Consider narrowing the analysis scope."
            )
        else:
            return (
                f"Tool '{self.tool_name}' failed: {self.error_message}\n"
                f"Partial results: {self.results}"
            )


class ToolRouter:
    """
    Routes tool calls to forensic tool implementations.
    Handles tool registration, parameter validation, execution,
    timeout management, and result formatting.
    """

    def __init__(
        self,
        timeout_seconds: int = 300,
        max_concurrent: int = 4,
    ):
        self.timeout_seconds = timeout_seconds
        self.max_concurrent = max_concurrent
        self._tools: dict[str, Any] = {}
        self._executor = ThreadPoolExecutor(max_workers=max_concurrent)
        self._execution_history: list[ToolResult] = []

    def register_tool(self, name: str, tool_instance: Any):
        """Register a forensic tool with the router."""
        if not hasattr(tool_instance, "execute"):
            raise ValueError(f"Tool '{name}' must have an 'execute' method")
        self._tools[name] = tool_instance
        logger.info(f"Registered tool: {name}")

    def register_all_tools(self):
        """Register all built-in forensic tools."""
        from src.tools.disk_analyzer import DiskAnalyzer
        from src.tools.memory_analyzer import MemoryAnalyzer
        from src.tools.network_forensics import NetworkForensics
        from src.tools.malware_triage import MalwareTriage
        from src.tools.timeline_builder import TimelineBuilder
        from src.tools.registry_parser import RegistryParser
        from src.tools.log_analyzer import LogAnalyzer
        from src.tools.evidence_collector import EvidenceCollector
        from src.tools.ioc_extractor import IOCExtractor
        from src.tools.yara_scanner import YaraScanner
        from src.tools.hash_analyzer import HashAnalyzer
        from src.tools.browser_forensics import BrowserForensics

        tool_classes = {
            "disk_analyzer": DiskAnalyzer,
            "memory_analyzer": MemoryAnalyzer,
            "network_forensics": NetworkForensics,
            "malware_triage": MalwareTriage,
            "timeline_builder": TimelineBuilder,
            "registry_parser": RegistryParser,
            "log_analyzer": LogAnalyzer,
            "evidence_collector": EvidenceCollector,
            "ioc_extractor": IOCExtractor,
            "yara_scanner": YaraScanner,
            "hash_analyzer": HashAnalyzer,
            "browser_forensics": BrowserForensics,
        }

        for name, cls in tool_classes.items():
            self.register_tool(name, cls())

    def get_available_tools(self) -> list[str]:
        """Return list of registered tool names."""
        return list(self._tools.keys())

    def get_tool_schema(self, tool_name: str) -> Optional[dict]:
        """Get the parameter schema for a tool."""
        tool = self._tools.get(tool_name)
        if tool and hasattr(tool, "get_schema"):
            return tool.get_schema()
        return None

    def execute_tool(self, tool_name: str, parameters: dict) -> ToolResult:
        """
        Execute a forensic tool synchronously with timeout handling.
        """
        if tool_name not in self._tools:
            return ToolResult(
                tool_name=tool_name,
                status="error",
                results=None,
                execution_time=0.0,
                error_message=f"Unknown tool: {tool_name}. Available tools: {self.get_available_tools()}",
            )

        tool = self._tools[tool_name]
        start_time = time.time()

        try:
            # Validate parameters if tool supports it
            if hasattr(tool, "validate_params"):
                validation_result = tool.validate_params(parameters)
                if not validation_result.get("valid", True):
                    return ToolResult(
                        tool_name=tool_name,
                        status="error",
                        results=None,
                        execution_time=time.time() - start_time,
                        error_message=f"Invalid parameters: {validation_result.get('errors', [])}",
                    )

            # Execute with timeout
            future = self._executor.submit(tool.execute, **parameters)
            result = future.result(timeout=self.timeout_seconds)

            execution_time = time.time() - start_time
            tool_result = ToolResult(
                tool_name=tool_name,
                status="success",
                results=result,
                execution_time=execution_time,
                artifacts_produced=result.get("artifacts", []) if isinstance(result, dict) else [],
            )

        except TimeoutError:
            execution_time = time.time() - start_time
            tool_result = ToolResult(
                tool_name=tool_name,
                status="timeout",
                results=None,
                execution_time=execution_time,
                error_message=f"Tool execution timed out after {self.timeout_seconds}s",
            )

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Tool '{tool_name}' execution failed: {e}", exc_info=True)
            tool_result = ToolResult(
                tool_name=tool_name,
                status="error",
                results=None,
                execution_time=execution_time,
                error_message=str(e),
            )

        self._execution_history.append(tool_result)
        return tool_result

    async def execute_tool_async(self, tool_name: str, parameters: dict) -> ToolResult:
        """Execute a forensic tool asynchronously."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, self.execute_tool, tool_name, parameters
        )

    async def execute_parallel(
        self, tool_calls: list[tuple[str, dict]]
    ) -> list[ToolResult]:
        """Execute multiple tool calls in parallel."""
        tasks = [
            self.execute_tool_async(name, params) for name, params in tool_calls
        ]
        return await asyncio.gather(*tasks)

    def get_execution_history(self) -> list[ToolResult]:
        """Return the execution history."""
        return self._execution_history

    def get_execution_stats(self) -> dict:
        """Get execution statistics."""
        if not self._execution_history:
            return {"total_calls": 0}

        total = len(self._execution_history)
        successful = sum(1 for r in self._execution_history if r.status == "success")
        avg_time = sum(r.execution_time for r in self._execution_history) / total

        return {
            "total_calls": total,
            "successful": successful,
            "failed": total - successful,
            "success_rate": successful / total,
            "avg_execution_time": avg_time,
            "total_execution_time": sum(r.execution_time for r in self._execution_history),
        }
