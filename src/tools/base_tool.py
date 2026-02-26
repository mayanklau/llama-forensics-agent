"""
Base tool interface for all forensic tools.
Provides a standard interface for tool registration, parameter validation,
execution, and result formatting.
"""

import time
import hashlib
import logging
from abc import ABC, abstractmethod
from typing import Any, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class ForensicArtifact:
    """A forensic artifact discovered by a tool."""
    artifact_type: str
    source: str
    timestamp: Optional[str] = None
    data: dict = field(default_factory=dict)
    hash_value: Optional[str] = None
    severity: str = "info"  # critical, high, medium, low, info
    mitre_technique: Optional[str] = None
    confidence: float = 1.0

    def compute_hash(self) -> str:
        """Compute a content hash for deduplication."""
        content = f"{self.artifact_type}:{self.source}:{str(self.data)}"
        self.hash_value = hashlib.sha256(content.encode()).hexdigest()[:16]
        return self.hash_value


class BaseTool(ABC):
    """Abstract base class for all forensic tools."""

    name: str = "base_tool"
    description: str = "Base forensic tool"
    version: str = "1.0.0"

    def __init__(self):
        self._artifacts: list[ForensicArtifact] = []
        self._execution_count = 0

    @abstractmethod
    def execute(self, **kwargs) -> dict:
        """Execute the tool with the given parameters. Must be implemented by subclasses."""
        pass

    @abstractmethod
    def get_schema(self) -> dict:
        """Return the parameter schema for this tool."""
        pass

    def validate_params(self, params: dict) -> dict:
        """Validate parameters against the schema. Returns {'valid': bool, 'errors': [...]}."""
        schema = self.get_schema()
        errors = []
        for param_name, param_spec in schema.get("parameters", {}).items():
            if param_spec.get("required", False) and param_name not in params:
                errors.append(f"Missing required parameter: {param_name}")
            if param_name in params and "enum" in param_spec:
                if params[param_name] not in param_spec["enum"]:
                    errors.append(
                        f"Invalid value for {param_name}: {params[param_name]}. "
                        f"Must be one of: {param_spec['enum']}"
                    )
        return {"valid": len(errors) == 0, "errors": errors}

    def add_artifact(self, artifact: ForensicArtifact):
        """Register a discovered forensic artifact."""
        artifact.compute_hash()
        self._artifacts.append(artifact)

    def get_artifacts(self) -> list[ForensicArtifact]:
        """Return all discovered artifacts."""
        return self._artifacts

    def clear_artifacts(self):
        """Clear artifacts from previous execution."""
        self._artifacts = []

    def _format_result(
        self,
        findings: list[dict],
        summary: str,
        artifacts: Optional[list[ForensicArtifact]] = None,
        metadata: Optional[dict] = None,
    ) -> dict:
        """Standard result formatting."""
        return {
            "tool": self.name,
            "status": "success",
            "summary": summary,
            "findings": findings,
            "artifact_count": len(artifacts or self._artifacts),
            "artifacts": [
                {
                    "type": a.artifact_type,
                    "source": a.source,
                    "severity": a.severity,
                    "timestamp": a.timestamp,
                    "mitre": a.mitre_technique,
                    "data": a.data,
                }
                for a in (artifacts or self._artifacts)
            ],
            "metadata": metadata or {},
        }
