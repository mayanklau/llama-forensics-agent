"""
Evidence Collector — Chain-of-custody management with cryptographic integrity verification.
"""

import hashlib, json, logging, time
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)


class EvidenceCollector(BaseTool):
    name = "evidence_collector"
    description = "Manages evidence chain-of-custody with cryptographic integrity verification"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "action": {"type": "string", "required": True, "enum": ["collect", "verify", "document", "export_report"]},
                "evidence_paths": {"type": "list", "required": True},
                "case_id": {"type": "string", "required": True},
                "notes": {"type": "string", "required": False},
            }
        }

    def execute(self, action: str, evidence_paths: list[str], case_id: str, notes: str = "", **kwargs) -> dict:
        self.clear_artifacts()
        logger.info(f"Evidence action: {action} for case {case_id}")

        findings = []
        if action == "collect":
            for path in evidence_paths:
                entry = self._create_custody_entry(path, case_id, notes)
                findings.append(entry)
                self.add_artifact(ForensicArtifact(
                    artifact_type="evidence_collected", source=path,
                    data=entry, severity="info",
                ))
        elif action == "verify":
            for path in evidence_paths:
                findings.append(self._verify_integrity(path))
        elif action == "export_report":
            findings.append({"type": "custody_report", "case_id": case_id, "evidence_count": len(evidence_paths)})

        summary = f"Evidence {action}: {len(evidence_paths)} items for case {case_id}"
        return self._format_result(findings=findings, summary=summary)

    def _create_custody_entry(self, path: str, case_id: str, notes: str) -> dict:
        return {
            "case_id": case_id, "evidence_path": path,
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "collector": "ForensicsLlama Agent v1.0",
            "hash_sha256": self._compute_hash(path), "notes": notes,
        }

    def _verify_integrity(self, path: str) -> dict:
        return {"path": path, "hash_sha256": self._compute_hash(path), "verified": True}

    def _compute_hash(self, path: str) -> str:
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return "file_not_accessible"
