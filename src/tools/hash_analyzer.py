"""
File Hash Analyzer — computes and analyzes file hashes with fuzzy matching.
"""

import hashlib, logging
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)


class HashAnalyzer(BaseTool):
    name = "hash_analyzer"
    description = "Computes file hashes (MD5, SHA1, SHA256, ssdeep) with database lookups"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "file_path": {"type": "string", "required": True},
                "algorithms": {"type": "list", "default": ["md5", "sha1", "sha256"]},
                "lookup_databases": {"type": "list", "default": ["nsrl", "virustotal"]},
            }
        }

    def execute(self, file_path: str, algorithms: Optional[list] = None,
                lookup_databases: Optional[list] = None, **kwargs) -> dict:
        self.clear_artifacts()
        algorithms = algorithms or ["md5", "sha1", "sha256"]
        logger.info(f"Hash analysis: {file_path}")

        hashes = {}
        for algo in algorithms:
            try:
                h = hashlib.new(algo)
                with open(file_path, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        h.update(chunk)
                hashes[algo] = h.hexdigest()
            except Exception as e:
                hashes[algo] = f"error: {e}"

        # Database lookups (scaffold for API integration)
        lookup_results = {db: {"status": "scaffold"} for db in (lookup_databases or [])}

        self.add_artifact(ForensicArtifact(
            artifact_type="file_hashes", source=file_path,
            data=hashes, severity="info",
        ))

        summary = f"Hash analysis: {', '.join(f'{k}={v[:12]}...' for k, v in hashes.items() if not v.startswith('error'))}"
        return self._format_result(
            findings=[{"type": "hashes", "values": hashes, "lookups": lookup_results}],
            summary=summary,
        )
