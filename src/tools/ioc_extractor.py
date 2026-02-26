"""
IOC Extractor & Enricher — extracts Indicators of Compromise and enriches with threat intelligence.
"""

import re
import logging
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)

# Regex patterns for IOC extraction
IOC_PATTERNS = {
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b",
    "ipv6": r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b",
    "domain": r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
    "url": r"https?://[^\s<>\"']+",
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "md5": r"\b[0-9a-fA-F]{32}\b",
    "sha1": r"\b[0-9a-fA-F]{40}\b",
    "sha256": r"\b[0-9a-fA-F]{64}\b",
    "cve": r"CVE-\d{4}-\d{4,}",
    "registry_key": r"HK(?:LM|CU|CR|U|CC)\\[^\s]+",
    "file_path_win": r"[A-Z]:\\(?:[^\\\s]+\\)*[^\\\s]+",
    "file_path_unix": r"/(?:[^\s/]+/)+[^\s/]+",
}


class IOCExtractor(BaseTool):
    name = "ioc_extractor"
    description = "Extracts and enriches Indicators of Compromise with threat intelligence"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "source": {"type": "string", "required": True, "description": "Text or file path to extract IOCs from"},
                "enrich": {"type": "boolean", "default": True},
                "ti_sources": {"type": "list", "default": ["virustotal", "otx", "abuseipdb"]},
                "defang": {"type": "boolean", "default": False, "description": "Defang IOCs in output"},
            }
        }

    def execute(self, source: str, enrich: bool = True, ti_sources: Optional[list] = None, **kwargs) -> dict:
        self.clear_artifacts()
        logger.info(f"Extracting IOCs from source")

        # Read source text
        text = self._read_source(source)
        iocs = self._extract_iocs(text)

        # Enrich with threat intelligence
        if enrich:
            iocs = self._enrich_iocs(iocs, ti_sources or ["virustotal"])

        for ioc_type, values in iocs.items():
            if values:
                severity = "high" if ioc_type in ("md5", "sha1", "sha256", "cve") else "medium"
                self.add_artifact(ForensicArtifact(
                    artifact_type=f"ioc_{ioc_type}", source="ioc_extraction",
                    data={"type": ioc_type, "count": len(values), "values": values[:10]},
                    severity=severity,
                ))

        total = sum(len(v) for v in iocs.values())
        summary = f"Extracted {total} IOCs across {sum(1 for v in iocs.values() if v)} categories"
        return self._format_result(
            findings=[{"type": "ioc_extraction", "iocs": iocs, "total": total}],
            summary=summary,
        )

    def _read_source(self, source: str) -> str:
        try:
            with open(source) as f:
                return f.read()
        except (FileNotFoundError, IsADirectoryError):
            return source  # Treat as raw text

    def _extract_iocs(self, text: str) -> dict[str, list[str]]:
        iocs = {}
        for ioc_type, pattern in IOC_PATTERNS.items():
            matches = list(set(re.findall(pattern, text)))
            if matches:
                iocs[ioc_type] = matches
        return iocs

    def _enrich_iocs(self, iocs: dict, ti_sources: list) -> dict:
        """Enrich IOCs with threat intelligence (scaffold for API integration)."""
        # Production: integrate with VirusTotal, OTX, AbuseIPDB APIs
        return iocs
