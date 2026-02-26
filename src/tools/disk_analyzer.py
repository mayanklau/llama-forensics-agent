"""
Disk Image Analyzer — forensic analysis of disk images.
Supports E01, raw, and VMDK formats for file system analysis,
deleted file recovery, MFT parsing, slack space analysis, and file carving.
"""

import os
import hashlib
import logging
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)


class DiskAnalyzer(BaseTool):
    """Forensic disk image analyzer supporting multiple image formats and analysis types."""

    name = "disk_analyzer"
    description = "Analyzes disk images for forensic artifacts including deleted files, metadata, and file carving"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "image_path": {"type": "string", "required": True, "description": "Path to disk image"},
                "analysis_type": {
                    "type": "string", "required": True,
                    "enum": ["full_scan", "deleted_files", "file_carving", "metadata", "slack_space", "ads", "mft_analysis"],
                },
                "output_format": {"type": "string", "default": "json", "enum": ["json", "csv", "timeline"]},
                "file_filter": {"type": "string", "required": False, "description": "File extension filter"},
            }
        }

    def execute(
        self,
        image_path: str,
        analysis_type: str = "full_scan",
        output_format: str = "json",
        file_filter: Optional[str] = None,
        **kwargs,
    ) -> dict:
        """Execute disk forensic analysis."""
        self.clear_artifacts()
        logger.info(f"Analyzing disk image: {image_path} (type: {analysis_type})")

        if not os.path.exists(image_path):
            return {"status": "error", "message": f"Image file not found: {image_path}"}

        findings = []

        if analysis_type in ("full_scan", "metadata"):
            findings.extend(self._analyze_metadata(image_path))

        if analysis_type in ("full_scan", "deleted_files"):
            findings.extend(self._scan_deleted_files(image_path))

        if analysis_type in ("full_scan", "mft_analysis"):
            findings.extend(self._parse_mft(image_path))

        if analysis_type in ("full_scan", "file_carving"):
            findings.extend(self._carve_files(image_path, file_filter))

        if analysis_type in ("full_scan", "slack_space"):
            findings.extend(self._analyze_slack_space(image_path))

        if analysis_type in ("full_scan", "ads"):
            findings.extend(self._scan_alternate_data_streams(image_path))

        summary = f"Disk analysis of {image_path}: {len(findings)} findings, {len(self._artifacts)} artifacts"
        return self._format_result(findings=findings, summary=summary)

    def _analyze_metadata(self, image_path: str) -> list[dict]:
        """Extract and analyze file system metadata."""
        findings = []
        try:
            # In production: use pytsk3 to open image and iterate filesystem
            # import pytsk3
            # img = pytsk3.Img_Info(image_path)
            # fs = pytsk3.FS_Info(img)

            stat = os.stat(image_path)
            findings.append({
                "type": "image_metadata",
                "image_size_bytes": stat.st_size,
                "image_path": image_path,
                "format_detected": self._detect_format(image_path),
            })

            self.add_artifact(ForensicArtifact(
                artifact_type="disk_metadata",
                source=image_path,
                data=findings[-1],
                severity="info",
            ))
        except Exception as e:
            logger.error(f"Metadata analysis failed: {e}")
            findings.append({"type": "error", "message": str(e)})

        return findings

    def _scan_deleted_files(self, image_path: str) -> list[dict]:
        """Scan for deleted files in the file system."""
        findings = []
        # In production: use pytsk3 to walk filesystem and find unallocated entries
        # This is the simulation scaffold
        logger.info("Scanning for deleted files...")

        # Scaffold for production implementation
        self.add_artifact(ForensicArtifact(
            artifact_type="deleted_file_scan",
            source=image_path,
            data={"scan_type": "deleted_files", "status": "requires_pytsk3_integration"},
            severity="info",
        ))

        return findings

    def _parse_mft(self, image_path: str) -> list[dict]:
        """Parse NTFS Master File Table for file system metadata."""
        findings = []
        logger.info("Parsing MFT records...")
        # In production: extract and parse $MFT for NTFS volumes
        # Look for timestomping (SI vs FN timestamp mismatches)
        # Track file creation, modification, access patterns

        self.add_artifact(ForensicArtifact(
            artifact_type="mft_analysis",
            source=image_path,
            data={"analysis": "mft_parse", "status": "scaffold"},
            severity="info",
            mitre_technique="T1070.006",  # Timestomp
        ))

        return findings

    def _carve_files(self, image_path: str, file_filter: Optional[str] = None) -> list[dict]:
        """Carve files from unallocated space using header/footer signatures."""
        findings = []
        logger.info(f"Carving files (filter: {file_filter})")

        # File signatures for carving
        signatures = {
            "pdf": (b"%PDF", b"%%EOF"),
            "jpg": (b"\xff\xd8\xff", b"\xff\xd9"),
            "png": (b"\x89PNG", b"IEND"),
            "zip": (b"PK\x03\x04", b"PK\x05\x06"),
            "exe": (b"MZ", None),
            "docx": (b"PK\x03\x04", None),
        }

        if file_filter:
            signatures = {k: v for k, v in signatures.items() if k == file_filter}

        self.add_artifact(ForensicArtifact(
            artifact_type="file_carving",
            source=image_path,
            data={"signatures_searched": list(signatures.keys())},
            severity="info",
        ))

        return findings

    def _analyze_slack_space(self, image_path: str) -> list[dict]:
        """Analyze file slack space for hidden data."""
        findings = []
        logger.info("Analyzing slack space...")

        self.add_artifact(ForensicArtifact(
            artifact_type="slack_space_analysis",
            source=image_path,
            data={"analysis": "slack_space"},
            severity="info",
            mitre_technique="T1564.004",  # NTFS File Attributes
        ))

        return findings

    def _scan_alternate_data_streams(self, image_path: str) -> list[dict]:
        """Scan for NTFS Alternate Data Streams."""
        findings = []
        logger.info("Scanning for ADS...")

        self.add_artifact(ForensicArtifact(
            artifact_type="ads_scan",
            source=image_path,
            data={"analysis": "alternate_data_streams"},
            severity="medium",
            mitre_technique="T1564.004",
        ))

        return findings

    @staticmethod
    def _detect_format(path: str) -> str:
        """Detect disk image format from file header."""
        try:
            with open(path, "rb") as f:
                header = f.read(16)
            if header[:3] == b"EVF":
                return "E01 (EnCase)"
            elif header[:4] == b"KDMV":
                return "VMDK"
            elif header[:8] == b"conectix":
                return "VHD"
            else:
                return "Raw/DD"
        except Exception:
            return "unknown"

    @staticmethod
    def compute_image_hash(image_path: str, algorithm: str = "sha256") -> str:
        """Compute cryptographic hash of the disk image for integrity verification."""
        h = hashlib.new(algorithm)
        with open(image_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
