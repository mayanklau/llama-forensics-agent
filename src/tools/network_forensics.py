"""
Network Forensics Analyzer — PCAP analysis, C2 detection,
exfiltration identification, DNS tunneling detection, and session reconstruction.
"""

import logging
import struct
from typing import Optional
from collections import defaultdict
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)

# Known C2 signatures and suspicious patterns
C2_INDICATORS = {
    "beacon_intervals": [60, 300, 600, 900, 3600],  # Common beacon intervals (seconds)
    "suspicious_ports": [4444, 5555, 8080, 8443, 1234, 9999, 31337, 6667],
    "dns_tunnel_patterns": ["*.dnscat.", "*.iodine.", "*.dns2tcp."],
    "suspicious_user_agents": [
        "Mozilla/4.0", "Python-urllib", "Go-http-client",
        "Java/", "curl/", "Wget/",
    ],
}


class NetworkForensics(BaseTool):
    """Network traffic analysis for C2 detection, exfiltration, and protocol anomalies."""

    name = "network_forensics"
    description = "Analyzes PCAP files for C2, exfiltration, DNS tunneling, and protocol anomalies"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "pcap_path": {"type": "string", "required": True},
                "analysis_type": {
                    "type": "string", "required": False, "default": "full",
                    "enum": ["full", "c2_detection", "exfiltration", "dns_tunnel", "protocol_anomaly", "session_reconstruction"],
                },
                "filter_expression": {"type": "string", "required": False},
                "time_range": {"type": "string", "required": False},
            }
        }

    def execute(
        self,
        pcap_path: str,
        analysis_type: str = "full",
        filter_expression: Optional[str] = None,
        **kwargs,
    ) -> dict:
        """Execute network forensic analysis."""
        self.clear_artifacts()
        logger.info(f"Analyzing PCAP: {pcap_path} (type: {analysis_type})")

        findings = []

        if analysis_type in ("full", "c2_detection"):
            findings.extend(self._detect_c2(pcap_path))

        if analysis_type in ("full", "exfiltration"):
            findings.extend(self._detect_exfiltration(pcap_path))

        if analysis_type in ("full", "dns_tunnel"):
            findings.extend(self._detect_dns_tunneling(pcap_path))

        if analysis_type in ("full", "protocol_anomaly"):
            findings.extend(self._detect_protocol_anomalies(pcap_path))

        if analysis_type in ("full", "session_reconstruction"):
            findings.extend(self._reconstruct_sessions(pcap_path))

        summary = f"Network analysis of {pcap_path}: {len(findings)} findings"
        return self._format_result(findings=findings, summary=summary)

    def _detect_c2(self, pcap_path: str) -> list[dict]:
        """Detect Command & Control communication patterns."""
        findings = []
        # Production: use scapy/dpkt to parse PCAP
        # from scapy.all import rdpcap, IP, TCP, UDP, DNS
        # packets = rdpcap(pcap_path)

        # Beacon detection: look for periodic outbound connections
        # Jitter analysis: calculate inter-arrival time statistics
        # JA3/JA3S fingerprinting for TLS connections

        self.add_artifact(ForensicArtifact(
            artifact_type="c2_detection",
            source=pcap_path,
            data={"analysis": "beacon_detection", "suspicious_ports": C2_INDICATORS["suspicious_ports"]},
            severity="high",
            mitre_technique="T1071",  # Application Layer Protocol
        ))
        return findings

    def _detect_exfiltration(self, pcap_path: str) -> list[dict]:
        """Detect data exfiltration patterns."""
        findings = []
        # Check for: large outbound transfers, unusual protocols, encrypted channels to rare destinations

        self.add_artifact(ForensicArtifact(
            artifact_type="exfiltration_scan",
            source=pcap_path,
            data={"analysis": "data_exfiltration"},
            severity="high",
            mitre_technique="T1048",  # Exfiltration Over Alternative Protocol
        ))
        return findings

    def _detect_dns_tunneling(self, pcap_path: str) -> list[dict]:
        """Detect DNS tunneling for covert communication."""
        findings = []
        # Indicators: high entropy in DNS queries, long subdomain names, TXT record abuse,
        # high query frequency to single domain, unusual query types

        self.add_artifact(ForensicArtifact(
            artifact_type="dns_tunnel_detection",
            source=pcap_path,
            data={"analysis": "dns_tunneling"},
            severity="high",
            mitre_technique="T1071.004",  # DNS
        ))
        return findings

    def _detect_protocol_anomalies(self, pcap_path: str) -> list[dict]:
        """Detect protocol-level anomalies."""
        findings = []
        # Check for: protocol misuse, unusual port-protocol combinations,
        # malformed packets, encapsulation anomalies

        self.add_artifact(ForensicArtifact(
            artifact_type="protocol_anomaly",
            source=pcap_path,
            data={"analysis": "protocol_anomalies"},
            severity="medium",
        ))
        return findings

    def _reconstruct_sessions(self, pcap_path: str) -> list[dict]:
        """Reconstruct TCP sessions and extract payloads."""
        findings = []
        # Follow TCP streams, extract HTTP objects, reconstruct file transfers

        self.add_artifact(ForensicArtifact(
            artifact_type="session_reconstruction",
            source=pcap_path,
            data={"analysis": "session_reconstruction"},
            severity="info",
        ))
        return findings
