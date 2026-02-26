"""
Windows Registry Parser — forensic analysis of registry hives for
persistence mechanisms, user activity, installed software, and USB history.
"""

import logging
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)

# Well-known persistence registry locations
PERSISTENCE_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
    r"SYSTEM\CurrentControlSet\Services",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"SOFTWARE\Microsoft\Active Setup\Installed Components",
]

USER_ACTIVITY_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
    r"NTUSER\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
]

USB_KEYS = [
    r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
    r"SYSTEM\CurrentControlSet\Enum\USB",
    r"SOFTWARE\Microsoft\Windows Portable Devices\Devices",
    r"SYSTEM\MountedDevices",
]


class RegistryParser(BaseTool):
    name = "registry_parser"
    description = "Parses Windows registry hives for persistence, user activity, USB devices"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "hive_path": {"type": "string", "required": True},
                "analysis_type": {
                    "type": "string", "required": True,
                    "enum": ["persistence", "user_activity", "installed_software", "network", "usb_devices", "full"],
                },
                "key_path": {"type": "string", "required": False, "description": "Specific key to examine"},
            }
        }

    def execute(self, hive_path: str, analysis_type: str = "full", key_path: Optional[str] = None, **kwargs) -> dict:
        self.clear_artifacts()
        logger.info(f"Parsing registry hive: {hive_path} (type: {analysis_type})")

        findings = []

        if analysis_type in ("full", "persistence"):
            findings.extend(self._check_persistence(hive_path))

        if analysis_type in ("full", "user_activity"):
            findings.extend(self._analyze_user_activity(hive_path))

        if analysis_type in ("full", "usb_devices"):
            findings.extend(self._enumerate_usb_devices(hive_path))

        if analysis_type in ("full", "installed_software"):
            findings.extend(self._list_installed_software(hive_path))

        if analysis_type in ("full", "network"):
            findings.extend(self._analyze_network_config(hive_path))

        summary = f"Registry analysis of {hive_path}: {len(findings)} findings, {len(self._artifacts)} artifacts"
        return self._format_result(findings=findings, summary=summary)

    def _check_persistence(self, hive_path: str) -> list[dict]:
        """Check well-known persistence locations."""
        findings = []
        for key in PERSISTENCE_KEYS:
            # Production: use python-registry to read actual hive
            self.add_artifact(ForensicArtifact(
                artifact_type="persistence_check", source=hive_path,
                data={"key": key}, severity="high",
                mitre_technique="T1547.001",  # Boot or Logon Autostart
            ))
        return [{"type": "persistence", "keys_checked": len(PERSISTENCE_KEYS)}]

    def _analyze_user_activity(self, hive_path: str) -> list[dict]:
        findings = []
        for key in USER_ACTIVITY_KEYS:
            self.add_artifact(ForensicArtifact(
                artifact_type="user_activity", source=hive_path,
                data={"key": key}, severity="medium",
            ))
        return [{"type": "user_activity", "keys_checked": len(USER_ACTIVITY_KEYS)}]

    def _enumerate_usb_devices(self, hive_path: str) -> list[dict]:
        self.add_artifact(ForensicArtifact(
            artifact_type="usb_devices", source=hive_path,
            data={"keys": USB_KEYS}, severity="medium",
            mitre_technique="T1052",  # Exfiltration Over Physical Medium
        ))
        return [{"type": "usb_devices", "keys_checked": len(USB_KEYS)}]

    def _list_installed_software(self, hive_path: str) -> list[dict]:
        return [{"type": "installed_software", "status": "scaffold"}]

    def _analyze_network_config(self, hive_path: str) -> list[dict]:
        return [{"type": "network_config", "status": "scaffold"}]
