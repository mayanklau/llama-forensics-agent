"""
Browser Artifact Analyzer — recovers and analyzes browser history,
cache, cookies, downloads, sessions, and saved credentials.
"""

import logging
from typing import Optional
from src.tools.base_tool import BaseTool, ForensicArtifact

logger = logging.getLogger(__name__)

BROWSER_PATHS = {
    "chrome": {
        "windows": r"Users\{user}\AppData\Local\Google\Chrome\User Data\Default",
        "linux": ".config/google-chrome/Default",
        "macos": "Library/Application Support/Google/Chrome/Default",
        "databases": ["History", "Cookies", "Login Data", "Web Data", "Bookmarks", "Preferences"],
    },
    "firefox": {
        "windows": r"Users\{user}\AppData\Roaming\Mozilla\Firefox\Profiles",
        "linux": ".mozilla/firefox",
        "databases": ["places.sqlite", "cookies.sqlite", "formhistory.sqlite", "logins.json"],
    },
    "edge": {
        "windows": r"Users\{user}\AppData\Local\Microsoft\Edge\User Data\Default",
        "databases": ["History", "Cookies", "Login Data", "Web Data"],
    },
}


class BrowserForensics(BaseTool):
    name = "browser_forensics"
    description = "Recovers browser artifacts including history, cache, cookies, downloads"

    def get_schema(self) -> dict:
        return {
            "parameters": {
                "browser_data_path": {"type": "string", "required": True},
                "browsers": {"type": "list", "default": ["chrome", "firefox", "edge"]},
                "artifact_types": {"type": "list", "default": ["history", "cache", "cookies", "downloads", "sessions"]},
            }
        }

    def execute(self, browser_data_path: str, browsers: Optional[list] = None,
                artifact_types: Optional[list] = None, **kwargs) -> dict:
        self.clear_artifacts()
        browsers = browsers or ["chrome", "firefox", "edge"]
        artifact_types = artifact_types or ["history", "cookies", "downloads"]
        logger.info(f"Browser forensics: {browser_data_path}")

        findings = []
        for browser in browsers:
            for artifact_type in artifact_types:
                result = self._extract_artifact(browser_data_path, browser, artifact_type)
                findings.append(result)
                if result.get("items"):
                    self.add_artifact(ForensicArtifact(
                        artifact_type=f"browser_{artifact_type}", source=f"{browser}/{artifact_type}",
                        data=result, severity="medium",
                    ))

        summary = f"Browser forensics: {len(browsers)} browsers, {len(artifact_types)} artifact types"
        return self._format_result(findings=findings, summary=summary)

    def _extract_artifact(self, path: str, browser: str, artifact_type: str) -> dict:
        """Extract a specific artifact type from a browser profile."""
        # Production: use sqlite3 to query browser databases directly
        # Chrome History: SELECT url, title, visit_count, last_visit_time FROM urls
        # Chrome Downloads: SELECT target_path, total_bytes, start_time FROM downloads
        # Chrome Cookies: SELECT host_key, name, value, creation_utc FROM cookies
        return {
            "browser": browser, "artifact_type": artifact_type,
            "status": "scaffold", "items": [],
            "note": f"Query {browser} {artifact_type} SQLite database at {path}",
        }
