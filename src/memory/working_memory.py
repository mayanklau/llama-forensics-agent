"""
Working Memory — short-term investigation context with TTL-based expiry.
"""

import time
import logging
from typing import Any, Optional
from collections import OrderedDict

logger = logging.getLogger(__name__)


class WorkingMemory:
    """Short-term memory for the current investigation context."""

    def __init__(self, max_entries: int = 50, ttl_seconds: int = 3600):
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._store: OrderedDict[str, dict] = OrderedDict()

    def store(self, key: str, value: Any, metadata: Optional[dict] = None):
        """Store an entry with TTL."""
        if len(self._store) >= self.max_entries:
            self._store.popitem(last=False)  # Remove oldest
        self._store[key] = {
            "value": value,
            "metadata": metadata or {},
            "stored_at": time.time(),
            "expires_at": time.time() + self.ttl_seconds,
        }

    def get(self, key: str) -> Optional[Any]:
        """Retrieve an entry if it hasn't expired."""
        entry = self._store.get(key)
        if entry and time.time() < entry["expires_at"]:
            return entry["value"]
        elif entry:
            del self._store[key]
        return None

    def get_all_active(self) -> dict[str, Any]:
        """Get all non-expired entries."""
        self._cleanup_expired()
        return {k: v["value"] for k, v in self._store.items()}

    def get_context_summary(self, max_items: int = 10) -> str:
        """Get a text summary of working memory for prompt injection."""
        active = self.get_all_active()
        items = list(active.items())[-max_items:]
        lines = [f"Working Memory ({len(active)} entries):"]
        for key, value in items:
            val_str = str(value)[:150]
            lines.append(f"  - {key}: {val_str}")
        return "\n".join(lines)

    def clear(self):
        self._store.clear()

    def _cleanup_expired(self):
        now = time.time()
        expired = [k for k, v in self._store.items() if now >= v["expires_at"]]
        for k in expired:
            del self._store[k]
