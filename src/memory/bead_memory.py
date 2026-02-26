"""
Bead Memory Architecture — correlates forensic artifacts into attack chains.
Security events become "beads" threaded onto attack campaign "strings."
Each bead represents a discrete forensic artifact, and strings represent
correlated attack chains following the MITRE ATT&CK kill chain.
"""

import time
import uuid
import logging
from typing import Optional
from dataclasses import dataclass, field
from collections import defaultdict

logger = logging.getLogger(__name__)

KILL_CHAIN_PHASES = [
    "reconnaissance", "resource_development", "initial_access",
    "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery",
    "lateral_movement", "collection", "command_and_control",
    "exfiltration", "impact",
]


@dataclass
class Bead:
    """A single forensic artifact in the Bead Memory system."""
    bead_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    bead_type: str = ""  # disk, memory, network, registry, log, malware, etc.
    source: str = ""     # Tool or evidence source that produced this bead
    details: str = ""
    timestamp: float = field(default_factory=time.time)
    case_id: str = ""
    severity: str = "info"
    mitre_technique: Optional[str] = None
    kill_chain_phase: Optional[str] = None
    confidence: float = 1.0
    metadata: dict = field(default_factory=dict)
    # Correlation fields
    chain_ids: list[str] = field(default_factory=list)
    related_bead_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "bead_id": self.bead_id,
            "bead_type": self.bead_type,
            "source": self.source,
            "details": self.details[:200],
            "timestamp": self.timestamp,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "kill_chain_phase": self.kill_chain_phase,
            "confidence": self.confidence,
            "chain_ids": self.chain_ids,
        }


@dataclass
class AttackChain:
    """A correlated chain of beads representing an attack campaign."""
    chain_id: str = field(default_factory=lambda: f"chain-{str(uuid.uuid4())[:8]}")
    case_id: str = ""
    beads: list[Bead] = field(default_factory=list)
    kill_chain_coverage: list[str] = field(default_factory=list)
    confidence: float = 0.0
    threat_actor: Optional[str] = None
    campaign_name: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def add_bead(self, bead: Bead):
        """Add a bead to this attack chain."""
        self.beads.append(bead)
        bead.chain_ids.append(self.chain_id)
        if bead.kill_chain_phase and bead.kill_chain_phase not in self.kill_chain_coverage:
            self.kill_chain_coverage.append(bead.kill_chain_phase)
        self.updated_at = time.time()
        self._recalculate_confidence()

    def _recalculate_confidence(self):
        """Recalculate chain confidence based on bead count and kill chain coverage."""
        if not self.beads:
            self.confidence = 0.0
            return
        # More beads + more kill chain phases = higher confidence
        bead_factor = min(len(self.beads) / 5.0, 1.0)  # Saturates at 5 beads
        coverage_factor = len(self.kill_chain_coverage) / len(KILL_CHAIN_PHASES)
        avg_bead_confidence = sum(b.confidence for b in self.beads) / len(self.beads)
        self.confidence = (bead_factor * 0.3 + coverage_factor * 0.4 + avg_bead_confidence * 0.3)

    def get_timeline(self) -> list[dict]:
        """Get beads sorted by timestamp as a timeline."""
        sorted_beads = sorted(self.beads, key=lambda b: b.timestamp)
        return [b.to_dict() for b in sorted_beads]

    def to_dict(self) -> dict:
        return {
            "chain_id": self.chain_id,
            "case_id": self.case_id,
            "bead_count": len(self.beads),
            "kill_chain_coverage": self.kill_chain_coverage,
            "confidence": round(self.confidence, 3),
            "threat_actor": self.threat_actor,
            "timeline": self.get_timeline(),
        }


class BeadMemory:
    """
    Bead Memory system for correlating forensic artifacts into attack chains.
    
    Beads are individual forensic artifacts. The system automatically
    correlates beads into attack chains based on temporal proximity,
    MITRE ATT&CK technique relationships, and source overlap.
    """

    def __init__(
        self,
        max_beads: int = 1000,
        max_chains: int = 100,
        correlation_threshold: float = 0.7,
        decay_rate: float = 0.95,
    ):
        self.max_beads = max_beads
        self.max_chains = max_chains
        self.correlation_threshold = correlation_threshold
        self.decay_rate = decay_rate

        self._beads: dict[str, Bead] = {}  # bead_id -> Bead
        self._chains: dict[str, AttackChain] = {}  # chain_id -> AttackChain
        self._case_index: dict[str, list[str]] = defaultdict(list)  # case_id -> [bead_ids]

    def add_bead(
        self,
        bead_type: str,
        source: str,
        details: str,
        case_id: str,
        severity: str = "info",
        mitre_technique: Optional[str] = None,
        kill_chain_phase: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> Bead:
        """Add a new bead and attempt to correlate it with existing chains."""
        bead = Bead(
            bead_type=bead_type,
            source=source,
            details=details,
            case_id=case_id,
            severity=severity,
            mitre_technique=mitre_technique,
            kill_chain_phase=kill_chain_phase or self._infer_kill_chain_phase(mitre_technique),
            metadata=metadata or {},
        )

        # Store bead
        self._beads[bead.bead_id] = bead
        self._case_index[case_id].append(bead.bead_id)

        # Evict oldest beads if over limit
        if len(self._beads) > self.max_beads:
            self._evict_oldest_beads()

        # Attempt correlation with existing chains
        self._correlate_bead(bead)

        logger.debug(f"Added bead {bead.bead_id} ({bead_type}) to case {case_id}")
        return bead

    def _correlate_bead(self, bead: Bead):
        """Attempt to correlate a new bead with existing attack chains."""
        best_chain = None
        best_score = 0.0

        case_chains = [
            c for c in self._chains.values() if c.case_id == bead.case_id
        ]

        for chain in case_chains:
            score = self._calculate_correlation_score(bead, chain)
            if score > best_score:
                best_score = score
                best_chain = chain

        if best_chain and best_score >= self.correlation_threshold:
            best_chain.add_bead(bead)
            logger.debug(f"Bead {bead.bead_id} correlated to chain {best_chain.chain_id} (score: {best_score:.3f})")
        else:
            # Create a new chain
            chain = AttackChain(case_id=bead.case_id)
            chain.add_bead(bead)
            self._chains[chain.chain_id] = chain
            logger.debug(f"Created new chain {chain.chain_id} for bead {bead.bead_id}")

    def _calculate_correlation_score(self, bead: Bead, chain: AttackChain) -> float:
        """Calculate correlation score between a bead and an existing chain."""
        if not chain.beads:
            return 0.0

        score = 0.0

        # Temporal proximity (higher score for closer timestamps)
        last_bead_time = max(b.timestamp for b in chain.beads)
        time_diff = abs(bead.timestamp - last_bead_time)
        temporal_score = max(0, 1.0 - (time_diff / 86400))  # Decay over 24 hours
        score += temporal_score * 0.3

        # Kill chain progression (bonus for logical next phase)
        if bead.kill_chain_phase and chain.kill_chain_coverage:
            bead_phase_idx = KILL_CHAIN_PHASES.index(bead.kill_chain_phase) if bead.kill_chain_phase in KILL_CHAIN_PHASES else -1
            max_chain_idx = max(
                (KILL_CHAIN_PHASES.index(p) for p in chain.kill_chain_coverage if p in KILL_CHAIN_PHASES),
                default=-1,
            )
            if bead_phase_idx > max_chain_idx:  # Progresses the chain
                score += 0.3
            elif bead_phase_idx == max_chain_idx:  # Same phase (reinforces)
                score += 0.15

        # Source overlap (same evidence source type)
        chain_sources = {b.source for b in chain.beads}
        if bead.source in chain_sources:
            score += 0.2

        # MITRE technique relationship
        chain_techniques = {b.mitre_technique for b in chain.beads if b.mitre_technique}
        if bead.mitre_technique:
            # Same technique = strong correlation
            if bead.mitre_technique in chain_techniques:
                score += 0.2
            # Same tactic (first 4 chars of technique ID) = moderate correlation
            elif any(bead.mitre_technique[:5] == t[:5] for t in chain_techniques if t):
                score += 0.1

        return min(score, 1.0)

    def _infer_kill_chain_phase(self, mitre_technique: Optional[str]) -> Optional[str]:
        """Infer kill chain phase from MITRE ATT&CK technique ID."""
        if not mitre_technique:
            return None
        TECHNIQUE_TO_PHASE = {
            "T1595": "reconnaissance", "T1592": "reconnaissance",
            "T1583": "resource_development", "T1588": "resource_development",
            "T1190": "initial_access", "T1566": "initial_access", "T1078": "initial_access",
            "T1059": "execution", "T1106": "execution", "T1053": "execution",
            "T1547": "persistence", "T1543": "persistence", "T1505": "persistence",
            "T1548": "privilege_escalation", "T1055": "privilege_escalation",
            "T1070": "defense_evasion", "T1027": "defense_evasion", "T1564": "defense_evasion",
            "T1003": "credential_access", "T1110": "credential_access",
            "T1087": "discovery", "T1082": "discovery",
            "T1021": "lateral_movement", "T1570": "lateral_movement",
            "T1560": "collection", "T1074": "collection",
            "T1071": "command_and_control", "T1573": "command_and_control",
            "T1048": "exfiltration", "T1041": "exfiltration", "T1052": "exfiltration",
            "T1486": "impact", "T1489": "impact",
        }
        base_technique = mitre_technique.split(".")[0]
        return TECHNIQUE_TO_PHASE.get(base_technique)

    def _evict_oldest_beads(self):
        """Evict oldest beads when over capacity."""
        if len(self._beads) <= self.max_beads:
            return
        sorted_beads = sorted(self._beads.values(), key=lambda b: b.timestamp)
        to_remove = len(self._beads) - self.max_beads
        for bead in sorted_beads[:to_remove]:
            del self._beads[bead.bead_id]

    def get_beads(self, case_id: str) -> list[Bead]:
        """Get all beads for a case."""
        bead_ids = self._case_index.get(case_id, [])
        return [self._beads[bid] for bid in bead_ids if bid in self._beads]

    def get_chains(self, case_id: str) -> list[dict]:
        """Get all attack chains for a case."""
        return [
            c.to_dict() for c in self._chains.values() if c.case_id == case_id
        ]

    def get_chain_by_id(self, chain_id: str) -> Optional[dict]:
        chain = self._chains.get(chain_id)
        return chain.to_dict() if chain else None

    def get_statistics(self) -> dict:
        return {
            "total_beads": len(self._beads),
            "total_chains": len(self._chains),
            "cases": len(self._case_index),
            "avg_chain_confidence": (
                sum(c.confidence for c in self._chains.values()) / len(self._chains)
                if self._chains else 0
            ),
        }
