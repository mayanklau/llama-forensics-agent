"""
Forensics Agent API Server — FastAPI endpoint for submitting investigations,
checking status, and retrieving results. Integrates with the ForensicsAgent
and provides health/readiness endpoints for K8s.
"""

import asyncio
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from enum import Enum
from typing import Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# ─── Models ─────────────────────────────────────────────────────

class InvestigationStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class InvestigationRequest(BaseModel):
    incident_type: str = Field(..., description="Type: ransomware, data_breach, malware_infection, insider_threat, apt_intrusion, web_compromise")
    description: str = Field(..., description="Incident description")
    evidence_paths: list[str] = Field(default_factory=list, description="Paths to evidence files")
    priority: str = Field(default="medium", description="Priority: low, medium, high, critical")
    case_id: Optional[str] = Field(default=None, description="Custom case ID (auto-generated if omitted)")


class InvestigationResponse(BaseModel):
    case_id: str
    status: InvestigationStatus
    message: str


class InvestigationResult(BaseModel):
    case_id: str
    status: InvestigationStatus
    incident_type: str
    findings: Optional[str] = None
    iocs: list[str] = []
    mitre_techniques: list[str] = []
    attack_chains: list[dict] = []
    confidence: float = 0.0
    elapsed_seconds: float = 0.0
    error: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    active_investigations: int
    uptime_seconds: float


# ─── State ──────────────────────────────────────────────────────

_investigations: dict[str, InvestigationResult] = {}
_agent = None
_start_time = time.time()


# ─── Lifecycle ──────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _agent
    config_path = os.getenv("AGENT_CONFIG", "configs/agent_config.yaml")
    logger.info(f"Loading forensics agent from {config_path}")

    try:
        from src.agent.forensics_agent import ForensicsAgent
        _agent = ForensicsAgent.from_config(config_path)
        logger.info("Forensics agent loaded successfully")
    except Exception as e:
        logger.error(f"Failed to load agent: {e}")
        logger.info("Running in degraded mode — agent not available")

    yield

    logger.info("Shutting down forensics agent")
    _agent = None


# ─── App ────────────────────────────────────────────────────────

app = FastAPI(
    title="Llama Forensics Agent API",
    description="Agentic SOC Cyber Forensics Investigation Platform",
    version="1.0.0",
    lifespan=lifespan,
)


# ─── Endpoints ──────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse)
async def health():
    active = sum(1 for r in _investigations.values() if r.status == InvestigationStatus.RUNNING)
    return HealthResponse(
        status="healthy",
        model_loaded=_agent is not None,
        active_investigations=active,
        uptime_seconds=round(time.time() - _start_time, 1),
    )


@app.get("/ready")
async def ready():
    if _agent is None:
        raise HTTPException(status_code=503, detail="Agent not loaded")
    return {"status": "ready"}


@app.post("/investigate", response_model=InvestigationResponse)
async def submit_investigation(
    request: InvestigationRequest,
    background_tasks: BackgroundTasks,
):
    if _agent is None:
        raise HTTPException(status_code=503, detail="Agent not loaded")

    case_id = request.case_id or f"CASE-{uuid.uuid4().hex[:8].upper()}"

    if case_id in _investigations:
        raise HTTPException(status_code=409, detail=f"Case {case_id} already exists")

    _investigations[case_id] = InvestigationResult(
        case_id=case_id,
        status=InvestigationStatus.QUEUED,
        incident_type=request.incident_type,
    )

    background_tasks.add_task(
        _run_investigation, case_id, request
    )

    return InvestigationResponse(
        case_id=case_id,
        status=InvestigationStatus.QUEUED,
        message="Investigation queued",
    )


@app.get("/investigate/{case_id}", response_model=InvestigationResult)
async def get_investigation(case_id: str):
    if case_id not in _investigations:
        raise HTTPException(status_code=404, detail="Case not found")
    return _investigations[case_id]


@app.get("/investigations", response_model=list[InvestigationResult])
async def list_investigations(
    status: Optional[InvestigationStatus] = None,
    limit: int = 50,
):
    results = list(_investigations.values())
    if status:
        results = [r for r in results if r.status == status]
    return sorted(results, key=lambda r: r.case_id, reverse=True)[:limit]


# ─── Background Tasks ──────────────────────────────────────────

async def _run_investigation(case_id: str, request: InvestigationRequest):
    """Execute investigation in background."""
    _investigations[case_id].status = InvestigationStatus.RUNNING
    start = time.time()

    try:
        result = await _agent.investigate(
            case_id=case_id,
            incident_type=request.incident_type,
            evidence_paths=request.evidence_paths,
            description=request.description,
        )

        elapsed = time.time() - start
        _investigations[case_id] = InvestigationResult(
            case_id=case_id,
            status=InvestigationStatus.COMPLETED,
            incident_type=request.incident_type,
            findings=result.get("findings", ""),
            iocs=result.get("iocs", []),
            mitre_techniques=result.get("mitre_techniques", []),
            attack_chains=result.get("attack_chains", []),
            confidence=result.get("confidence", 0.0),
            elapsed_seconds=round(elapsed, 2),
        )
        logger.info(f"Case {case_id} completed in {elapsed:.1f}s")

    except Exception as e:
        elapsed = time.time() - start
        logger.error(f"Case {case_id} failed: {e}")
        _investigations[case_id] = InvestigationResult(
            case_id=case_id,
            status=InvestigationStatus.FAILED,
            incident_type=request.incident_type,
            error=str(e),
            elapsed_seconds=round(elapsed, 2),
        )
