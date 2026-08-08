"""
CyberAuditFlow — FastAPI service
Wraps the four IAM-001 action functions as HTTP endpoints so n8n can
orchestrate them via HTTP Request nodes.
"""

import sys
import os

# Ensure project root is on the path (needed when running inside Docker at /app)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Any, Optional

from actions.iam_actions import (
    load_iam_data,
    detect_terminated_users,
    score_iam_exceptions,
    save_control_result,
)

app = FastAPI(
    title="CyberAuditFlow API",
    version="1.0.0",
    description="Deterministic IAM/vulnerability control execution engine",
)


# ─────────────────────────────────────────────────────────────────────────────
# Request schemas
# ─────────────────────────────────────────────────────────────────────────────

class LoadIAMDataRequest(BaseModel):
    employees_path: str = "data/input/employees.csv"
    users_path: str = "data/input/users.csv"


class DetectTerminatedUsersRequest(BaseModel):
    merged_data: dict[str, Any]
    run_date: str = ""


class ScoreIAMExceptionsRequest(BaseModel):
    detection_result: dict[str, Any]
    run_timestamp: Optional[str] = None
    rule_version: str = "1.0.0"


class SaveControlResultRequest(BaseModel):
    control_result: dict[str, Any]
    output_dir: str = "data/output"


# ─────────────────────────────────────────────────────────────────────────────
# Endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberAuditFlow API"}


@app.post("/load-iam-data")
def api_load_iam_data(req: LoadIAMDataRequest):
    """STEP 1 — Load and merge HR + IAM data."""
    try:
        return load_iam_data(
            employees_path=req.employees_path,
            users_path=req.users_path,
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/detect-terminated-users")
def api_detect_terminated_users(req: DetectTerminatedUsersRequest):
    """STEP 2 — Detect terminated employees with active accounts (IAM-001)."""
    try:
        return detect_terminated_users(
            merged_data=req.merged_data,
            run_date=req.run_date,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-iam-exceptions")
def api_score_iam_exceptions(req: ScoreIAMExceptionsRequest):
    """STEP 3 — Apply additive risk scoring to each detected exception."""
    try:
        return score_iam_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp,
            rule_version=req.rule_version,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/save-control-result")
def api_save_control_result(req: SaveControlResultRequest):
    """STEP 4 — Persist control result JSON to data/output/<run_id>.json."""
    try:
        return save_control_result(
            control_result=req.control_result,
            output_dir=req.output_dir,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
