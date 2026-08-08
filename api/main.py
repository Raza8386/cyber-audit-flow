"""
CyberAuditFlow — FastAPI service
Wraps the four IAM-001 action functions as HTTP endpoints so n8n can
orchestrate them, plus a /draft-finding endpoint that calls Claude
post-detection to produce an auditor-ready finding narrative.

AGENTS.md constraint: AI is ONLY called after exception detection and scoring
are fully complete. Claude never determines exception status or risk scores.
"""

import sys
import os
import math

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Any, Optional

from actions.iam_actions import (
    load_iam_data,
    detect_terminated_users,
    score_iam_exceptions,
    save_control_result,
    detect_dormant_accounts,
    score_iam002_exceptions,
    detect_privileged_without_mfa,
    score_iam003_exceptions,
)
from actions.vuln_actions import (
    detect_vuln_sla_breaches,
    score_vuln001_exceptions,
    save_vuln_result,
)
from actions.asset_actions import (
    detect_missing_controls,
    score_ast001_exceptions,
    save_asset_result,
)

app = FastAPI(
    title="CyberAuditFlow API",
    version="1.1.0",
    description="Deterministic IAM/vulnerability control execution engine with AI finding drafts",
)

from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# NaN sanitiser
# ─────────────────────────────────────────────────────────────────────────────

def clean_nans(obj: Any) -> Any:
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    if isinstance(obj, dict):
        return {k: clean_nans(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_nans(v) for v in obj]
    return obj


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


# ── IAM-002 ──────────────────────────────────────────────────────────────────
class DetectDormantRequest(BaseModel):
    users_path: str = "data/input/users.csv"
    run_date: str = ""
    dormancy_threshold_days: int = 90

class ScoreIAM002Request(BaseModel):
    detection_result: dict[str, Any]
    run_timestamp: Optional[str] = None
    rule_version: str = "1.0.0"

# ── IAM-003 ──────────────────────────────────────────────────────────────────
class DetectPrivilegedNoMFARequest(BaseModel):
    users_path: str = "data/input/users.csv"
    mfa_path: str = "data/input/mfa_status.csv"

class ScoreIAM003Request(BaseModel):
    detection_result: dict[str, Any]
    run_timestamp: Optional[str] = None
    rule_version: str = "1.0.0"

# ── VUL-001 ──────────────────────────────────────────────────────────────────
class DetectVulnRequest(BaseModel):
    vuln_path: str = "data/input/vulnerabilities.csv"
    run_date: str = ""
    sla_critical_days: int = 7
    sla_high_days: int = 30

class ScoreVUL001Request(BaseModel):
    detection_result: dict[str, Any]
    run_timestamp: Optional[str] = None
    rule_version: str = "1.0.0"

class SaveVulnResultRequest(BaseModel):
    control_result: dict[str, Any]
    output_dir: str = "data/output"

# ── AST-001 ──────────────────────────────────────────────────────────────────
class DetectMissingControlsRequest(BaseModel):
    assets_path: str = "data/input/assets.csv"

class ScoreAST001Request(BaseModel):
    detection_result: dict[str, Any]
    run_timestamp: Optional[str] = None
    rule_version: str = "1.0.0"

class SaveAssetResultRequest(BaseModel):
    control_result: dict[str, Any]
    output_dir: str = "data/output"

class DraftFindingRequest(BaseModel):
    control_result: dict[str, Any]   # full scored result including exceptions list


# ─────────────────────────────────────────────────────────────────────────────
# Endpoints — deterministic pipeline
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberAuditFlow API", "version": "1.1.0"}


@app.post("/load-iam-data")
def api_load_iam_data(req: LoadIAMDataRequest):
    try:
        return clean_nans(load_iam_data(
            employees_path=req.employees_path,
            users_path=req.users_path,
        ))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/detect-terminated-users")
def api_detect_terminated_users(req: DetectTerminatedUsersRequest):
    try:
        return clean_nans(detect_terminated_users(
            merged_data=req.merged_data,
            run_date=req.run_date,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-iam-exceptions")
def api_score_iam_exceptions(req: ScoreIAMExceptionsRequest):
    try:
        return clean_nans(score_iam_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp,
            rule_version=req.rule_version,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/save-control-result")
def api_save_control_result(req: SaveControlResultRequest):
    try:
        return clean_nans(save_control_result(
            control_result=req.control_result,
            output_dir=req.output_dir,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# IAM-002 endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/detect-dormant-accounts")
def api_detect_dormant(req: DetectDormantRequest):
    try:
        return clean_nans(detect_dormant_accounts(
            users_path=req.users_path,
            run_date=req.run_date,
            dormancy_threshold_days=req.dormancy_threshold_days,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-iam002-exceptions")
def api_score_iam002(req: ScoreIAM002Request):
    try:
        return clean_nans(score_iam002_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp or "",
            rule_version=req.rule_version,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# IAM-003 endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/detect-privileged-no-mfa")
def api_detect_privileged_no_mfa(req: DetectPrivilegedNoMFARequest):
    try:
        return clean_nans(detect_privileged_without_mfa(
            users_path=req.users_path,
            mfa_path=req.mfa_path,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-iam003-exceptions")
def api_score_iam003(req: ScoreIAM003Request):
    try:
        return clean_nans(score_iam003_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp or "",
            rule_version=req.rule_version,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# VUL-001 endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/detect-vuln-breaches")
def api_detect_vuln(req: DetectVulnRequest):
    try:
        return clean_nans(detect_vuln_sla_breaches(
            vuln_path=req.vuln_path,
            run_date=req.run_date,
            sla_critical_days=req.sla_critical_days,
            sla_high_days=req.sla_high_days,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-vul001-exceptions")
def api_score_vul001(req: ScoreVUL001Request):
    try:
        return clean_nans(score_vuln001_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp or "",
            rule_version=req.rule_version,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/save-vuln-result")
def api_save_vuln_result(req: SaveVulnResultRequest):
    try:
        return clean_nans(save_vuln_result(
            control_result=req.control_result,
            output_dir=req.output_dir,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# AST-001 endpoints
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/detect-missing-controls")
def api_detect_missing(req: DetectMissingControlsRequest):
    try:
        return clean_nans(detect_missing_controls(assets_path=req.assets_path))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/score-ast001-exceptions")
def api_score_ast001(req: ScoreAST001Request):
    try:
        return clean_nans(score_ast001_exceptions(
            detection_result=req.detection_result,
            run_timestamp=req.run_timestamp or "",
            rule_version=req.rule_version,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/save-asset-result")
def api_save_asset_result(req: SaveAssetResultRequest):
    try:
        return clean_nans(save_asset_result(
            control_result=req.control_result,
            output_dir=req.output_dir,
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# Endpoint — AI finding draft (post-detection only)
#
# AGENTS.md compliance:
#   • Called ONLY after exceptions are fully detected and scored
#   • Claude receives the final result as read-only input
#   • Claude NEVER sets exception_count, risk_score, risk_rating, or status
#   • Output is a draft narrative for auditor review — not an automated action
# ─────────────────────────────────────────────────────────────────────────────

@app.post("/draft-finding")
def api_draft_finding(req: DraftFindingRequest):
    """STEP 5 — Draft an auditor-ready finding narrative using Claude (post-detection only)."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        raise HTTPException(status_code=500, detail="ANTHROPIC_API_KEY environment variable is not set")

    try:
        import anthropic
    except ImportError:
        raise HTTPException(status_code=500, detail="anthropic package not installed")

    cr = req.control_result

    # Build a concise exception summary (cap at 10 to keep prompt size reasonable)
    lines = []
    for ex in cr.get("exceptions", [])[:10]:
        lines.append(
            f"  • {ex.get('employee_name', '?')} ({ex.get('username', '?')}): "
            f"{ex.get('days_since_termination', 0)}d since termination, "
            f"risk={ex.get('risk_rating', '?')}, "
            f"privileged={ex.get('is_privileged', False)}, "
            f"remote={ex.get('has_remote_access', False)}"
        )
    exception_summary = "\n".join(lines) if lines else "  None"

    prompt = f"""You are a cybersecurity auditor assistant. Draft a professional audit finding from the control result below.

IMPORTANT CONSTRAINTS:
- Do NOT change exception_count, risk scores, risk_rating, or status — those are final
- Do NOT close findings, accept risk, or set remediation dates without auditor approval
- Your output is a DRAFT for human auditor review only

--- CONTROL RESULT ---
Control:        {cr.get('control_id')} — {cr.get('control_name')}
Run ID:         {cr.get('run_id')}
Status:         {cr.get('status')}
Population:     {cr.get('population_count')} accounts
Exceptions:     {cr.get('exception_count')} ({cr.get('exception_rate')}%)
Risk Rating:    {cr.get('risk_rating')}
Evidence Hash:  {cr.get('evidence_hash')}

Exception Detail:
{exception_summary}
--- END ---

Write the finding using exactly these sections (keep under 350 words):

**Finding Title**
**Executive Summary** (2–3 sentences, non-technical language for leadership)
**Observation** (what was found and the control that failed)
**Root Cause Analysis** (likely causes inferred from the data)
**Recommended Remediation** (specific steps with suggested timelines)
**Management Action Required** (Immediate / 30-day / 90-day — choose one)"""

    client = anthropic.Anthropic(api_key=api_key)
    message = client.messages.create(
        model="claude-haiku-4-5-20251001",
        max_tokens=1024,
        messages=[{"role": "user", "content": prompt}],
    )

    finding_text = message.content[0].text

    return {
        "control_id": cr.get("control_id"),
        "run_id": cr.get("run_id"),
        "risk_rating": cr.get("risk_rating"),
        "exception_count": cr.get("exception_count"),
        "finding_draft": finding_text,
        "model_used": "claude-haiku-4-5-20251001",
        "evidence_hash": cr.get("evidence_hash"),
        "review_status": "AI_DRAFT_PENDING_AUDITOR_REVIEW",
    }
