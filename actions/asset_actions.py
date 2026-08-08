"""
CyberAuditFlow — Asset Completeness Custom Actions
DETERMINISTIC: No LLM calls. Exception detection is pure Python/pandas.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Annotated

import pandas as pd
from admyral.action import action, ArgumentMetadata
from admyral.typings import JsonValue


def build_evidence_hash(
    control_id: str,
    run_timestamp: str,
    evidence_source: str,
    rule_version: str,
    population_count: int,
    exception_count: int,
) -> str:
    payload = f"{control_id}|{run_timestamp}|{evidence_source}|{rule_version}|{population_count}|{exception_count}"
    return "sha256:" + hashlib.sha256(payload.encode()).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# AST-001 — Assets missing required security controls
# ─────────────────────────────────────────────────────────────────────────────

# Required controls per asset type
REQUIRED_CONTROLS = {
    "Server":   ["has_agent", "has_av", "has_encryption", "has_edr"],
    "Database": ["has_agent", "has_av", "has_encryption", "has_edr"],
    "Endpoint": ["has_agent", "has_av", "has_encryption"],
    "Network":  ["has_agent", "has_av"],
    "Storage":  ["has_encryption", "has_agent"],
}
DEFAULT_REQUIRED = ["has_agent", "has_av"]


@action(
    display_name="Detect Assets Missing Security Controls",
    display_namespace="CyberAuditFlow",
)
def detect_missing_controls(
    assets_path: Annotated[str, ArgumentMetadata(display_name="Assets CSV Path")] = "data/input/assets.csv",
) -> dict[str, JsonValue]:
    """AST-001: Managed assets missing one or more required security controls."""
    assets = pd.read_csv(assets_path)

    # Population: ALL assets (including unmanaged — those are exceptions too)
    population = assets.copy()

    run_timestamp = datetime.now(timezone.utc).isoformat()
    exceptions = []

    for i, (_, row) in enumerate(population.iterrows()):
        missing = []
        asset_type = str(row.get("asset_type", ""))
        required = REQUIRED_CONTROLS.get(asset_type, DEFAULT_REQUIRED)

        # Unmanaged assets are always exceptions
        if row.get("managed") != True:
            missing.append("unmanaged_asset")
        else:
            for ctrl in required:
                val = row.get(ctrl)
                if val != True and str(val).lower() not in ("true", "1"):
                    missing.append(ctrl)

        if missing:
            exceptions.append({
                "exception_id": f"EX-AST-001-{str(i + 1).zfill(3)}",
                "asset_id": str(row.get("asset_id", "")),
                "asset_name": str(row.get("asset_name", "")) if pd.notna(row.get("asset_name")) else None,
                "asset_type": asset_type,
                "criticality": str(row.get("criticality", "")) if pd.notna(row.get("criticality")) else "Unknown",
                "owner_employee_id": str(row.get("owner_employee_id", "")) if pd.notna(row.get("owner_employee_id")) else None,
                "managed": bool(row.get("managed", False)) if pd.notna(row.get("managed")) else False,
                "missing_controls": missing,
                "missing_count": len(missing),
                "last_scan_date": str(row.get("last_scan_date", "")) if pd.notna(row.get("last_scan_date")) else None,
            })

    return {
        "control_id": "AST-001",
        "control_name": "All managed assets have required security controls",
        "run_timestamp": run_timestamp,
        "population_count": len(population),
        "exceptions_raw": exceptions,
        "evidence_source": "assets.csv",
    }


@action(
    display_name="Score AST-001 Exceptions",
    display_namespace="CyberAuditFlow",
)
def score_ast001_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result")],
    run_timestamp: Annotated[str, ArgumentMetadata(display_name="Run Timestamp")] = "",
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version")] = "1.0.0",
) -> dict[str, JsonValue]:
    """Score asset control gap exceptions."""
    ts = run_timestamp or detection_result.get("run_timestamp", datetime.now(timezone.utc).isoformat())
    run_id = f"{ts[:10]}-AST-001-001"

    raw = detection_result.get("exceptions_raw", [])
    scored = []
    for ex in raw:
        score = 0
        factors = list(ex.get("missing_controls", []))

        # Criticality
        crit = ex.get("criticality", "")
        if crit == "Critical":
            score += 4
        elif crit == "High":
            score += 3
        elif crit == "Medium":
            score += 2
        else:
            score += 1

        # Number of missing controls
        mc = ex.get("missing_count", 0)
        if mc >= 4:
            score += 3; factors.append("4+_controls_missing")
        elif mc >= 2:
            score += 2; factors.append("2-3_controls_missing")
        else:
            score += 1; factors.append("1_control_missing")

        # Unmanaged is serious
        if "unmanaged_asset" in ex.get("missing_controls", []):
            score += 2; factors.append("shadow_asset")

        rating = "LOW" if score <= 2 else "MEDIUM" if score <= 4 else "HIGH" if score <= 7 else "CRITICAL"
        scored.append({**ex, "risk_score": score, "risk_rating": rating, "risk_factors": factors})

    exception_count = len(scored)
    population_count = detection_result.get("population_count", 0)
    exception_rate = round(exception_count / population_count * 100, 2) if population_count else 0
    max_val = max(({"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(e["risk_rating"], 0) for e in scored), default=0)
    overall = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(max_val, "LOW")
    evidence_source = detection_result.get("evidence_source", "assets.csv")
    evidence_hash = build_evidence_hash("AST-001", ts, evidence_source, rule_version, population_count, exception_count)

    return {
        "control_id": "AST-001",
        "control_name": "All managed assets have required security controls",
        "run_id": run_id,
        "run_timestamp": ts,
        "status": "EXCEPTIONS_FOUND" if exception_count > 0 else "PASSED",
        "population_count": population_count,
        "exception_count": exception_count,
        "exception_rate": exception_rate,
        "risk_rating": overall,
        "evidence_source": evidence_source,
        "evidence_hash": evidence_hash,
        "rule_version": rule_version,
        "exceptions": scored,
        "review_status": "PENDING_AUDITOR_REVIEW",
    }


@action(
    display_name="Save AST-001 Control Result",
    display_namespace="CyberAuditFlow",
)
def save_asset_result(
    control_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Control Result")],
    output_dir: Annotated[str, ArgumentMetadata(display_name="Output Directory")] = "data/output",
) -> dict[str, JsonValue]:
    """Persist AST-001 control result JSON to disk."""
    os.makedirs(output_dir, exist_ok=True)
    run_id = control_result.get("run_id", "unknown")
    output_path = os.path.join(output_dir, f"{run_id}.json")
    with open(output_path, "w") as f:
        json.dump(control_result, f, indent=2)
    return {
        "saved": True,
        "output_path": output_path,
        "control_id": control_result["control_id"],
        "run_id": run_id,
        "exception_count": control_result["exception_count"],
        "risk_rating": control_result["risk_rating"],
        "evidence_hash": control_result["evidence_hash"],
    }
