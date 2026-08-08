"""
CyberAuditFlow — IAM Custom Actions
All functions decorated with @action are Admyral activity nodes.
DETERMINISTIC: No LLM calls. No randomness. All exception decisions made in Python.
"""

import hashlib
import json
import os
from datetime import date, datetime, timezone
from typing import Annotated

import pandas as pd
from admyral.action import action, ArgumentMetadata
from admyral.typings import JsonValue


# ─────────────────────────────────────────────────────────────────────────────
# STEP 1 — Load and merge HR + IAM data
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Load IAM Data",
    display_namespace="CyberAuditFlow",
    requirements=["pandas"],
)
def load_iam_data(
    employees_path: Annotated[str, ArgumentMetadata(display_name="Employees CSV Path", description="Path to employees.csv")],
    users_path: Annotated[str, ArgumentMetadata(display_name="Users CSV Path", description="Path to users.csv")],
) -> dict[str, JsonValue]:
    """
    Load and merge the HR employee register with the IAM user export.
    Returns a serializable dict containing the merged rows and metadata.
    Service accounts (no employee_id) are excluded from IAM-001 population.
    """
    employees = pd.read_csv(employees_path)
    users = pd.read_csv(users_path)

    # Exclude service accounts from IAM-001 population
    iam_users = users[users["employee_id"].notna() & (users["employee_id"] != "")]

    merged = iam_users.merge(employees, on="employee_id", how="left")

    # Normalize boolean columns (CSV may store as string "true"/"false")
    for col in ["enabled", "is_privileged", "has_remote_access", "has_sensitive_access"]:
        if col in merged.columns:
            merged[col] = merged[col].map(
                lambda v: str(v).lower() == "true" if pd.notna(v) else False
            )

    return {
        "rows": merged.to_dict(orient="records"),
        "row_count": len(merged),
        "employees_path": employees_path,
        "users_path": users_path,
    }


# ─────────────────────────────────────────────────────────────────────────────
# STEP 2 — Detect exceptions (DETERMINISTIC — no LLM)
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Detect Terminated Users with Active Accounts (IAM-001)",
    display_namespace="CyberAuditFlow",
    requirements=["pandas"],
)
def detect_terminated_users(
    merged_data: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Merged IAM Data", description="Output of load_iam_data")],
    run_date: Annotated[str, ArgumentMetadata(display_name="Run Date (YYYY-MM-DD)", description="ISO date string; defaults to today if empty")] = "",
) -> dict[str, JsonValue]:
    """
    IAM-001: Find users whose employment_status is Terminated AND account is enabled.
    Exception determination is 100% deterministic — no LLM, no scoring at this stage.
    Returns the raw exception list and population metadata.
    """
    rows = merged_data["rows"]
    ref_date = date.fromisoformat(run_date) if run_date else date.today()

    df = pd.DataFrame(rows)
    population = df  # all rows with a linked employee
    population_count = len(population)

    # ── DETERMINISTIC EXCEPTION LOGIC ──────────────────────────────────────
    exceptions_df = df[
        (df["status"] == "Terminated") &
        (df["enabled"] == True)  # noqa: E712
    ].copy()
    # ── END EXCEPTION LOGIC — do not modify above without bumping rule_version ─

    # Compute days_since_termination for each exception
    def days_since(term_date_str):
        try:
            td = date.fromisoformat(str(term_date_str))
            return max(0, (ref_date - td).days)
        except (ValueError, TypeError):
            return 0

    exceptions_df["days_since_termination"] = exceptions_df["termination_date"].apply(days_since)

    # Build raw exception list (no risk scoring yet)
    raw_exceptions = []
    for i, row in enumerate(exceptions_df.to_dict(orient="records"), start=1):
        raw_exceptions.append({
            "exception_id": f"EX-IAM-001-{i:03d}",
            "user_id": row.get("user_id"),
            "username": row.get("username"),
            "employee_id": row.get("employee_id"),
            "employee_name": row.get("name"),
            "termination_date": str(row.get("termination_date", "")),
            "days_since_termination": int(row.get("days_since_termination", 0)),
            "account_enabled": bool(row.get("enabled", False)),
            "is_privileged": bool(row.get("is_privileged", False)),
            "has_remote_access": bool(row.get("has_remote_access", False)),
            "has_sensitive_access": bool(row.get("has_sensitive_access", False)),
            "department": row.get("department", ""),
            "manager": row.get("manager", ""),
        })

    return {
        "control_id": "IAM-001",
        "population_count": population_count,
        "exception_count": len(raw_exceptions),
        "exceptions": raw_exceptions,
        "run_date": str(ref_date),
        "evidence_source": f"{merged_data['employees_path']} + {merged_data['users_path']}",
    }


# ─────────────────────────────────────────────────────────────────────────────
# STEP 3 — Score risk (DETERMINISTIC — additive model from risk_scoring.yaml)
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Score IAM-001 Exceptions",
    display_namespace="CyberAuditFlow",
    requirements=["pandas"],
)
def score_iam_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result", description="Output of detect_terminated_users")],
    run_timestamp: Annotated[str | None, ArgumentMetadata(display_name="Run Timestamp", description="ISO 8601 UTC timestamp; auto-computed if omitted")] = None,
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version", description="Semver string for this control rule")] = "1.0.0",
) -> dict[str, JsonValue]:
    """
    Apply the additive risk scoring model to each detected exception.
    Scoring is 100% deterministic — weights come from config/risk_scoring.yaml logic.
    Produces the complete control result JSON.
    """
    # Auto-compute timestamp if not provided (YAML workflows can't call datetime.now())
    if run_timestamp is None:
        run_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _risk_score(ex: dict) -> tuple[int, str, list[str]]:
        score = 0
        factors = []

        # Privilege
        if ex.get("is_privileged"):
            score += 3
            factors.append("privileged_account")
        else:
            score += 1

        # Termination ageing
        days = ex.get("days_since_termination", 0)
        if days <= 1:
            score += 1
            factors.append("termination_ageing_0-1_days")
        elif days <= 7:
            score += 2
            factors.append("termination_ageing_2-7_days")
        else:
            score += 3
            factors.append("termination_ageing_>7_days")

        # Remote access
        if ex.get("has_remote_access"):
            score += 2
            factors.append("remote_access")

        # Sensitive access
        if ex.get("has_sensitive_access"):
            score += 2
            factors.append("sensitive_access")

        # Rating band
        if score <= 2:
            rating = "LOW"
        elif score <= 4:
            rating = "MEDIUM"
        elif score <= 6:
            rating = "HIGH"
        else:
            rating = "CRITICAL"

        return score, rating, factors

    exceptions = detection_result["exceptions"]
    scored_exceptions = []
    ratings = []

    for ex in exceptions:
        score, rating, factors = _risk_score(ex)
        ex["risk_score"] = score
        ex["risk_rating"] = rating
        ex["risk_factors"] = factors
        scored_exceptions.append(ex)
        ratings.append(rating)

    # Overall control risk rating = highest individual exception rating
    rating_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    overall_rating = max(ratings, key=lambda r: rating_order.get(r, 0)) if ratings else "PASSED"

    population_count = detection_result["population_count"]
    exception_count = detection_result["exception_count"]
    exception_rate = round(exception_count / population_count * 100, 2) if population_count > 0 else 0.0
    evidence_source = detection_result["evidence_source"]

    # Build evidence hash (covers key facts of the run — immutable audit anchor)
    canonical = (
        f"IAM-001|{run_timestamp}|{evidence_source}"
        f"|{rule_version}|{population_count}|{exception_count}"
    )
    evidence_hash = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return {
        "control_id": "IAM-001",
        "control_name": "Terminated user accounts are disabled",
        "run_id": f"{detection_result['run_date']}-IAM-001-001",
        "run_timestamp": run_timestamp,
        "status": "PASSED" if exception_count == 0 else "FAILED",
        "population_count": population_count,
        "exception_count": exception_count,
        "exception_rate": exception_rate,
        "risk_rating": overall_rating,
        "evidence_source": evidence_source,
        "evidence_hash": evidence_hash,
        "rule_version": rule_version,
        "exceptions": scored_exceptions,
        "review_status": "PENDING_AUDITOR_REVIEW",
    }


# ─────────────────────────────────────────────────────────────────────────────
# STEP 4 — Persist control result to file (and later: PostgreSQL)
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Save Control Result",
    display_namespace="CyberAuditFlow",
    requirements=["pandas"],
)
def save_control_result(
    control_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Scored Control Result", description="Output of score_iam_exceptions")],
    output_dir: Annotated[str, ArgumentMetadata(display_name="Output Directory", description="Directory to write the result JSON file")] = "data/output",
) -> dict[str, JsonValue]:
    """
    Write the control result JSON to data/output/<run_id>.json.
    File is written once and never overwritten (run_id is unique per run).
    Returns the file path and a summary for downstream actions.
    """
    os.makedirs(output_dir, exist_ok=True)
    run_id = control_result["run_id"]
    output_path = os.path.join(output_dir, f"{run_id}.json")

    if os.path.exists(output_path):
        # Idempotent — don't overwrite an existing result
        return {
            "saved": False,
            "output_path": output_path,
            "reason": "File already exists (idempotent run)",
            "control_id": control_result["control_id"],
            "exception_count": control_result["exception_count"],
        }

    with open(output_path, "w", encoding="utf-8") as f:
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
