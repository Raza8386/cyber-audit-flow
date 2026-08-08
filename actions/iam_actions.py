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


def build_evidence_hash(
    control_id: str,
    run_timestamp: str,
    evidence_source: str,
    rule_version: str,
    population_count: int,
    exception_count: int,
) -> str:
    """Produce a deterministic SHA-256 evidence hash for a control run."""
    canonical = f"{control_id}|{run_timestamp}|{evidence_source}|{rule_version}|{population_count}|{exception_count}"
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# STEP 1 — Load and merge HR + IAM data
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Load IAM Data",
    display_namespace="CyberAuditFlow"
)
def load_iam_data(
    employees_path: Annotated[str, ArgumentMetadata(display_name="Employees CSV Path")],
    users_path: Annotated[str, ArgumentMetadata(display_name="Users CSV Path")],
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
    display_namespace="CyberAuditFlow"
)
def detect_terminated_users(
    merged_data: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Merged IAM Data")],
    run_date: Annotated[str, ArgumentMetadata(display_name="Run Date (YYYY-MM-DD)")] = "",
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
    display_namespace="CyberAuditFlow"
)
def score_iam_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result")],
    run_timestamp: Annotated[str, ArgumentMetadata(display_name="Run Timestamp (ISO 8601 UTC)")],
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version")] = "1.0.0",
) -> dict[str, JsonValue]:
    """
    Apply the additive risk scoring model to each detected exception.
    Scoring is 100% deterministic — weights come from config/risk_scoring.yaml logic.
    Produces the complete control result JSON.
    """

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
    display_namespace="CyberAuditFlow"
)
def save_control_result(
    control_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Scored Control Result")],
    output_dir: Annotated[str, ArgumentMetadata(display_name="Output Directory")] = "data/output",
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

# ─────────────────────────────────────────────────────────────────────────────
# IAM-002 — Dormant accounts (no login in 90+ days)
# ─────────────────────────────────────────────────────────────────────────────

from typing import Optional  # noqa: E402 (may already be imported above)


@action(
    display_name="Detect Dormant Accounts",
    display_namespace="CyberAuditFlow",
)
def detect_dormant_accounts(
    users_path: Annotated[str, ArgumentMetadata(display_name="Users CSV Path")] = "data/input/users.csv",
    run_date: Annotated[str, ArgumentMetadata(display_name="Run Date (YYYY-MM-DD)")] = "",
    dormancy_threshold_days: Annotated[int, ArgumentMetadata(display_name="Dormancy Threshold (days)")] = 90,
) -> dict[str, JsonValue]:
    """IAM-002: Identify enabled accounts where last_login > threshold days ago."""
    users = pd.read_csv(users_path)
    run_dt = datetime.fromisoformat(run_date) if run_date else datetime.now(timezone.utc).replace(tzinfo=None)

    users["last_login_dt"] = pd.to_datetime(users["last_login"], errors="coerce")
    users["days_since_login"] = (run_dt - users["last_login_dt"]).dt.days

    population = users[
        (users["enabled"] == True) &
        (users["account_type"] != "ServiceAccount")
    ].copy()

    exceptions_df = population[
        (population["days_since_login"] > dormancy_threshold_days) |
        (population["last_login_dt"].isna())
    ].copy()

    run_timestamp = datetime.now(timezone.utc).isoformat()

    exceptions = []
    for i, (_, row) in enumerate(exceptions_df.iterrows()):
        days = row["days_since_login"] if pd.notna(row.get("days_since_login")) else None
        exceptions.append({
            "exception_id": f"EX-IAM-002-{str(i + 1).zfill(3)}",
            "user_id": str(row.get("user_id", "")),
            "username": str(row.get("username", "")),
            "employee_id": str(row.get("employee_id", "")) if pd.notna(row.get("employee_id")) else None,
            "last_login": str(row.get("last_login", "")) if pd.notna(row.get("last_login")) else None,
            "days_since_login": int(days) if days is not None else None,
            "is_privileged": bool(row.get("is_privileged", False)),
            "has_remote_access": bool(row.get("has_remote_access", False)),
            "account_type": str(row.get("account_type", "")),
        })

    return {
        "control_id": "IAM-002",
        "control_name": "Dormant accounts are disabled within SLA",
        "run_timestamp": run_timestamp,
        "population_count": len(population),
        "dormancy_threshold_days": dormancy_threshold_days,
        "exceptions_raw": exceptions,
        "evidence_source": "users.csv",
    }


@action(
    display_name="Score IAM-002 Exceptions",
    display_namespace="CyberAuditFlow",
)
def score_iam002_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result")],
    run_timestamp: Annotated[str, ArgumentMetadata(display_name="Run Timestamp")] = "",
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version")] = "1.0.0",
) -> dict[str, JsonValue]:
    """Score dormant account exceptions and produce final control result."""
    ts = run_timestamp or detection_result.get("run_timestamp", datetime.now(timezone.utc).isoformat())
    run_id = f"{ts[:10]}-IAM-002-001"

    raw = detection_result.get("exceptions_raw", [])
    scored = []
    for ex in raw:
        score = 0
        factors = []
        days = ex.get("days_since_login") or 999

        if ex.get("is_privileged"):
            score += 3; factors.append("privileged_account")
        else:
            score += 1

        if days > 180:
            score += 3; factors.append("dormant_>180_days")
        elif days > 90:
            score += 2; factors.append("dormant_90-180_days")
        else:
            score += 1; factors.append("dormant_<90_days")

        if ex.get("has_remote_access"):
            score += 2; factors.append("remote_access")

        rating = "LOW" if score <= 2 else "MEDIUM" if score <= 4 else "HIGH" if score <= 6 else "CRITICAL"
        scored.append({**ex, "risk_score": score, "risk_rating": rating, "risk_factors": factors})

    exception_count = len(scored)
    population_count = detection_result.get("population_count", 0)
    exception_rate = round(exception_count / population_count * 100, 2) if population_count else 0
    max_val = max(({"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(e["risk_rating"], 0) for e in scored), default=0)
    overall = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(max_val, "LOW")
    evidence_source = detection_result.get("evidence_source", "users.csv")
    evidence_hash = build_evidence_hash("IAM-002", ts, evidence_source, rule_version, population_count, exception_count)

    return {
        "control_id": "IAM-002",
        "control_name": "Dormant accounts are disabled within SLA",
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


# ─────────────────────────────────────────────────────────────────────────────
# IAM-003 — Privileged accounts without MFA enrolled
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Detect Privileged Accounts Without MFA",
    display_namespace="CyberAuditFlow",
)
def detect_privileged_without_mfa(
    users_path: Annotated[str, ArgumentMetadata(display_name="Users CSV Path")] = "data/input/users.csv",
    mfa_path: Annotated[str, ArgumentMetadata(display_name="MFA Status CSV Path")] = "data/input/mfa_status.csv",
) -> dict[str, JsonValue]:
    """IAM-003: Privileged enabled accounts where mfa_enabled = false."""
    users = pd.read_csv(users_path)
    mfa = pd.read_csv(mfa_path)
    merged = users.merge(mfa, on="user_id", how="left")

    population = merged[
        (merged["enabled"] == True) &
        (merged["is_privileged"] == True) &
        (merged["account_type"] != "ServiceAccount")
    ].copy()

    exceptions_df = population[merged["mfa_enabled"] != True].copy()

    run_timestamp = datetime.now(timezone.utc).isoformat()
    exceptions = []
    for i, (_, row) in enumerate(exceptions_df.iterrows()):
        exceptions.append({
            "exception_id": f"EX-IAM-003-{str(i + 1).zfill(3)}",
            "user_id": str(row.get("user_id", "")),
            "username": str(row.get("username", "")),
            "employee_id": str(row.get("employee_id", "")) if pd.notna(row.get("employee_id")) else None,
            "account_type": str(row.get("account_type", "")),
            "mfa_enforced": bool(row.get("mfa_enforced", False)) if pd.notna(row.get("mfa_enforced")) else False,
            "has_remote_access": bool(row.get("has_remote_access", False)),
            "has_sensitive_access": bool(row.get("has_sensitive_access", False)),
        })

    return {
        "control_id": "IAM-003",
        "control_name": "Privileged accounts have MFA enrolled",
        "run_timestamp": run_timestamp,
        "population_count": len(population),
        "exceptions_raw": exceptions,
        "evidence_source": "users.csv + mfa_status.csv",
    }


@action(
    display_name="Score IAM-003 Exceptions",
    display_namespace="CyberAuditFlow",
)
def score_iam003_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result")],
    run_timestamp: Annotated[str, ArgumentMetadata(display_name="Run Timestamp")] = "",
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version")] = "1.0.0",
) -> dict[str, JsonValue]:
    """Score privileged-without-MFA exceptions."""
    ts = run_timestamp or detection_result.get("run_timestamp", datetime.now(timezone.utc).isoformat())
    run_id = f"{ts[:10]}-IAM-003-001"

    raw = detection_result.get("exceptions_raw", [])
    scored = []
    for ex in raw:
        score = 3  # base: privileged account
        factors = ["privileged_account", "mfa_not_enrolled"]

        if ex.get("has_remote_access"):
            score += 2; factors.append("remote_access")
        if ex.get("has_sensitive_access"):
            score += 2; factors.append("sensitive_access")
        if ex.get("mfa_enforced"):
            score += 1; factors.append("mfa_policy_enforced_but_unenrolled")

        rating = "LOW" if score <= 2 else "MEDIUM" if score <= 4 else "HIGH" if score <= 6 else "CRITICAL"
        scored.append({**ex, "risk_score": score, "risk_rating": rating, "risk_factors": factors})

    exception_count = len(scored)
    population_count = detection_result.get("population_count", 0)
    exception_rate = round(exception_count / population_count * 100, 2) if population_count else 0
    max_val = max(({"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(e["risk_rating"], 0) for e in scored), default=0)
    overall = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(max_val, "LOW")
    evidence_source = detection_result.get("evidence_source", "users.csv + mfa_status.csv")
    evidence_hash = build_evidence_hash("IAM-003", ts, evidence_source, rule_version, population_count, exception_count)

    return {
        "control_id": "IAM-003",
        "control_name": "Privileged accounts have MFA enrolled",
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
