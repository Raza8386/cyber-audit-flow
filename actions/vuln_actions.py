"""
CyberAuditFlow — Vulnerability Custom Actions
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
# VUL-001 — Critical vulnerabilities unpatched past SLA (7 days)
# ─────────────────────────────────────────────────────────────────────────────

@action(
    display_name="Detect Vulnerability SLA Breaches",
    display_namespace="CyberAuditFlow",
)
def detect_vuln_sla_breaches(
    vuln_path: Annotated[str, ArgumentMetadata(display_name="Vulnerabilities CSV Path")] = "data/input/vulnerabilities.csv",
    run_date: Annotated[str, ArgumentMetadata(display_name="Run Date (YYYY-MM-DD)")] = "",
    sla_critical_days: Annotated[int, ArgumentMetadata(display_name="Critical SLA (days)")] = 7,
    sla_high_days: Annotated[int, ArgumentMetadata(display_name="High SLA (days)")] = 30,
) -> dict[str, JsonValue]:
    """VUL-001: Critical/High vulnerabilities not remediated within SLA."""
    vulns = pd.read_csv(vuln_path)

    run_dt = datetime.fromisoformat(run_date) if run_date else datetime.now(timezone.utc).replace(tzinfo=None)

    vulns["detected_dt"] = pd.to_datetime(vulns["detected_date"], errors="coerce")
    vulns["age_days"] = (run_dt - vulns["detected_dt"]).dt.days

    # Population: Critical and High vulns that are not yet remediated
    population = vulns[
        (vulns["severity"].isin(["Critical", "High"])) &
        (vulns["remediated"] != True)
    ].copy()

    # Exceptions: past SLA threshold by severity
    def is_breach(row):
        if row["severity"] == "Critical" and row["age_days"] > sla_critical_days:
            return True
        if row["severity"] == "High" and row["age_days"] > sla_high_days:
            return True
        return False

    exceptions_df = population[population.apply(is_breach, axis=1)].copy()

    run_timestamp = datetime.now(timezone.utc).isoformat()
    exceptions = []
    for i, (_, row) in enumerate(exceptions_df.iterrows()):
        sla = sla_critical_days if row["severity"] == "Critical" else sla_high_days
        days_overdue = int(row["age_days"]) - sla
        exceptions.append({
            "exception_id": f"EX-VUL-001-{str(i + 1).zfill(3)}",
            "vuln_id": str(row.get("vuln_id", "")),
            "asset_id": str(row.get("asset_id", "")),
            "asset_name": str(row.get("asset_name", "")) if pd.notna(row.get("asset_name")) else None,
            "asset_type": str(row.get("asset_type", "")) if pd.notna(row.get("asset_type")) else None,
            "cve_id": str(row.get("cve_id", "")),
            "severity": str(row.get("severity", "")),
            "cvss_score": float(row.get("cvss_score", 0)),
            "detected_date": str(row.get("detected_date", "")),
            "age_days": int(row["age_days"]),
            "sla_days": sla,
            "days_overdue": days_overdue,
            "patch_available": bool(row.get("patch_available", False)) if pd.notna(row.get("patch_available")) else False,
            "assigned_to": str(row.get("assigned_to", "")) if pd.notna(row.get("assigned_to")) else None,
        })

    return {
        "control_id": "VUL-001",
        "control_name": "Critical vulnerabilities remediated within SLA",
        "run_timestamp": run_timestamp,
        "population_count": len(population),
        "sla_critical_days": sla_critical_days,
        "sla_high_days": sla_high_days,
        "exceptions_raw": exceptions,
        "evidence_source": "vulnerabilities.csv",
    }


@action(
    display_name="Score VUL-001 Exceptions",
    display_namespace="CyberAuditFlow",
)
def score_vuln001_exceptions(
    detection_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Detection Result")],
    run_timestamp: Annotated[str, ArgumentMetadata(display_name="Run Timestamp")] = "",
    rule_version: Annotated[str, ArgumentMetadata(display_name="Rule Version")] = "1.0.0",
) -> dict[str, JsonValue]:
    """Score vulnerability SLA breach exceptions."""
    ts = run_timestamp or detection_result.get("run_timestamp", datetime.now(timezone.utc).isoformat())
    run_id = f"{ts[:10]}-VUL-001-001"

    raw = detection_result.get("exceptions_raw", [])
    scored = []
    for ex in raw:
        score = 0
        factors = []

        # Severity base
        if ex.get("severity") == "Critical":
            score += 4; factors.append("critical_severity")
        else:
            score += 2; factors.append("high_severity")

        # Overdue factor
        overdue = ex.get("days_overdue", 0)
        if overdue > 30:
            score += 3; factors.append("overdue_>30_days")
        elif overdue > 14:
            score += 2; factors.append("overdue_14-30_days")
        else:
            score += 1; factors.append("overdue_<14_days")

        # CVSS amplifier
        cvss = ex.get("cvss_score", 0)
        if cvss >= 9.0:
            score += 2; factors.append("cvss_>=9.0")
        elif cvss >= 7.0:
            score += 1; factors.append("cvss_7-9")

        # No patch available — harder to remediate
        if not ex.get("patch_available"):
            score += 1; factors.append("no_patch_available")

        rating = "LOW" if score <= 2 else "MEDIUM" if score <= 4 else "HIGH" if score <= 7 else "CRITICAL"
        scored.append({**ex, "risk_score": score, "risk_rating": rating, "risk_factors": factors})

    exception_count = len(scored)
    population_count = detection_result.get("population_count", 0)
    exception_rate = round(exception_count / population_count * 100, 2) if population_count else 0
    max_val = max(({"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(e["risk_rating"], 0) for e in scored), default=0)
    overall = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}.get(max_val, "LOW")
    evidence_source = detection_result.get("evidence_source", "vulnerabilities.csv")
    evidence_hash = build_evidence_hash("VUL-001", ts, evidence_source, rule_version, population_count, exception_count)

    return {
        "control_id": "VUL-001",
        "control_name": "Critical vulnerabilities remediated within SLA",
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
    display_name="Save VUL-001 Control Result",
    display_namespace="CyberAuditFlow",
)
def save_vuln_result(
    control_result: Annotated[dict[str, JsonValue], ArgumentMetadata(display_name="Control Result")],
    output_dir: Annotated[str, ArgumentMetadata(display_name="Output Directory")] = "data/output",
) -> dict[str, JsonValue]:
    """Persist VUL-001 control result JSON to disk."""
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
