"""
CyberAuditFlow — Control Result Model
Defines the standard schema for every control run output.
This is the canonical structure — all workflow actions must return/store this shape.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime, timezone
import json


@dataclass
class ExceptionRecord:
    """A single exception detected by a control."""
    exception_id: str
    user_id: Optional[str] = None
    username: Optional[str] = None
    employee_id: Optional[str] = None
    employee_name: Optional[str] = None
    termination_date: Optional[str] = None
    days_since_termination: Optional[int] = None
    account_enabled: Optional[bool] = None
    is_privileged: Optional[bool] = None
    has_remote_access: Optional[bool] = None
    has_sensitive_access: Optional[bool] = None
    risk_score: Optional[int] = None
    risk_rating: Optional[str] = None          # LOW | MEDIUM | HIGH | CRITICAL
    risk_factors: list[str] = field(default_factory=list)
    department: Optional[str] = None
    manager: Optional[str] = None
    # Vulnerability-specific fields
    asset_id: Optional[str] = None
    cve_id: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    detected_date: Optional[str] = None
    days_overdue: Optional[int] = None
    # Asset-specific fields
    asset_name: Optional[str] = None
    asset_type: Optional[str] = None

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class ControlResult:
    """
    Standard output schema for every control run.
    Produced by the detect/score actions; stored to PostgreSQL and data/output/.
    NEVER modify after the detect step — evidence integrity depends on immutability.
    """
    control_id: str
    control_name: str
    run_id: str                                # Format: YYYY-MM-DD-<CONTROL_ID>-<seq>
    run_timestamp: str                         # ISO 8601 UTC
    status: str                                # PASSED | FAILED | ERROR
    population_count: int
    exception_count: int
    exception_rate: float                      # exception_count / population_count * 100
    risk_rating: str                           # Highest risk_rating among exceptions; PASSED if none
    evidence_source: str                       # Comma-separated source names
    evidence_hash: str                         # sha256:<hex> of canonical fields
    rule_version: str                          # From control YAML
    exceptions: list[ExceptionRecord] = field(default_factory=list)
    review_status: str = "PENDING_AUDITOR_REVIEW"
    error_message: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["exceptions"] = [ex.to_dict() if isinstance(ex, ExceptionRecord)
                           else ex for ex in self.exceptions]
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def build_run_id(control_id: str, run_date: str, sequence: int = 1) -> str:
    """
    Build a deterministic run_id.
    Example: build_run_id("IAM-001", "2026-08-07", 1) → "2026-08-07-IAM-001-001"
    """
    return f"{run_date}-{control_id}-{sequence:03d}"


def now_utc() -> str:
    """Return current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
