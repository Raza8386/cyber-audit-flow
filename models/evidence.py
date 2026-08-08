"""
CyberAuditFlow — Evidence Integrity
SHA-256 hashing and audit trail record construction.

The hash is computed ONCE at collection time and stored immutably.
It covers the key facts of what was tested, not the full exception detail,
so that a verifier can independently confirm the population and exception counts.
"""

import hashlib
from dataclasses import dataclass


def build_evidence_hash(
    control_id: str,
    run_timestamp: str,
    evidence_source: str,
    rule_version: str,
    population_count: int,
    exception_count: int,
) -> str:
    """
    Compute a SHA-256 hash over the canonical control run fields.
    Returns the string "sha256:<hexdigest>".

    The pipe-separated canonical form is:
        <control_id>|<run_timestamp>|<evidence_source>|<rule_version>|<population_count>|<exception_count>

    Example:
        build_evidence_hash("IAM-001", "2026-08-07T06:00:00Z",
                            "employees.csv + users.csv", "1.0.0", 1250, 4)
        → "sha256:4a3b2c1d..."
    """
    canonical = (
        f"{control_id}|{run_timestamp}|{evidence_source}"
        f"|{rule_version}|{population_count}|{exception_count}"
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def verify_evidence_hash(stored_hash: str, **kwargs) -> bool:
    """
    Re-compute the hash from kwargs and compare to stored_hash.
    Returns True if the record has not been tampered with.
    """
    computed = build_evidence_hash(**kwargs)
    return computed == stored_hash


@dataclass
class EvidenceRecord:
    """
    Immutable audit trail record stored in the evidence_records PostgreSQL table.
    Insert-only — never update these rows.
    """
    run_id: str
    control_id: str
    run_timestamp: str       # UTC ISO 8601
    evidence_source: str
    evidence_hash: str       # sha256:<hex>
    rule_version: str
    collected_by: str        # e.g. "identity_monitoring@1.0.0"
    population_count: int
    exception_count: int
    status: str              # PASSED | FAILED | ERROR
