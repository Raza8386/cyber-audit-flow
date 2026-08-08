"""
Unit tests for IAM-001: Terminated User Account Detection.

Tests verify:
1. Exception detection is deterministic (same input → same output always)
2. Risk scoring matches the additive model in risk_scoring.yaml
3. Evidence hash is stable for identical inputs
4. skhan (E002) is the expected exception in the synthetic dataset
5. ohassan (E003) is NOT an exception (account is already disabled)
"""

import pytest
from actions.iam_actions import detect_terminated_users, score_iam_exceptions
from models.evidence import build_evidence_hash, verify_evidence_hash


# ── Synthetic test data matching data/input/ ─────────────────────────────────

MERGED_ROWS = [
    # Active employee — should NOT be an exception
    {"user_id": "U001", "employee_id": "E001", "username": "aali",
     "enabled": True, "is_privileged": False, "has_remote_access": False,
     "has_sensitive_access": False, "status": "Active", "termination_date": None,
     "name": "Ahmed Ali", "department": "Finance", "manager": "M001"},
    # Terminated + ENABLED → EXCEPTION (skhan)
    {"user_id": "U002", "employee_id": "E002", "username": "skhan",
     "enabled": True, "is_privileged": False, "has_remote_access": False,
     "has_sensitive_access": False, "status": "Terminated", "termination_date": "2026-07-15",
     "name": "Sara Khan", "department": "Claims", "manager": "M002"},
    # Terminated + DISABLED → NOT an exception (ohassan)
    {"user_id": "U003", "employee_id": "E003", "username": "ohassan",
     "enabled": False, "is_privileged": True, "has_remote_access": True,
     "has_sensitive_access": True, "status": "Terminated", "termination_date": "2026-08-01",
     "name": "Omar Hassan", "department": "IT", "manager": "M003"},
    # Terminated + ENABLED + PRIVILEGED → HIGH-risk exception (falharbi)
    {"user_id": "U013", "employee_id": "E013", "username": "falharbi",
     "enabled": True, "is_privileged": True, "has_remote_access": True,
     "has_sensitive_access": True, "status": "Terminated", "termination_date": "2026-05-01",
     "name": "Faisal Al-Harbi", "department": "IT Ops", "manager": "M003"},
]

MERGED_DATA = {
    "rows": MERGED_ROWS,
    "row_count": len(MERGED_ROWS),
    "employees_path": "data/input/employees.csv",
    "users_path": "data/input/users.csv",
}


# ── Detection tests ───────────────────────────────────────────────────────────

class TestIAM001Detection:

    def test_detects_expected_exceptions(self):
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        assert result["exception_count"] == 2  # skhan + falharbi

    def test_skhan_is_exception(self):
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        usernames = [ex["username"] for ex in result["exceptions"]]
        assert "skhan" in usernames

    def test_falharbi_is_exception(self):
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        usernames = [ex["username"] for ex in result["exceptions"]]
        assert "falharbi" in usernames

    def test_ohassan_not_exception(self):
        """ohassan is terminated but account is already disabled — not an exception."""
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        usernames = [ex["username"] for ex in result["exceptions"]]
        assert "ohassan" not in usernames

    def test_aali_not_exception(self):
        """aali is active employee — not an exception."""
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        usernames = [ex["username"] for ex in result["exceptions"]]
        assert "aali" not in usernames

    def test_population_count(self):
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        assert result["population_count"] == 4

    def test_deterministic(self):
        """Same input must always produce same output — no randomness."""
        r1 = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        r2 = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        assert r1["exception_count"] == r2["exception_count"]
        assert [ex["username"] for ex in r1["exceptions"]] == \
               [ex["username"] for ex in r2["exceptions"]]

    def test_days_since_termination_skhan(self):
        """skhan terminated 2026-07-15; run_date 2026-08-07 = 23 days."""
        result = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        skhan = next(ex for ex in result["exceptions"] if ex["username"] == "skhan")
        assert skhan["days_since_termination"] == 23


# ── Risk scoring tests ────────────────────────────────────────────────────────

class TestIAM001RiskScoring:

    def _detect_and_score(self):
        detection = detect_terminated_users(merged_data=MERGED_DATA, run_date="2026-08-07")
        return score_iam_exceptions(
            detection_result=detection,
            run_timestamp="2026-08-07T06:00:00Z",
            rule_version="1.0.0",
        )

    def test_skhan_risk_score(self):
        """
        skhan: non-privileged (+1) + >7 days termination ageing (+3) = 4 → MEDIUM
        """
        result = self._detect_and_score()
        skhan = next(ex for ex in result["exceptions"] if ex["username"] == "skhan")
        assert skhan["risk_score"] == 4
        assert skhan["risk_rating"] == "MEDIUM"

    def test_falharbi_risk_score(self):
        """
        falharbi: privileged (+3) + >7 days ageing (+3) + remote (+2) + sensitive (+2) = 10 → CRITICAL
        """
        result = self._detect_and_score()
        falharbi = next(ex for ex in result["exceptions"] if ex["username"] == "falharbi")
        assert falharbi["risk_score"] == 10
        assert falharbi["risk_rating"] == "CRITICAL"

    def test_overall_risk_rating_is_highest(self):
        """Overall rating must be the highest among all exceptions."""
        result = self._detect_and_score()
        assert result["risk_rating"] == "CRITICAL"

    def test_control_status_failed(self):
        result = self._detect_and_score()
        assert result["status"] == "FAILED"

    def test_exception_rate_calculation(self):
        """exception_rate = exception_count / population_count * 100"""
        result = self._detect_and_score()
        expected_rate = round(2 / 4 * 100, 2)
        assert result["exception_rate"] == expected_rate

    def test_risk_factors_present(self):
        result = self._detect_and_score()
        falharbi = next(ex for ex in result["exceptions"] if ex["username"] == "falharbi")
        assert "privileged_account" in falharbi["risk_factors"]
        assert "termination_ageing_>7_days" in falharbi["risk_factors"]
        assert "remote_access" in falharbi["risk_factors"]
        assert "sensitive_access" in falharbi["risk_factors"]


# ── Evidence integrity tests ──────────────────────────────────────────────────

class TestEvidenceIntegrity:

    def test_evidence_hash_format(self):
        h = build_evidence_hash(
            control_id="IAM-001",
            run_timestamp="2026-08-07T06:00:00Z",
            evidence_source="employees.csv + users.csv",
            rule_version="1.0.0",
            population_count=4,
            exception_count=2,
        )
        assert h.startswith("sha256:")
        assert len(h) == 71  # "sha256:" (7) + 64 hex chars

    def test_evidence_hash_stable(self):
        kwargs = dict(
            control_id="IAM-001",
            run_timestamp="2026-08-07T06:00:00Z",
            evidence_source="employees.csv + users.csv",
            rule_version="1.0.0",
            population_count=4,
            exception_count=2,
        )
        assert build_evidence_hash(**kwargs) == build_evidence_hash(**kwargs)

    def test_evidence_hash_changes_on_exception_count_change(self):
        base_kwargs = dict(
            control_id="IAM-001",
            run_timestamp="2026-08-07T06:00:00Z",
            evidence_source="employees.csv + users.csv",
            rule_version="1.0.0",
            population_count=4,
            exception_count=2,
        )
        h1 = build_evidence_hash(**base_kwargs)
        h2 = build_evidence_hash(**{**base_kwargs, "exception_count": 3})
        assert h1 != h2

    def test_verify_hash_round_trip(self):
        kwargs = dict(
            control_id="IAM-001",
            run_timestamp="2026-08-07T06:00:00Z",
            evidence_source="employees.csv + users.csv",
            rule_version="1.0.0",
            population_count=4,
            exception_count=2,
        )
        stored = build_evidence_hash(**kwargs)
        assert verify_evidence_hash(stored, **kwargs) is True

    def test_verify_hash_detects_tampering(self):
        kwargs = dict(
            control_id="IAM-001",
            run_timestamp="2026-08-07T06:00:00Z",
            evidence_source="employees.csv + users.csv",
            rule_version="1.0.0",
            population_count=4,
            exception_count=2,
        )
        stored = build_evidence_hash(**kwargs)
        tampered_kwargs = {**kwargs, "exception_count": 0}  # someone zeroed exceptions
        assert verify_evidence_hash(stored, **tampered_kwargs) is False
