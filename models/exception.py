"""
CyberAuditFlow — Exception Model
Utility functions for building and validating exception records.
All exception determination is DETERMINISTIC (Python/SQL) — no LLM involvement.
"""

from datetime import date, datetime


def days_since(date_str: str, reference_date: str | None = None) -> int:
    """
    Calculate the number of days between date_str and reference_date (or today).
    date_str: ISO date string (YYYY-MM-DD)
    Returns: integer days >= 0
    """
    target = date.fromisoformat(date_str)
    ref = date.fromisoformat(reference_date) if reference_date else date.today()
    return max(0, (ref - target).days)


def build_exception_id(control_id: str, index: int) -> str:
    """
    Build a deterministic exception ID.
    Example: build_exception_id("IAM-001", 1) → "EX-IAM-001-001"
    """
    return f"EX-{control_id}-{index:03d}"


def calculate_iam_risk_score(
    is_privileged: bool,
    days_since_termination: int,
    has_remote_access: bool,
    has_sensitive_access: bool,
) -> tuple[int, str, list[str]]:
    """
    Calculate additive risk score for an IAM exception.
    Returns (score, rating, factors_list).
    DETERMINISTIC — no LLM, no randomness, no external calls.
    """
    score = 0
    factors: list[str] = []

    # Privilege factor
    if is_privileged:
        score += 3
        factors.append("privileged_account")
    else:
        score += 1

    # Termination ageing
    if days_since_termination <= 1:
        score += 1
        factors.append("termination_ageing_0-1_days")
    elif days_since_termination <= 7:
        score += 2
        factors.append("termination_ageing_2-7_days")
    else:
        score += 3
        factors.append("termination_ageing_>7_days")

    # Remote access
    if has_remote_access:
        score += 2
        factors.append("remote_access")

    # Sensitive system access
    if has_sensitive_access:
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


def highest_risk_rating(ratings: list[str]) -> str:
    """Return the highest risk rating from a list of ratings."""
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    if not ratings:
        return "PASSED"
    return max(ratings, key=lambda r: order.get(r, 0))
