"""
CyberAuditFlow — Identity Monitoring Workflow
Orchestrates IAM controls: IAM-001 (terminated users), IAM-002 (dormant accounts),
IAM-003 (privileged MFA). Currently implements IAM-001 end-to-end.

Push:   admyral workflow push identity_monitoring -f workflows/identity_monitoring.py --activate
Run:    admyral workflow trigger identity_monitoring --payload '{"run_date": "2026-08-07"}'
Local:  python -m workflows.identity_monitoring
"""

from datetime import datetime, timezone

from admyral.workflow import workflow, Schedule
from admyral.typings import JsonValue
from admyral.actions import ai_action

from actions.iam_actions import (
    load_iam_data,
    detect_terminated_users,
    score_iam_exceptions,
    save_control_result,
)


@workflow(
    description=(
        "CyberAuditFlow Identity Monitoring — runs IAM-001 (terminated users) daily. "
        "Detects active accounts for terminated employees, scores risk, persists evidence, "
        "and generates AI-assisted finding drafts for auditor review."
    ),
    triggers=[
        Schedule(
            cron="0 6 * * *",
            # Default payload injected on scheduled runs; override via manual trigger
            run_date="",        # empty string → workflow uses today's date
        )
    ],
)
def identity_monitoring(payload: dict[str, JsonValue]):
    """
    IAM-001: Terminated user account monitoring.

    Flow:
    1. load_iam_data      → merge employees.csv + users.csv
    2. detect_terminated_users → deterministic exception detection
    3. score_iam_exceptions    → additive risk scoring
    4. save_control_result     → persist JSON to data/output/
    5. ai_action (conditional) → summarize exceptions for auditor (post-detection only)
    """

    # ── STEP 1: Load and merge source data ───────────────────────────────────
    merged = load_iam_data(
        employees_path="data/input/employees.csv",
        users_path="data/input/users.csv",
    )

    # ── STEP 2: Detect exceptions (deterministic — no LLM) ───────────────────
    detection = detect_terminated_users(
        merged_data=merged,
        run_date=payload["run_date"],
    )

    # ── STEP 3: Score risk (deterministic — additive model) ──────────────────
    run_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scored = score_iam_exceptions(
        detection_result=detection,
        run_timestamp=run_timestamp,
        rule_version="1.0.0",
    )

    # ── STEP 4: Persist control result ───────────────────────────────────────
    saved = save_control_result(
        control_result=scored,
        output_dir="data/output",
    )

    # ── STEP 5: AI finding assistant (post-detection only) ───────────────────
    # The AI receives the COMPLETED, IMMUTABLE control result.
    # It may summarize and suggest — it may NOT change exception status or ratings.
    if scored["exception_count"] > 0:
        ai_action(
            model="claude-3-5-haiku-20241022",
            prompt=f"""You are an audit finding assistant. Your role is to help auditors review
control exceptions — you do NOT determine exception outcomes, change risk ratings, close findings,
or accept risk on behalf of the organization.

Control: {scored["control_id"]} — {scored["control_name"]}
Run ID: {scored["run_id"]}
Run Date: {scored["run_timestamp"]}
Status: {scored["status"]}
Population: {scored["population_count"]} accounts
Exceptions: {scored["exception_count"]} ({scored["exception_rate"]}% exception rate)
Overall Risk: {scored["risk_rating"]}

Exception Detail:
{scored["exceptions"]}

Please provide:
1. A one-paragraph plain-language summary of the finding suitable for an audit report
2. Likely root causes for why these accounts were not disabled on time
3. Recommended remediation steps for the operations team
4. Key questions the auditor should ask management during the review

Remember: The exception list above is final and determined by automated control logic.
Do not dispute or re-evaluate any of the exception records.""",
            run_after=[saved],
        )


# ─────────────────────────────────────────────────────────────────────────────
# LOCAL TESTING — run directly without Admyral
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    from datetime import date
    print("Running identity_monitoring locally...")
    identity_monitoring(payload={"run_date": str(date.today())})
    print("Done. Check data/output/ for the control result JSON.")
