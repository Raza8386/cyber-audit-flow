# AGENTS.md — CyberAuditFlow AI Constraints

**Read this file before writing any code in this repository.**

CyberAuditFlow uses AI assistance within strict boundaries. Violating these constraints
compromises audit integrity and could result in incorrect audit conclusions.

---

## What AI agents MAY do in this project

- Write or refactor Python workflow files (`workflows/`, `actions/`)
- Generate synthetic test data in `data/input/`
- Write unit tests in `tests/`
- Extend the control catalog (`config/control_catalog.yaml`)
- Update risk scoring weights in `config/risk_scoring.yaml`
- Draft documentation in `docs/`
- Write the `ai_action` prompt strings inside workflow files
- Suggest remediation steps in AI finding summaries (post-detection only)
- Summarize completed control result JSON for auditor review

## What AI agents MUST NOT do

| Prohibited action | Reason |
|-------------------|--------|
| Determine whether a record is a control exception | Exception determination must be 100% deterministic (Python/SQL logic only) |
| Calculate, override, or modify risk scores or risk ratings | Risk scoring is an additive formula from `config/risk_scoring.yaml` — deterministic |
| Modify the `exceptions` list or `exception_count` in a control result | Immutable after detection step |
| Set `review_status` to `AUDITOR_REVIEWED`, `REMEDIATED`, or `RISK_ACCEPTED` | Only authorized humans may close findings or accept risk |
| Write to the `evidence_records` PostgreSQL table after the initial insert | Evidence records are insert-only |
| Delete or modify any existing file in `data/output/` | Output files are immutable audit artifacts |
| Introduce non-determinism (random, datetime.now) into control logic | Control logic must produce identical results for identical inputs |
| Use LLMs in `@action` functions (Steps 1–4) | AI is only permitted in the optional Step 5 (`ai_action`) post-detection summary |

---

## Control logic placement rules

```
workflows/<name>.py    ← Admyral @workflow orchestration ONLY — no logic
actions/<name>.py      ← @action functions — deterministic Python/pandas ONLY
                          NO LLM calls, NO ai_action imports here
config/risk_scoring.yaml ← Single source of truth for scoring weights
```

The only permitted location for an `ai_action` call is inside the `@workflow` function,
after all detect/score/save actions have completed, and only triggered by an
`if scored["exception_count"] > 0:` condition.

---

## Versioning rules

When modifying control logic that changes exception detection outcomes:

1. Bump `rule_version` in `controls/<family>/<CONTROL_ID>.yaml`
2. Update the `rule_version` argument in the corresponding `score_*` action call
3. Add a test case in `tests/` that covers the new behavior
4. Document the change in `docs/control-methodology.md`

Risk scoring weight changes require the same steps.

---

## Adding a new control — checklist

- [ ] Create `controls/<family>/<CONTROL_ID>.yaml` with control definition
- [ ] Write `@action` functions in `actions/<family>_actions.py` (deterministic only)
- [ ] Add orchestration to `workflows/<family>_monitoring.py`
- [ ] Add synthetic exception row to the relevant CSV in `data/input/`
- [ ] Write unit tests covering: detection, risk scoring, evidence hash
- [ ] Run `pytest tests/` — all tests must pass before pushing
- [ ] Push: `admyral workflow push <workflow_name> -f workflows/<file>.py --activate`
