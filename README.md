# CyberAuditFlow

Continuous cybersecurity control monitoring with AI-assisted audit findings.
Built on [Admyral](https://github.com/Admyral-Security/admyral) (Python-as-code, Temporal-backed, Apache 2.0).

---

## What it does

CyberAuditFlow runs cybersecurity controls automatically on a schedule, detects exceptions using deterministic Python logic, scores risk using a transparent additive model, and generates AI-assisted finding drafts for auditor review. The AI summarizes — it never determines exceptions.

**Control families implemented:**

| Control | Name | Schedule |
|---------|------|----------|
| IAM-001 | Terminated user accounts are disabled | Daily 06:00 |
| IAM-002 | Dormant accounts disabled (90-day inactivity) | Weekly |
| IAM-003 | Privileged accounts have MFA enrolled | Daily 07:00 |
| VULN-001 | Critical vulnerabilities remediated within 7-day SLA | Daily 08:00 |
| VULN-002 | High vulnerabilities remediated within 30-day SLA | Weekly |
| ASSET-001 | All network-visible assets are registered | Daily 09:00 |
| ASSET-002 | All managed assets have an EDR agent | Daily 09:00 |

---

## Prerequisites

- Python 3.12
- Docker (for Admyral's Temporal stack)

---

## Quickstart

### 1. Install Admyral

```bash
pip install admyral
admyral up
# UI at http://localhost:3000
```

### 2. Install project dependencies

```bash
pip install pandas pyyaml psycopg2-binary
```

Or with Poetry:

```bash
poetry install
```

### 3. Test locally (no Admyral required)

```bash
cd continuous-cyber-audit
python -m workflows.identity_monitoring
# Output written to data/output/
```

Run the test suite:

```bash
pytest tests/ -v
```

### 4. Push to Admyral

```bash
admyral workflow push identity_monitoring -f workflows/identity_monitoring.py --activate
```

### 5. Trigger manually

```bash
admyral workflow trigger identity_monitoring --payload '{"run_date": "2026-08-07"}'
```

### 6. View results

Control result JSON files land in `data/output/<run_id>.json`.
Open the Admyral UI at http://localhost:3000 to see run history and workflow graph.

---

## Project structure

```
continuous-cyber-audit/
├── AGENTS.md              ← AI constraints — read before writing code
├── data/input/            ← Synthetic CSV test data
├── data/output/           ← Control result JSON (auto-generated, do not edit)
├── workflows/             ← Admyral @workflow orchestration files
├── actions/               ← Custom @action functions (deterministic Python only)
├── controls/              ← Control-as-code YAML definitions
├── models/                ← Data models and utility functions
├── config/                ← control_catalog.yaml, risk_scoring.yaml, sla_rules.yaml
├── database/              ← PostgreSQL schema DDL
└── tests/                 ← Pytest unit tests
```

---

## Architecture principles

**Deterministic control logic.** Exception detection uses Python/pandas only. No LLM determines whether a record is an exception.

**AI post-detection only.** The `ai_action` call in each workflow runs *after* the control result is finalized and saved. It summarizes and suggests — it never modifies the result.

**Evidence integrity.** Each control run produces a SHA-256 hash covering `control_id | run_timestamp | evidence_source | rule_version | population_count | exception_count`. The hash is stored with the result and can be independently verified.

**Control-as-code.** Every control has a YAML definition (`controls/`) separate from its workflow logic. Rule version changes bump the YAML `rule_version` field.

**Auditor review required.** All findings start as `PENDING_AUDITOR_REVIEW`. Only authorized humans may set `REMEDIATED` or `RISK_ACCEPTED`.

---

## Adding a new control

See `AGENTS.md` for the full checklist. Short version:

1. Add entry to `config/control_catalog.yaml`
2. Create `controls/<family>/<CONTROL_ID>.yaml`
3. Write `@action` functions in `actions/<family>_actions.py`
4. Add orchestration to `workflows/<family>_monitoring.py`
5. Add synthetic test data and write unit tests
6. `pytest tests/` must pass before pushing

---

## Regulatory mapping

| Control family | NCA ECC | ISO 27001:2022 | SAMA CSF |
|----------------|---------|----------------|----------|
| IAM | 2-2 | A.5.15, A.5.18 | IAM |
| Vulnerability | 2-11 | A.8.8 | VM |
| Asset | 2-1 | A.5.9, A.5.10 | AM |
