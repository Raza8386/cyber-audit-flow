# CyberAuditFlow

> Continuous cybersecurity control monitoring with AI-assisted audit findings — built on FastAPI, n8n, and Claude.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue)](https://python.org)
[![n8n](https://img.shields.io/badge/Orchestrator-n8n-orange)](https://n8n.io)
[![Airtable](https://img.shields.io/badge/Reviewer_UI-Airtable-green)](https://airtable.com)

---

## What is CyberAuditFlow?

CyberAuditFlow is a **continuous cybersecurity audit platform** that runs security controls automatically on a schedule, detects exceptions using deterministic Python logic, scores risk transparently, and generates AI-assisted finding drafts for auditor review.

**The AI summarizes. It never determines exceptions.** All pass/fail verdicts, risk scores, and exception counts are computed by deterministic Python — not by a language model. Claude (via the Anthropic API) is only called after exceptions are fully determined, to draft a plain-English audit finding for the human reviewer.

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        n8n (Orchestrator)                    │
│  Daily Schedule → Detect → Score → Save → [If exceptions]   │
│                                         → Draft AI Finding  │
│                                         → Push to Airtable  │
└──────────────────────┬──────────────────────────────────────┘
                       │ HTTP (internal Docker network)
┌──────────────────────▼──────────────────────────────────────┐
│              FastAPI (Control Execution Engine)              │
│  /detect-terminated-users    /score-iam001-exceptions        │
│  /detect-dormant-accounts    /score-iam002-exceptions        │
│  /detect-privileged-no-mfa   /score-iam003-exceptions        │
│  /detect-vuln-breaches       /score-vul001-exceptions        │
│  /detect-missing-controls    /score-ast001-exceptions        │
│  /draft-finding              /save-control-result            │
└──────────────────────┬──────────────────────────────────────┘
                       │
┌──────────────────────▼──────────────────────────────────────┐
│                    Airtable Reviewer UI                      │
│  Control_Results table → Auditor reviews AI findings        │
│  Sets: AUDITOR_REVIEWED | REMEDIATED | RISK_ACCEPTED         │
└─────────────────────────────────────────────────────────────┘
```

---

## Controls Implemented

| ID | Name | Family | Threshold | Risk |
|----|------|--------|-----------|------|
| IAM-001 | Terminated user accounts are disabled | Identity & Access | Termination date | CRITICAL |
| IAM-002 | Dormant accounts are disabled | Identity & Access | 90-day inactivity | HIGH |
| IAM-003 | Privileged accounts have MFA enrolled | Identity & Access | Any privileged user without MFA | CRITICAL |
| VUL-001 | Critical vulnerabilities remediated within SLA | Vulnerability Mgmt | Critical: 7 days, High: 30 days | HIGH |
| AST-001 | All assets have required security controls | Asset Management | Missing EDR/FW/patch by asset type | MEDIUM–HIGH |

---

## Key Design Principles

### 1. Deterministic Control Logic
Exception detection is pure Python/pandas. A user either has MFA or they don't. A vulnerability either breached its SLA or it hasn't. No probability, no model judgement.

### 2. AI Post-Detection Only
The LLM (Claude claude-haiku-4-5) is invoked **only after** the control result is finalized:
- Summarizes the detected exceptions in plain language
- Suggests likely root causes
- Drafts recommended remediation steps
- Never modifies `exception_count`, `status`, `risk_rating`, or any scored field

### 3. Evidence Integrity
Every control run produces a SHA-256 evidence hash:
```
sha256(control_id | run_timestamp | evidence_source | rule_version | population_count | exception_count)
```
This hash is stored with the result and can be independently verified against the source data.

### 4. Control-as-Code
Every control has a YAML definition in `controls/` separate from its workflow logic. Changing the rule bumps `rule_version`, creating a new hash — making rule changes auditable.

### 5. Auditor-in-the-Loop
All findings start as `PENDING_AUDITOR_REVIEW`. Only a human auditor can transition to `REMEDIATED` or `RISK_ACCEPTED` via the Airtable UI. The system never auto-closes findings.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Orchestration | [n8n](https://n8n.io) — no-code workflow automation |
| Control execution | [FastAPI](https://fastapi.tiangolo.com) + Python 3.12 |
| AI finding drafts | [Claude claude-haiku-4-5](https://anthropic.com) via Anthropic API |
| Reviewer UI | [Airtable](https://airtable.com) — auditor review queue |
| Containerisation | Docker + Docker Compose |
| Evidence storage | JSON files (data/output/) + Airtable sync |

---

## Project Structure

```
continuous-cyber-audit/
├── AGENTS.md                    ← AI constraints — read before writing code
├── docker-compose.yml           ← FastAPI + n8n services
├── Dockerfile.api               ← FastAPI container
├── .env.example                 ← Copy to .env and add your keys
│
├── api/
│   └── main.py                  ← FastAPI app — all control endpoints
│
├── actions/
│   ├── iam_actions.py           ← IAM-001, IAM-002, IAM-003 logic
│   ├── vuln_actions.py          ← VUL-001 logic
│   └── asset_actions.py         ← AST-001 logic
│
├── n8n_workflow_iam001.json     ← n8n workflow: terminated users
├── n8n_workflow_iam002.json     ← n8n workflow: dormant accounts
├── n8n_workflow_iam003.json     ← n8n workflow: privileged without MFA
├── n8n_workflow_vul001.json     ← n8n workflow: vulnerability SLA breach
├── n8n_workflow_ast001.json     ← n8n workflow: asset missing controls
│
├── controls/
│   └── identity/IAM-001.yaml   ← Control-as-code YAML definition
│
├── data/
│   ├── input/                  ← Synthetic CSV test data (users, vulns, assets)
│   └── output/                 ← Control result JSON (auto-generated)
│
├── models/                     ← Pydantic data models
├── config/                     ← control_catalog.yaml, risk_scoring.yaml
├── database/schema.sql         ← PostgreSQL DDL for evidence storage
├── demo_dashboard.html         ← Single-file live demo dashboard
├── airtable_seed.csv           ← Seed data for Airtable manual import
└── tests/test_iam_001.py       ← Pytest unit tests
```

---

## Risk Scoring Model

Scores are additive and deterministic. Configured in `config/risk_scoring.yaml`.

### IAM-001 (Terminated Users)

| Factor | Condition | Points |
|--------|-----------|--------|
| Account type | Standard account | +1 |
| Account type | Privileged account | +3 |
| Days since termination | 0–1 days | +1 |
| Days since termination | 2–7 days | +2 |
| Days since termination | >7 days | +3 |
| Remote access | Has remote access | +2 |
| Sensitive system access | Has sensitive access | +2 |

| Score | Rating |
|-------|--------|
| 1–2 | LOW |
| 3–4 | MEDIUM |
| 5–6 | HIGH |
| 7–10 | CRITICAL |

---

## Quickstart

### Prerequisites
- Docker Desktop
- Anthropic API key ([get one here](https://console.anthropic.com/settings/keys))
- Airtable Personal Access Token ([get one here](https://airtable.com/create/tokens)) — optional, for reviewer UI

### 1. Clone and configure

```bash
git clone https://github.com/Raza8386/cyber-audit-flow.git
cd cyber-audit-flow

# Copy and fill in your keys
cp .env.example .env
# Edit .env: set ANTHROPIC_API_KEY and AIRTABLE_PAT
```

### 2. Start the stack

```bash
docker compose up --build -d
```

- FastAPI: http://localhost:8090
- FastAPI docs: http://localhost:8090/docs
- n8n: http://localhost:5678

### 3. Open the demo dashboard

Open `demo_dashboard.html` in your browser. Click **Run All Controls** to execute all 5 controls live against the synthetic data.

### 4. Import n8n workflows

In n8n (http://localhost:5678):
1. Click **+** → **Import from file**
2. Import each `n8n_workflow_*.json` file
3. Activate the workflows to run on schedule (daily 06:00 UTC)

### 5. Set up Airtable reviewer UI (optional)

1. Create an Airtable base named "CyberAuditFlow — Control Results"
2. Import `airtable_seed.csv` to pre-populate with sample data
3. Add your `AIRTABLE_PAT` to `.env` and restart n8n:
   ```bash
   docker compose up -d --force-recreate cyber-audit-n8n
   ```

### 6. Run a control manually via API

```bash
curl -X POST http://localhost:8090/detect-terminated-users \
  -H "Content-Type: application/json" \
  -d '{"employees_path": "data/input/employees.csv", "users_path": "data/input/users.csv"}'
```

---

## Control Result Schema

Every control produces a standard JSON structure:

```json
{
  "control_id": "IAM-001",
  "control_name": "Terminated user accounts are disabled",
  "run_id": "2026-08-08-IAM-001-001",
  "run_timestamp": "2026-08-08T06:00:00Z",
  "status": "FAILED",
  "population_count": 15,
  "exception_count": 3,
  "exception_rate": 20.0,
  "risk_rating": "CRITICAL",
  "evidence_source": "employees.csv + users.csv",
  "evidence_hash": "sha256:a1b2c3...",
  "rule_version": "1.0.0",
  "review_status": "PENDING_AUDITOR_REVIEW",
  "exceptions": [...]
}
```

---

## Adding a New Control

1. Create `controls/<family>/<CONTROL_ID>.yaml`
2. Write detection + scoring `@action` functions in `actions/<family>_actions.py`
3. Add FastAPI endpoints to `api/main.py`
4. Create `n8n_workflow_<control_id>.json`
5. Add synthetic test data rows to the relevant CSV
6. Write unit tests in `tests/`

See `AGENTS.md` for the full AI-safe development checklist.

---

## Regulatory Mapping

| Control | NCA ECC | ISO 27001:2022 | SAMA CSF |
|---------|---------|----------------|----------|
| IAM-001 | 2-2 | A.5.18 | IAM |
| IAM-002 | 2-2 | A.5.15 | IAM |
| IAM-003 | 2-2 | A.8.5 | IAM |
| VUL-001 | 2-11 | A.8.8 | VM |
| AST-001 | 2-1 | A.5.9 | AM |

---

## What's Next

- [ ] Slack / Teams alerting integration
- [ ] PostgreSQL evidence store (schema ready in `database/schema.sql`)
- [ ] Additional controls: SOC-001 (SOC alerts response SLA), ACC-001 (access review completeness)
- [ ] Trend reporting across control runs
- [ ] Role-based Airtable views per control owner

---

## License

MIT — see [LICENSE](LICENSE)

---

*Built as a demonstration of AI-assisted continuous audit — deterministic control logic first, AI summarization second.*
