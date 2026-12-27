# AI Vulnerability Scanner

An end-to-end vulnerability scanning, secret redaction, AI-assisted patch generation, safe `git apply`, and CI/CD security gating platform built with **FastAPI**, **Celery**, **Redis**, and **PostgreSQL**.

## Architecture

```text
Dashboard / REST API (FastAPI: /dashboard, /scans, /findings, /patches)
        |
        v  (enqueue scan job)
Redis Broker & Result Backend
        |
        v  (run_full_scan)
Celery Worker (concurrency configurable)
        |-- Trivy          (dependencies / filesystem / container vulns)
        |-- Gitleaks       (hardcoded secrets & tokens)
        |-- Semgrep        (SAST code patterns)
        |-- Checkov        (IaC misconfigurations)
        +-- OWASP ZAP      (optional baseline DAST via ENABLE_ZAP_SCAN)
        |
        v
PostgreSQL (scan_jobs, findings, ai_patches)
        |
        v
Patch Service (redact -> diff -> path normalize -> dry-run -> git apply)
```

## Key Features

- **Multi-scanner orchestration:** Combines Trivy, Gitleaks, Semgrep, Checkov, and optional OWASP ZAP baseline scans into a single unified job record.
- **Secret redaction before AI calls:** Masks sensitive values locally before sending code context to Gemini for patch generation.
- **Safe patch pipeline:** Sanitizes markdown fences, normalizes repo-relative paths, synthesizes missing `--- a/` / `+++ b/` headers from finding metadata, hydrates redacted lines locally for validation, runs `git apply --check` (dry-run), and applies patches cleanly.
- **Scan lifecycle & cleanup:** Dashboard and REST API support queuing scans, inspecting findings, generating/applying patches, and deleting stale or failed jobs.
- **CI/CD security gate:** `scripts/ci_gate.py` enforces release thresholds by exiting non-zero on `CRITICAL` or `HIGH` findings.

## Project Structure

```text
ai-vuln-scanner/
|-- .github/
|   +-- workflows/
|       +-- security-gate.yml          # CI workflow (requires workflow PAT scope)
|-- apps/
|   |-- api/
|   |   |-- __init__.py
|   |   +-- main.py                    # FastAPI routes, dashboard UI, scan delete/cleanup
|   +-- worker/
|       |-- __init__.py
|       +-- tasks.py                   # Celery background scan orchestration
|-- core/
|   |-- __init__.py
|   |-- ai_patcher.py                  # AI unified diff generation
|   |-- database.py                    # SQLAlchemy models & DB engine
|   |-- patch_service.py               # Diff sanitization, path normalization, git apply
|   |-- redactor.py                    # Secret redaction before AI patching
|   +-- runner.py                      # Scanner runners & timeout/fallback guards
|-- infra/
|   +-- docker-compose.yml             # Local infra reference (Postgres, Redis)
|-- scripts/
|   +-- ci_gate.py                     # Exits non-zero on CRITICAL / HIGH findings
|-- tests/
|   +-- vulnerable_targets/
|       +-- demo_app/
|           |-- app.py                 # Sample vulnerable target app
|           +-- requirements.txt       # Sample dependencies
|-- Dockerfile                         # Container build for API / worker
|-- README.md                          # Project documentation
+-- requirements.txt                   # Python dependencies
```

## Environment Variables

| Variable | Default / Example | Purpose |
| :--- | :--- | :--- |
| `DATABASE_URL` | `postgresql+psycopg2://...` | PostgreSQL SQLAlchemy connection string |
| `REDIS_URL` | `redis://localhost:6379/0` | Celery broker and result backend |
| `ENABLE_ZAP_SCAN` | `false` | Enables or disables OWASP ZAP baseline DAST scan |
| `ZAP_TIMEOUT_SEC` | `120` | Timeout guard (in seconds) for ZAP runs |
| `GEMINI_API_KEY` | *(required)* | API key for AI unified diff generation |

## Local Setup & Runbook

### 1. Clone the repository
```bash
git clone [https://github.com/Cloudy-Mind-Set/ai-vuln-scanner.git](https://github.com/Cloudy-Mind-Set/ai-vuln-scanner.git)
cd ai-vuln-scanner
```

### 2. Start infrastructure (PostgreSQL & Redis)
```bash
docker compose -f infra/docker-compose.yml up -d
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure environment variables
Set the required variables (`DATABASE_URL`, `REDIS_URL`, `GEMINI_API_KEY`, etc.) in your shell or `.env` file.

### 5. Run the API server
```bash
uvicorn apps.api.main:app --reload
```

### 6. Run the Celery worker
```bash
celery -A apps.worker.tasks worker --loglevel=info
```

### 7. Test with the sample target
A sample vulnerable app is included at `tests/vulnerable_targets/demo_app/` to validate scanning, secret redaction, and AI patch generation.

### 8. Run the CI Security Gate
```bash
python scripts/ci_gate.py
```

## Security Note
Sensitive secrets and tokens are automatically redacted by `core/redactor.py` before any context is passed to the AI model, and all generated diffs go through a `git apply --check` dry-run before modifying repository files.
