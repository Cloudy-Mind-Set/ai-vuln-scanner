# AI Vulnerability Scanner

End-to-end vulnerability scanning, secret redaction, AI-assisted patch generation, safe `git apply`, and CI gating platform built with **FastAPI**, **Celery**, **Redis**, and **PostgreSQL**.

## Architecture

```text
Dashboard / REST API (FastAPI: /dashboard, /scans, /findings, /patches)
        |
        v  (enqueue scan job)
Redis Broker & Result Backend
        |
        v  (run_full_scan)
Celery Worker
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
|   +-- docker-compose.yml             # Local infra reference
|-- scripts/
|   +-- ci_gate.py                     # Exits non-zero on CRITICAL / HIGH findings
|-- tests/
|   +-- vulnerable_targets/
|       +-- demo_app/
|           |-- app.py                 # Sample target app
|           +-- requirements.txt       # Sample dependencies
|-- Dockerfile                         # Container build for API / worker
|-- README.md                          # Project documentation
+-- requirements.txt                   # Python dependencies

## Quick Commands

- Start DB/Redis: `docker start vuln_scanner_db vuln_scanner_redis`
- Worker: `ENABLE_ZAP_SCAN=false celery -A apps.worker.tasks.celery_app worker --loglevel=info --concurrency=2`
- API: `uvicorn apps.api.main:app --reload --port 8000`
