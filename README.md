# AI Vulnerability Scanner

Vulnerability scanning, secret redaction, AI patch generation, safe `git apply`, and CI gating platform built with FastAPI, Celery, Redis, and PostgreSQL.

## Stack

- **API & UI:** FastAPI (`/dashboard`, `/scans`, `/findings`, `/patches`)
- **Queue & Cache:** Celery + Redis
- **Database:** PostgreSQL (`scan_jobs`, `findings`, `ai_patches`)
- **Scanners:** Trivy, Gitleaks, Semgrep, Checkov, optional OWASP ZAP (`ENABLE_ZAP_SCAN`)
- **CI Gate:** `scripts/ci_gate.py`

## Quick Start

```bash
docker start vuln_scanner_db vuln_scanner_redis

# Terminal 1 - Worker
ENABLE_ZAP_SCAN=false celery -A apps.worker.tasks.celery_app worker --loglevel=info --concurrency=2

# Terminal 2 - API
uvicorn apps.api.main:app --reload --port 8000
