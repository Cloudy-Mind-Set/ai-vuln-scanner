# AI Vulnerability Scanner

An end-to-end vulnerability scanning, secret redaction, AI-assisted patch generation, safe `git apply`, and CI gating platform built with **FastAPI**, **Celery**, **Redis**, and **PostgreSQL**.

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


Key FeaturesMulti-scanner orchestration: Combines Trivy, Gitleaks, Semgrep, Checkov, and optional OWASP ZAP baseline scans into one job record.Secret redaction before AI calls: Sensitive values are masked before sending context for patch generation.Safe patch pipeline: Sanitizes markdown fences, normalizes repo-relative paths, synthesizes missing --- a/ / +++ b/ headers from finding metadata, hydrates redacted lines locally for validation, runs git apply --check (dry-run), and applies cleanly.Scan lifecycle & cleanup: Dashboard + API support queuing scans, inspecting findings, generating/applying patches, and deleting stale/failed jobs.CI/CD security gate: scripts/ci_gate.py enforces release thresholds by failing on CRITICAL or HIGH findings.Environment VariablesVariableDefault / ExamplePurposeDATABASE_URLpostgresql+psycopg2://...PostgreSQL SQLAlchemy connection stringREDIS_URLredis://localhost:6379/0Celery broker and result backendENABLE_ZAP_SCANfalseEnables/disables OWASP ZAP baseline scanZAP_TIMEOUT_SEC120Timeout guard for ZAP runsGEMINI_API_KEY(set in env)API key for AI unified diff generationLocal Setup & Runbook
