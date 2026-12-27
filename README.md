Dashboard / REST API (FastAPI: /scans, /findings, /patches, /dashboard)
        │
        ▼  (enqueue scan job)
Redis Broker & Result Backend
        │
        ▼  (run_full_scan)
Celery Worker (concurrency configurable)
        ├── Trivy          (dependencies / container & filesystem vulns)
        ├── Gitleaks       (hardcoded secrets & tokens)
        ├── Semgrep        (SAST / code patterns)
        ├── Checkov        (IaC misconfigurations)
        └── OWASP ZAP      (optional baseline DAST via ENABLE_ZAP_SCAN / Docker)
        │
        ▼
PostgreSQL (scan_jobs, findings, ai_patches)
        │
        ▼
AI Patcher & Safe Patch Service (redact → generate diff → normalize paths → dry-run → git apply)
