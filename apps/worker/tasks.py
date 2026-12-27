import os
from datetime import datetime
from pathlib import Path
from celery import Celery
from dotenv import load_dotenv
from core.database import SessionLocal, ScanJob, Finding
from core.runner import run_gitleaks, run_semgrep, run_trivy_fs, run_checkov, run_zap_baseline

ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery("vuln_scanner", broker=REDIS_URL, backend=REDIS_URL)

@celery_app.task(name="run_full_scan")
def run_full_scan(scan_id: int, target_path: str, target_url: str | None = None):
    db = SessionLocal()
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        db.close()
        return {"error": "ScanJob not found"}

    try:
        job.status = "RUNNING"
        db.commit()

        all_findings = []
        all_findings.extend(run_gitleaks(target_path))
        all_findings.extend(run_semgrep(target_path))
        all_findings.extend(run_trivy_fs(target_path))
        all_findings.extend(run_checkov(target_path))
        all_findings.extend(run_zap_baseline(target_url or job.target_url))

        seen = set()
        for f in all_findings:
            if f["fingerprint"] in seen:
                continue
            seen.add(f["fingerprint"])
            db.add(Finding(scan_id=scan_id, **f))

        job.status = "COMPLETED"
        job.completed_at = datetime.utcnow()
        db.commit()
        return {"scan_id": scan_id, "status": "COMPLETED", "findings_count": len(seen)}
    except Exception as e:
        job.status = "FAILED"
        db.commit()
        raise e
    finally:
        db.close()
