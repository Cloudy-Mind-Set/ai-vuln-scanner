import os
from datetime import datetime
from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from core.database import SessionLocal, init_db, ScanJob, Finding, AiPatch
from core.ai_patcher import generate_patch
from core.patch_service import apply_git_diff_safely
from apps.worker.tasks import run_full_scan

init_db()
app = FastAPI(title="AI-Powered Vulnerability Scanner API", version="1.2.0")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

class ScanRequest(BaseModel):
    target_path: str
    target_url: str | None = None

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/scans")
def create_scan(req: ScanRequest, db: Session = Depends(get_db)):
    if not os.path.exists(req.target_path):
        raise HTTPException(status_code=400, detail=f"Path does not exist: {req.target_path}")
    job = ScanJob(target_path=req.target_path, target_url=req.target_url, status="PENDING")
    db.add(job)
    db.commit()
    db.refresh(job)
    run_full_scan.delay(job.id, req.target_path, req.target_url)
    return {"scan_id": job.id, "status": job.status, "target_path": job.target_path, "target_url": job.target_url}

@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    jobs = db.query(ScanJob).order_by(ScanJob.id.desc()).limit(25).all()
    return [
        {
            "id": j.id,
            "target_path": j.target_path,
            "target_url": j.target_url,
            "status": j.status,
            "findings_count": len(j.findings),
        }
        for j in jobs
    ]

@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    return {
        "scan_id": job.id,
        "target_path": job.target_path,
        "target_url": job.target_url,
        "status": job.status,
        "findings_count": len(findings),
        "findings": [
            {
                "id": f.id,
                "tool": f.tool,
                "severity": f.severity,
                "title": f.title,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "description": f.description,
                "fingerprint": f.fingerprint,
                "patches": [
                    {
                        "id": p.id,
                        "status": p.status,
                        "risk_summary": p.risk_summary,
                        "patch_diff": p.patch_diff,
                        "apply_output": p.apply_output,
                    }
                    for p in f.patches
                ],
            }
            for f in findings
        ],
    }

@app.post("/scans/{scan_id}/findings/{finding_id}/patch")
def suggest_and_save_patch(scan_id: int, finding_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    ai_result = generate_patch(
        job.target_path,
        {
            "tool": finding.tool,
            "severity": finding.severity,
            "title": finding.title,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
            "description": finding.description,
        },
    )
    if "error" in ai_result:
        raise HTTPException(status_code=400, detail=ai_result["error"])

    patch_row = AiPatch(
        finding_id=finding.id,
        is_false_positive=str(ai_result.get("is_false_positive", False)).lower(),
        risk_summary=ai_result.get("risk_summary", ""),
        fix_steps=ai_result.get("fix_steps", ""),
        patch_diff=ai_result.get("patch_diff", ""),
        redacted_snippet=ai_result.get("redacted_snippet_sent", ""),
        status="GENERATED",
    )
    db.add(patch_row)
    db.commit()
    db.refresh(patch_row)

    return {
        "scan_id": scan_id,
        "finding_id": finding_id,
        "patch_id": patch_row.id,
        "status": patch_row.status,
        "ai_analysis": ai_result,
    }

@app.post("/patches/{patch_id}/preview")
def preview_patch(patch_id: int, db: Session = Depends(get_db)):
    patch = db.query(AiPatch).filter(AiPatch.id == patch_id).first()
    if not patch:
        raise HTTPException(status_code=404, detail="Patch not found")
    job = patch.finding.scan_job
    return apply_git_diff_safely(job.target_path, patch.patch_diff, check_only=True, fallback_file=patch.finding.file_path)

@app.post("/patches/{patch_id}/apply")
def apply_patch(patch_id: int, db: Session = Depends(get_db)):
    patch = db.query(AiPatch).filter(AiPatch.id == patch_id).first()
    if not patch:
        raise HTTPException(status_code=404, detail="Patch not found")
    job = patch.finding.scan_job
    res = apply_git_diff_safely(job.target_path, patch.patch_diff, check_only=False, fallback_file=patch.finding.file_path)
    if res.get("ok"):
        patch.status = "APPLIED"
        patch.applied_at = datetime.utcnow()
        patch.apply_output = res.get("message", "Applied")
    else:
        patch.status = "FAILED"
        patch.apply_output = res.get("error", "Failed")
    db.commit()
    return {"patch_id": patch.id, "status": patch.status, "result": res}


@app.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(job)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return """<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>AI Vuln Scanner Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    input, button { padding: 8px 12px; border-radius: 6px; border: 1px solid #334155; }
    input { background: #1e293b; color: #f8fafc; width: 320px; }
    button { background: #2563eb; color: white; cursor: pointer; margin-right: 6px; }
    button.secondary { background: #334155; }
    .row { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 12px; }
    pre { background: #020617; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
    .badge { padding: 2px 8px; border-radius: 999px; background: #334155; font-size: 12px; }
  </style>
</head>
<body>
  <h2>AI Vulnerability Scanner Dashboard</h2>
  <div class="row">
    <input id="targetPath" value="/home/susheel/ai-vuln-scanner/tests/vulnerable_targets/demo_app" />
    <input id="targetUrl" placeholder="Optional ZAP URL (e.g. [http://127.0.0.1:8000](http://127.0.0.1:8000))" />
    <button onclick="startScan()">Start Scan</button>
    <button class="secondary" onclick="loadScans()">Refresh Scans</button>
  </div>
  <div id="counts" class="row"></div>
  <div id="scans"></div>
  <div id="findings"></div>
  <script>
    async function startScan() {
      const target_path = document.getElementById('targetPath').value.trim();
      const target_url = document.getElementById('targetUrl').value.trim() || null;
      const res = await fetch('/scans', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ target_path, target_url })
      });
      const data = await res.json();
      alert('Scan queued: ' + JSON.stringify(data));
      loadScans();
    }
    
async function deleteScan(scanId) {
  const res = await fetch(`/scans/${scanId}`, { method: "DELETE" });
  if (!res.ok) {
    alert(await res.text());
    return;
  }
  await loadScans();
}

async function loadScans() {
      const scans = await (await fetch('/scans')).json();
      document.getElementById('scans').innerHTML = '<div class="card"><b>Recent Scans</b><br/>' +
        scans.map(s => `<div style="margin-top:6px">
          <span class="badge">#${s.id}</span> ${s.status} — ${s.target_path} (${s.findings_count} findings)
          <button onclick="loadScan(${s.id})">Inspect</button>
        </div>`).join('') + '</div>';
    }
    async function loadScan(id) {
      const data = await (await fetch('/scans/' + id)).json();
      const sevMap = {};
      (data.findings || []).forEach(f => sevMap[f.severity] = (sevMap[f.severity] || 0) + 1);
      document.getElementById('counts').innerHTML = Object.entries(sevMap)
        .map(([k,v]) => `<span class="badge">${k}: ${v}</span>`).join('');
      document.getElementById('findings').innerHTML = (data.findings || []).map(f => `
        <div class="card">
          <span class="badge">${f.tool}</span> <span class="badge">${f.severity}</span> <b>${f.title}</b><br/>
          <small>${f.file_path}:${f.line_number}</small>
          <p>${f.description || ''}</p>
          <button onclick="genPatch(${data.scan_id}, ${f.id})">Generate & Save Patch</button>
          ${(f.patches || []).map(p => `
            <div style="margin-top:8px">
              <span class="badge">Patch #${p.id} (${p.status})</span>
              <button class="secondary" onclick="previewPatch(${p.id}, ${data.scan_id})">Dry-Run Check</button>
              <button onclick="applyPatch(${p.id}, ${data.scan_id})">Apply Git Diff</button>
              <pre>${p.patch_diff || ''}</pre>
            </div>
          `).join('')}
        </div>
      `).join('');
    }
    async function genPatch(scanId, findingId) {
      await fetch(`/scans/${scanId}/findings/${findingId}/patch`, { method: 'POST' });
      loadScan(scanId);
    }
    async function previewPatch(patchId, scanId) {
      const res = await (await fetch(`/patches/${patchId}/preview`, { method: 'POST' })).json();
      alert(JSON.stringify(res));
      loadScan(scanId);
    }
    async function applyPatch(patchId, scanId) {
      const res = await (await fetch(`/patches/${patchId}/apply`, { method: 'POST' })).json();
      alert(JSON.stringify(res));
      loadScan(scanId);
    }
    loadScans();
  </script>
</body>
</html>"""
