import hashlib
import json
import os
import shutil
import subprocess
import tempfile

def make_fingerprint(tool: str, file_path: str, line: int, title: str) -> str:
    raw = f"{tool}:{file_path}:{line}:{title}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]

def run_gitleaks(target_path: str) -> list[dict]:
    findings = []
    if not shutil.which("gitleaks"):
        return findings
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = tmp.name
    try:
        subprocess.run(
            ["gitleaks", "detect", "--source", target_path, "--no-git", "--report-format", "json", "--report-path", report_path],
            capture_output=True, text=True,
        )
        if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
            with open(report_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f) or []
            for item in data:
                fp = item.get("File", "")
                line = item.get("StartLine", 0)
                title = f"Secret Detected: {item.get('RuleID', 'unknown')}"
                findings.append({
                    "tool": "gitleaks",
                    "severity": "CRITICAL",
                    "title": title,
                    "file_path": fp,
                    "line_number": line,
                    "description": item.get("Description", "Hardcoded secret found"),
                    "fingerprint": make_fingerprint("gitleaks", fp, line, title),
                    "raw_data": {"rule": item.get("RuleID"), "match_redacted": "***REDACTED***"},
                })
    finally:
        if os.path.exists(report_path):
            os.remove(report_path)
    return findings

def run_semgrep(target_path: str) -> list[dict]:
    findings = []
    if not shutil.which("semgrep"):
        return findings
    proc = subprocess.run(
        ["semgrep", "scan", "--config", "p/default", "--no-git-ignore", "--json", "--quiet", target_path],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout or "{}")
        for item in data.get("results", []):
            extra = item.get("extra", {})
            sev = str(extra.get("severity", "INFO")).upper()
            if sev == "ERROR":
                sev = "HIGH"
            elif sev == "WARNING":
                sev = "MEDIUM"
            fp = item.get("path", "")
            line = item.get("start", {}).get("line", 0)
            title = item.get("check_id", "semgrep-issue")
            findings.append({
                "tool": "semgrep",
                "severity": sev,
                "title": title,
                "file_path": fp,
                "line_number": line,
                "description": extra.get("message", ""),
                "fingerprint": make_fingerprint("semgrep", fp, line, title),
                "raw_data": {"metadata": extra.get("metadata", {})},
            })
    except json.JSONDecodeError:
        pass
    return findings

def run_trivy_fs(target_path: str) -> list[dict]:
    findings = []
    if not shutil.which("trivy"):
        return findings
    proc = subprocess.run(
        ["trivy", "fs", "--format", "json", "--quiet", target_path],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout or "{}")
        for result in data.get("Results", []):
            target = result.get("Target", "")
            for vuln in result.get("Vulnerabilities", []) or []:
                title = f"{vuln.get('VulnerabilityID')}: {vuln.get('PkgName')}"
                findings.append({
                    "tool": "trivy",
                    "severity": str(vuln.get("Severity", "UNKNOWN")).upper(),
                    "title": title,
                    "file_path": target,
                    "line_number": 0,
                    "description": f"Installed: {vuln.get('InstalledVersion')} | Fixed: {vuln.get('FixedVersion', 'N/A')} | {vuln.get('Title', '')}",
                    "fingerprint": make_fingerprint("trivy", target, 0, title),
                    "raw_data": {"cve": vuln.get("VulnerabilityID"), "pkg": vuln.get("PkgName")},
                })
    except json.JSONDecodeError:
        pass
    return findings

def run_checkov(target_path: str) -> list[dict]:
    findings = []
    if not shutil.which("checkov"):
        return findings
    proc = subprocess.run(
        ["checkov", "-d", target_path, "--quiet", "--compact", "-o", "json"],
        capture_output=True, text=True,
    )
    try:
        raw = json.loads(proc.stdout or "{}")
        blocks = raw if isinstance(raw, list) else [raw]
        for block in blocks:
            failed = block.get("results", {}).get("failed_checks", []) or []
            for chk in failed:
                check_id = chk.get("check_id", "CKV_UNKNOWN")
                name = chk.get("check_name", "IaC misconfiguration")
                fp = chk.get("file_path", "").lstrip("/")
                line_range = chk.get("file_line_range") or [0]
                line = line_range[0] if line_range else 0
                sev = str(chk.get("severity") or "MEDIUM").upper()
                title = f"{check_id}: {name}"
                findings.append({
                    "tool": "checkov",
                    "severity": sev,
                    "title": title,
                    "file_path": fp,
                    "line_number": line,
                    "description": chk.get("guideline") or name,
                    "fingerprint": make_fingerprint("checkov", fp, line, title),
                    "raw_data": {"check_id": check_id, "resource": chk.get("resource")},
                })
    except json.JSONDecodeError:
        pass
    return findings

def run_zap_baseline(target_url: str | None) -> list[dict]:
    findings = []
    if not target_url or os.getenv("ENABLE_ZAP_SCAN", "true").lower() in ("0", "false", "no"):
        return findings
    timeout_sec = int(os.getenv("ZAP_TIMEOUT_SEC", "120"))
    with tempfile.TemporaryDirectory() as tmpdir:
        report_file = "zap_report.json"
        if shutil.which("docker"):
            cmd = [
                "docker", "run", "--rm", "-v", f"{tmpdir}:/zap/wrk:rw",
                "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py",
                "-t", target_url, "-m", "1", "-J", report_file,
            ]
        elif shutil.which("zap-baseline.py"):
            cmd = ["zap-baseline.py", "-t", target_url, "-m", "1", "-J", os.path.join(tmpdir, report_file)]
        else:
            return findings

        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
        except (subprocess.TimeoutExpired, OSError):
            return findings
        report_path = os.path.join(tmpdir, report_file)
        if os.path.exists(report_path):
            with open(report_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f) or {}
            for site in data.get("site", []) or []:
                for alert in site.get("alerts", []) or []:
                    risk_code = str(alert.get("riskcode", "0"))
                    sev = {"3": "HIGH", "2": "MEDIUM", "1": "LOW"}.get(risk_code, "INFO")
                    title = f"ZAP: {alert.get('name', 'Alert')}"
                    instances = alert.get("instances", []) or [{}]
                    uri = instances[0].get("uri", target_url)
                    findings.append({
                        "tool": "zap",
                        "severity": sev,
                        "title": title,
                        "file_path": uri,
                        "line_number": 0,
                        "description": alert.get("desc", ""),
                        "fingerprint": make_fingerprint("zap", uri, 0, title),
                        "raw_data": {"plugin_id": alert.get("pluginid"), "solution": alert.get("solution")},
                    })
    return findings
