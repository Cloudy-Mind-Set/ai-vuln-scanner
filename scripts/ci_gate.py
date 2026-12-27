import os
import sys
import time
import urllib.request
import json

API_URL = os.getenv("SCANNER_API_URL", "http://127.0.0.1:8000")
TARGET_PATH = os.getenv("TARGET_PATH", "/app")
TIMEOUT_SEC = int(os.getenv("SCAN_TIMEOUT_SEC", "300"))

def req_json(method: str, path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    r = urllib.request.Request(f"{API_URL}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode())

def main():
    job = req_json("POST", "/scans", {"target_path": TARGET_PATH})
    scan_id = job["scan_id"]
    print(f"Queued scan #{scan_id} for {TARGET_PATH}")

    deadline = time.time() + TIMEOUT_SEC
    scan = {}
    while time.time() < deadline:
        scan = req_json("GET", f"/scans/{scan_id}")
        status = scan.get("status")
        if status in ("COMPLETED", "FAILED"):
            break
        time.sleep(5)

    if scan.get("status") != "COMPLETED":
        print(f"Scan #{scan_id} did not complete cleanly: {scan.get('status')}", file=sys.stderr)
        sys.exit(2)

    findings = scan.get("findings", [])
    blockers = [f for f in findings if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")]
    print(f"Total findings: {len(findings)} | Blockers (CRITICAL/HIGH): {len(blockers)}")

    for b in blockers:
        print(f"  [{b.get('severity')}] {b.get('tool')} - {b.get('title')} ({b.get('file_path')}:{b.get('line_number')})")

    if blockers:
        print("CI GATE FAILED: CRITICAL or HIGH vulnerabilities detected.", file=sys.stderr)
        sys.exit(1)

    print("CI GATE PASSED.")

if __name__ == "__main__":
    main()
