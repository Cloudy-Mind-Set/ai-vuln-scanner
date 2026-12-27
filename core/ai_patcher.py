import os
import json
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from google.genai import types
from core.redactor import redact_secrets

ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

def read_code_slice(target_path: str, file_path: str, line_number: int, context: int = 8) -> str:
    full_path = file_path if os.path.isabs(file_path) else os.path.join(target_path, file_path)
    if not os.path.exists(full_path):
        return ""
    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    if line_number <= 0:
        return "".join(lines[:40])
    start = max(0, line_number - context - 1)
    end = min(len(lines), line_number + context)
    numbered = [f"{i+1}: {lines[i]}" for i in range(start, end)]
    return "".join(numbered)

def generate_patch(target_path: str, finding: dict) -> dict:
    load_dotenv(dotenv_path=ENV_PATH, override=True)
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
        return {"error": f"GEMINI_API_KEY not configured in {ENV_PATH}"}

    raw_snippet = read_code_slice(
        target_path,
        finding.get("file_path", ""),
        finding.get("line_number", 0),
    )
    safe_snippet = redact_secrets(raw_snippet)

    prompt = (
        "You are a senior AppSec engineer. Analyze this vulnerability finding and return ONLY valid JSON.\n\n"
        f"Tool: {finding.get('tool')}\n"
        f"Severity: {finding.get('severity')}\n"
        f"Title: {finding.get('title')}\n"
        f"File: {finding.get('file_path')} (line {finding.get('line_number')})\n"
        f"Description: {finding.get('description')}\n\n"
        "Redacted Code Context:\n"
        f"---\n{safe_snippet}\n---\n\n"
        "Return JSON with exactly these keys:\n"
        '{"is_false_positive": false, "risk_summary": "short 1-2 sentence explanation", '
        '"fix_steps": "brief explanation of how to fix", "patch_diff": "unified git diff or exact replacement code"}'
    )

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(response_mime_type="application/json"),
    )
    try:
        result = json.loads(response.text)
    except json.JSONDecodeError:
        result = {"raw_response": response.text}
    result["redacted_snippet_sent"] = safe_snippet
    return result
