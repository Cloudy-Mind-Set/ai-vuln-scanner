import re
import subprocess
from pathlib import Path

def sanitize_unified_diff(diff_text: str) -> str:
    cleaned = diff_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n", "", cleaned)
        cleaned = re.sub(r"\n```$", "", cleaned)
    if not cleaned.endswith("\n"):
        cleaned += "\n"
    return cleaned

def normalize_diff_paths(
    repo_root: Path, diff_text: str, fallback_file: str | None = None
) -> tuple[str, list[str]]:
    repo_root = repo_root.resolve()
    targets = set()
    new_lines = []

    def to_rel(raw_path: str) -> str:
        raw_path = raw_path.strip()
        if raw_path.startswith("a/") or raw_path.startswith("b/"):
            raw_path = raw_path[2:]
        if ".." in Path(raw_path).parts:
            raise ValueError(f"Unsafe diff path rejected: {raw_path}")

        if raw_path.startswith("/"):
            resolved = Path(raw_path).resolve()
            if repo_root not in resolved.parents and resolved != repo_root:
                raise ValueError(f"Diff escapes repo root: {raw_path}")
            return resolved.relative_to(repo_root).as_posix()

        # Handle repo-relative path or parent-prefixed path (e.g. tests/vulnerable_targets/demo_app/app.py)
        candidate = (repo_root / raw_path).resolve()
        if (repo_root in candidate.parents or candidate == repo_root) and candidate.exists():
            return candidate.relative_to(repo_root).as_posix()

        # Fallback: match by basename inside repo_root
        by_name = repo_root / Path(raw_path).name
        if by_name.exists():
            return by_name.relative_to(repo_root).as_posix()

        return raw_path

    has_headers = any(
        line.startswith("--- ") or line.startswith("+++ ")
        for line in diff_text.splitlines()
    )

    if not has_headers and fallback_file:
        rel = to_rel(fallback_file)
        targets.add(rel)
        new_lines.extend([f"--- a/{rel}", f"+++ b/{rel}"])

    for line in diff_text.splitlines():
        if line.startswith("--- "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                new_lines.append(line)
            else:
                rel = to_rel(raw)
                new_lines.append(f"--- a/{rel}")
        elif line.startswith("+++ "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                new_lines.append(line)
            else:
                rel = to_rel(raw)
                targets.add(rel)
                new_lines.append(f"+++ b/{rel}")
        else:
            new_lines.append(line)

    if not targets:
        raise ValueError("No valid target file found in unified diff (expected '+++ b/...').")

    return "\n".join(new_lines) + "\n", sorted(targets)


def hydrate_redacted_lines(repo_root: Path, diff_text: str, targets: list[str]) -> str:
    if "***REDACTED***" not in diff_text or not targets:
        return diff_text
    target_file = repo_root / targets[0]
    if not target_file.exists():
        return diff_text
    file_lines = target_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    out = []
    cur_line = None
    for line in diff_text.splitlines():
        m = re.match(r"^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@", line)
        if m:
            cur_line = int(m.group(1))
            out.append(line)
        elif line.startswith("-") and not line.startswith("---") and "***REDACTED***" in line and cur_line is not None:
            if 1 <= cur_line <= len(file_lines):
                out.append("-" + file_lines[cur_line - 1])
            else:
                out.append(line)
            cur_line += 1
        elif (line.startswith(" ") or (line.startswith("-") and not line.startswith("---"))) and cur_line is not None:
            out.append(line)
            cur_line += 1
        else:
            out.append(line)
    return "\n".join(out) + "\n"

def apply_git_diff_safely(
    target_path: str,
    diff_text: str,
    check_only: bool = False,
    fallback_file: str | None = None,
) -> dict:
    repo_root = Path(target_path).resolve()
    if not (repo_root / ".git").exists():
        return {"ok": False, "error": f"Target is not a git repository: {repo_root}"}

    cleaned_diff = sanitize_unified_diff(diff_text)
    try:
        normalized_diff, targets = normalize_diff_paths(
            repo_root, cleaned_diff, fallback_file=fallback_file
        )
        normalized_diff = hydrate_redacted_lines(repo_root, normalized_diff, targets)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    check_proc = subprocess.run(
        ["git", "apply", "--check", "--whitespace=nowarn", "-"],
        cwd=str(repo_root),
        input=normalized_diff,
        text=True,
        capture_output=True,
    )
    if check_proc.returncode != 0:
        return {
            "ok": False,
            "targets": targets,
            "error": check_proc.stderr.strip() or "git apply --check failed",
        }

    if check_only:
        return {"ok": True, "targets": targets, "message": "Dry-run check passed"}

    apply_proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=str(repo_root),
        input=normalized_diff,
        text=True,
        capture_output=True,
    )
    if apply_proc.returncode != 0:
        return {
            "ok": False,
            "targets": targets,
            "error": apply_proc.stderr.strip() or "git apply failed",
        }

    return {"ok": True, "targets": targets, "message": "Patch applied cleanly"}
