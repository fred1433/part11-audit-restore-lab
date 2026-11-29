"""Strict readers for the evidence files of one run (used by build_matrix.py and its tests)."""
import json
import re
from pathlib import Path

HEADER = re.compile(r"^(tests/\S+\.sql) \.+ ?(.*)$")
TEST = re.compile(r"^(not ok|ok) (\d+)(?: |$)")
PLAN = re.compile(r"^1\.\.(\d+)")


def pg_prove(path):
    """Parse verbose pg_prove output.

    Returns (files, result): files maps a test file stem to {"plan", "tests", "status", "notes"};
    result is the final 'Result:' word, or None when the run did not end normally.
    """
    files, cur, result = {}, None, None
    p = Path(path)
    if not p.exists():
        return files, None
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.rstrip()
        m = HEADER.match(line)
        if m:
            cur = {"plan": None, "tests": {}, "status": None, "notes": []}
            files[Path(m.group(1)).stem] = cur
            line = m.group(2).strip()
            if not line:
                continue
        if line.startswith("Result: "):
            result = line[len("Result: "):].strip()
            cur = None
            continue
        if cur is None:
            continue
        s = line.strip()
        if PLAN.match(s) and cur["plan"] is None and not cur["tests"]:
            cur["plan"] = int(PLAN.match(s).group(1))
        elif TEST.match(s):
            t = TEST.match(s)
            n = int(t.group(2))
            cur["tests"].setdefault(n, []).append(t.group(1) == "ok")
        elif s == "ok" or s.startswith("skipped"):
            cur["status"] = s
        elif s.startswith(("Failed ", "Dubious", "No subtests run", "Parse errors", "No plan found")):
            cur["status"] = cur["status"] or "failed"
            cur["notes"].append(s)
        elif s in ("Test Summary Report", "All tests successful."):
            cur = None
    return files, result


def file_verdict(f, run_result):
    """PASS only for a complete, normally ended file in a run that ended with Result: PASS."""
    if f is None:
        return "INCOMPLETE", "no result for this file"
    n = f["plan"]
    if not n:
        return "FAIL", "no plan, or a plan of 0 tests"
    numbers = sorted(f["tests"])
    if numbers != list(range(1, n + 1)) or any(len(v) != 1 for v in f["tests"].values()):
        return "FAIL", f"plan 1..{n} but tests {numbers[:3]}{'...' if len(numbers) > 3 else ''} were reported"
    failed = [k for k, v in f["tests"].items() if not v[0]]
    if failed:
        return "FAIL", f"{len(failed)} of {n} assertions failed"
    if f["notes"] or f["status"] != "ok":
        return "FAIL", "; ".join(f["notes"]) or "the file did not end normally"
    if run_result != "PASS":
        return "INCOMPLETE", f"the pg_prove run ended with {run_result or 'no Result line'}"
    return "PASS", f"pgTAP {n}/{n}"


def tsv(path, n):
    rows, p = [], Path(path)
    if not p.exists():
        return rows
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            parts = line.split("\t")
            rows.append(parts + [""] * (n - len(parts)))
    return rows


def json_file(path):
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
