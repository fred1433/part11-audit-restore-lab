#!/usr/bin/env python3
"""Check that the naive run failed exactly where the scenarios say, and nowhere else.

Reads the verbose pg_prove output of the naive run and writes out/tests/reproduction.json.
Expected: the 'untouched record verifies' assertions fail (the false alarm), while the controls
and the 'real alteration is still caught' assertions pass.
"""
import json
import re
import sys
from pathlib import Path

EXPECTED = {  # file prefix: (assertions that must fail, assertions that must pass)
    "URS-11": ({2, 3}, {1, 4}),
    "URS-12": ({3}, {1, 2, 4}),
    "URS-13": ({1, 2}, {3, 4}),
}


def parse(path):
    results, current = {}, None
    for line in Path(path).read_text().splitlines():
        m = re.match(r"^(tests/\S+\.sql) \.\.", line)
        if m:
            current = Path(m.group(1)).name[:6]
            results[current] = {}
            line = line[m.end():].strip()
        m = re.match(r"^(not ok|ok) (\d+) - (.*)$", line.strip())
        if m and current:
            results[current][int(m.group(2))] = (m.group(1) == "ok", m.group(3))
    return results


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).exists():
        sys.exit("usage: check_reproduction.py <verbose pg_prove output of the naive run>")
    results = parse(sys.argv[1])
    report, problems = {}, []
    for key, (must_fail, must_pass) in EXPECTED.items():
        got = results.get(key, {})
        failed = {n for n, (ok, _) in got.items() if not ok}
        passed = {n for n, (ok, _) in got.items() if ok}
        as_expected = failed == must_fail and must_pass <= passed
        if not as_expected:
            problems.append(f"{key}: failed {sorted(failed)}, expected {sorted(must_fail)}")
        report[key] = {
            "as_expected": as_expected,
            "failed": [got[n][1] for n in sorted(failed)],
            "passed": [got[n][1] for n in sorted(passed)],
        }
    out = Path(sys.argv[1]).with_name("reproduction.json")
    out.write_text(json.dumps(report, indent=2) + "\n")
    if problems:
        print("reproduction did not behave as expected:\n  " + "\n  ".join(problems), file=sys.stderr)
        sys.exit(1)
    for key, r in report.items():
        print(f"  {key} naive: {len(r['failed'])} red as expected, {len(r['passed'])} green", file=sys.stderr)


if __name__ == "__main__":
    main()
