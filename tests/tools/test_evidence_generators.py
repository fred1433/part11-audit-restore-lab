"""The matrix and the drill report must never print PASS without the evidence behind it.

Run: python3 -m unittest discover -s tests/tools   (part of `make test`)
LAB_SCRIPTS=<dir> runs the same checks against other copies of the generators.
Fixtures include the invalid pg_prove output a reviewer fed to the first version of the
matrix builder, which printed "pgTAP 1/1 | PASS" for it.
"""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPTS = Path(os.environ.get("LAB_SCRIPTS", Path(__file__).resolve().parents[2] / "scripts"))
TRIALS = ["D-01", "D-02", "D-03", "D-04", "D-05", "D-06", "D-07", "D-08", "D-09", "D-09-T",
          "D-10", "D-10-T", "D-11", "D-12", "D-12-T", "D-14", "D-14-R", "D-15", "D-16", "D-13"]
REQS = textwrap.dedent("""\
    requirements:
      - id: URS-01
        title: Append-only
        status: tested
        evidence: tests/pgtap/URS-01_append_only.sql
        needs: {pgtap: URS-01_append_only}
      - id: URS-16
        title: Restore drill
        status: tested
        evidence: scripts/restore_drill.sh
        needs: {drill: [D-01, D-05, D-09, D-09-T]}
    """)
GOOD_TAP = textwrap.dedent("""\
    tests/pgtap/URS-01_append_only.sql .. 
    1..2
    ok 1 - first
    ok 2 - second
    ok
    All tests successful.
    Files=1, Tests=2,  1 wallclock secs
    Result: PASS
    """)
ENV = "".join(f"{k}\tx\n" for k in ["started_utc", "finished_utc", "commit", "image", "source_server",
                                    "target_server", "pg_dump", "pg_restore", "dataset", "manifest_sha256",
                                    "dump_sha256", "catalog_reference_sha256"])


def results(ids):
    return "".join(f"{i}\tURS-16\ttrial\texpected\tobtained\tPASS\n" for i in ids)


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "requirements.yaml").write_text(REQS)
        (self.dir / "out" / "tests").mkdir(parents=True)
        (self.dir / "out" / "drill").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        (self.dir / rel).write_text(text)

    def matrix(self):
        p = subprocess.run([sys.executable, str(SCRIPTS / "build_matrix.py")], cwd=self.dir,
                           capture_output=True, text=True, env={**os.environ, "LAB_OUT": "out"})
        return p.returncode, (self.dir / "out" / "traceability-matrix.md").read_text()

    def row(self, text, rid):
        line = next(l for l in text.splitlines() if l.startswith(f"| {rid} |"))
        return line.rsplit("|", 2)[-2].strip()

    def report(self, d):
        p = subprocess.run([sys.executable, str(SCRIPTS / "write_drill_report.py"), str(d)],
                           capture_output=True, text=True)
        return p.returncode, (d / "restore-drill-report.md").read_text()


class MatrixTests(Case):
    def test_complete_evidence_passes(self):
        self.write("out/tests/suite.tap", GOOD_TAP)
        self.write("out/drill/env.tsv", ENV)
        self.write("out/drill/results.tsv", results(["D-01", "D-05", "D-09", "D-09-T"]))
        rc, text = self.matrix()
        self.assertEqual((self.row(text, "URS-01"), self.row(text, "URS-16"), rc), ("PASS", "PASS", 0))

    def test_reviewer_invalid_tap_is_not_pass(self):
        # plan of 99, one assertion, the file died, the run ended with Result: FAIL
        self.write("out/tests/suite.tap", "tests/pgtap/URS-01_append_only.sql .. \n1..99\nok 1 - one assertion\n"
                   "Dubious, test returned 3\nFailed 98/99 subtests\n\nTest Summary Report\n-------------------\n"
                   "Result: FAIL\n")
        self.write("out/drill/results.tsv", results(["D-01", "D-05", "D-09", "D-09-T"]))
        rc, text = self.matrix()
        self.assertNotEqual(self.row(text, "URS-01"), "PASS")
        self.assertNotEqual(rc, 0)

    def test_header_without_assertions_is_not_pass(self):
        self.write("out/tests/suite.tap", "tests/pgtap/URS-01_append_only.sql .. \n1..0\nok\nAll tests successful.\nResult: PASS\n")
        self.write("out/drill/results.tsv", results(["D-01", "D-05", "D-09", "D-09-T"]))
        rc, text = self.matrix()
        self.assertNotEqual(self.row(text, "URS-01"), "PASS")
        self.assertNotEqual(rc, 0)

    def test_run_without_result_line_is_not_pass(self):
        self.write("out/tests/suite.tap", GOOD_TAP.replace("Result: PASS\n", ""))
        self.write("out/drill/results.tsv", results(["D-01", "D-05", "D-09", "D-09-T"]))
        rc, text = self.matrix()
        self.assertNotEqual(self.row(text, "URS-01"), "PASS")

    def test_one_arbitrary_drill_line_is_not_pass(self):
        # a single line that claims PASS for URS-16 without any of the trials it needs
        self.write("out/tests/suite.tap", GOOD_TAP)
        self.write("out/drill/results.tsv", "X\tURS-16, URS-19\tanything\t\t\tPASS\n")
        rc, text = self.matrix()
        self.assertNotEqual(self.row(text, "URS-16"), "PASS")
        self.assertNotEqual(rc, 0)


    def test_drill_results_without_environment_are_not_pass(self):
        # a reviewer's forged results.tsv, every trial PASS, with no env.tsv: 0 "not PASS" before
        self.write("out/tests/suite.tap", GOOD_TAP)
        self.write("out/drill/results.tsv", results(["D-01", "D-05", "D-09", "D-09-T"]))
        rc, text = self.matrix()
        self.assertEqual(self.row(text, "URS-16"), "INCOMPLETE")
        self.assertNotEqual(rc, 0)


class ReportTests(Case):
    def test_empty_run_is_not_pass(self):
        d = self.dir / "out" / "drill"
        for f in ("env.tsv", "steps.tsv", "results.tsv", "observations.tsv"):
            self.write(f"out/drill/{f}", "")
        rc, text = self.report(d)
        self.assertNotIn("**PASS**", text)
        self.assertNotEqual(rc, 0)

    def test_missing_trial_is_not_pass(self):
        d = self.dir / "out" / "drill"
        self.write("out/drill/env.tsv", ENV)
        self.write("out/drill/steps.tsv", "")
        self.write("out/drill/observations.tsv", "")
        self.write("out/drill/results.tsv", results([t for t in TRIALS if t != "D-11"]))
        rc, text = self.report(d)
        self.assertNotIn("**PASS**", text)
        self.assertNotEqual(rc, 0)

    def test_complete_run_passes(self):
        d = self.dir / "out" / "drill"
        self.write("out/drill/env.tsv", ENV)
        self.write("out/drill/steps.tsv", "")
        self.write("out/drill/observations.tsv", "")
        self.write("out/drill/results.tsv", results(TRIALS))
        rc, text = self.report(d)
        self.assertIn("**PASS**", text)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
