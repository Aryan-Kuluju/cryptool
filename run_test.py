#!/usr/bin/env python3
"""Run the project's test suite.

Usage:
  python run_test.py           # runs pytest -q
  python run_test.py -k expr   # forwards args to pytest
"""
import sys
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path


def run_pytest_and_report(argv: list[str] | None = None) -> int:
    argv = list(argv or sys.argv[1:])
    junit_path = Path("tests") / "junit_report.xml"
    junit_path.parent.mkdir(parents=True, exist_ok=True)

    # default pytest args: quiet and junitxml output
    if not argv:
        argv = ["-q"]
    cmd = [sys.executable, "-m", "pytest"] + argv + [f"--junitxml={junit_path}"]
    print("Running tests:", " ".join(cmd))
    proc = subprocess.run(cmd)
    rc = proc.returncode

    # parse junit xml and present academic-ready report
    if junit_path.exists():
        tree = ET.parse(junit_path)
        root = tree.getroot()

        rows = []
        passed = failed = skipped = 0
        for testcase in root.iter("testcase"):
            name = testcase.attrib.get("name")
            classname = testcase.attrib.get("classname", "")
            time = testcase.attrib.get("time", "")
            status = "passed"
            msg = ""
            # failure or error
            failure = testcase.find("failure")
            error = testcase.find("error")
            skip = testcase.find("skipped")
            if failure is not None:
                status = "FAILED"
                msg = failure.attrib.get("message", failure.text or "").strip()
                failed += 1
            elif error is not None:
                status = "ERROR"
                msg = error.attrib.get("message", error.text or "").strip()
                failed += 1
            elif skip is not None:
                status = "SKIPPED"
                msg = skip.attrib.get("message", skip.text or "").strip()
                skipped += 1
            else:
                passed += 1

            rows.append((classname, name, status, time, msg))

        # print header
        print("\nTest Report:\n")
        print(f"Total: {passed + failed + skipped}\n  Passed: {passed}\n  Failed: {failed}\n  Skipped: {skipped}\n")

        # detailed table
        for cls, name, status, time, msg in rows:
            print(f"- {cls}.{name} : {status} ({time}s)")
            if msg:
                print(f"    -> {msg}")

        # write a concise file
        out_file = Path("tests") / "test_summary.txt"
        with open(out_file, "w") as f:
            f.write(f"Total: {passed + failed + skipped}\nPassed: {passed}\nFailed: {failed}\nSkipped: {skipped}\n\n")
            for cls, name, status, time, msg in rows:
                f.write(f"{cls}.{name}\t{status}\t{time}s\n")
                if msg:
                    f.write(f"\t{msg}\n")

        print(f"\nSummary written to: {out_file}\nJUnit XML: {junit_path}\n")
    else:
        print("JUnit report not found; pytest may have failed before generating report.")

    return rc


if __name__ == "__main__":
    rc = run_pytest_and_report()
    raise SystemExit(rc)
