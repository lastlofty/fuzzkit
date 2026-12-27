"""Sanity check: the demo project's own regression tests pass as shipped."""

import os
import subprocess
import sys
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-parser"


def test_demo_project_tests_pass(tmp_path: Path):
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests",
        ],
        cwd=str(DEMO_DIR),
        env=env,
        text=True,
        capture_output=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "passed" in result.stdout
