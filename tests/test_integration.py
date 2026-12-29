"""End-to-end tests against the real Docker backend.

These tests build the sandbox image (cached across runs), fuzz the demo
project, triage the findings, generate reports and exercise regression
detection.  They are marked ``docker`` and ``slow``; run them with::

    pytest -m docker

Environment variables ``FUZZKIT_TEST_RUN_SECONDS`` (default 20) and
``FUZZKIT_TEST_WORKERS`` (default 2) tune the fuzzing budget; the acceptance
run uses ``300`` seconds and ``4`` workers.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from fuzzkit.config import FuzzkitConfig
from fuzzkit.runner.docker import DockerBackend, docker_available

pytestmark = [
    pytest.mark.docker,
    pytest.mark.slow,
    pytest.mark.skipif(not docker_available(), reason="Docker daemon is not available"),
]

_THIS_DIR = Path(__file__).resolve().parent
# Reuse the fixtures/helpers without importing them as pytest plugins.
sys.path.insert(0, str(_THIS_DIR))
from conftest import DEMO_DIR  # noqa: E402

RUN_SECONDS = int(os.environ.get("FUZZKIT_TEST_RUN_SECONDS", "20"))
WORKERS = int(os.environ.get("FUZZKIT_TEST_WORKERS", "2"))

# The three inputs at the heart of the seeded bugs; delta debugging should
# reduce every crash artifact to exactly one of these.
MINIMAL_EMPTY_EXTENDED = b"PKT\x07\x00"  # BUG 1: empty extended payload
MINIMAL_RATIO_ZERO = b"PKT\x09\x01\x00"  # BUG 2: zero ratio scale
MINIMAL_TRAILING_ESCAPE = b"\\"  # BUG 3: trailing backslash


@dataclass
class FuzzedDemo:
    project: Path
    init_output: str
    run_output: str


def run_cli(
    project: Path, *args: str, timeout: float = 300.0
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update({"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"})
    return subprocess.run(
        [sys.executable, "-m", "fuzzkit", *args],
        cwd=str(project),
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _combined(result: subprocess.CompletedProcess[str]) -> str:
    return (result.stdout or "") + (result.stderr or "")


def _copy_demo(destination: Path) -> Path:
    shutil.copytree(
        DEMO_DIR,
        destination,
        ignore=shutil.ignore_patterns(
            ".fuzzkit", "fuzzkit.yaml", "__pycache__", ".pytest_cache", "*.pyc"
        ),
    )
    return destination


def _index(project: Path) -> dict[str, dict]:
    path = project / ".fuzzkit" / "crashes" / "index.json"
    return json.loads(path.read_text(encoding="utf-8"))["crashes"]


def _run_meta(project: Path, run_id: str) -> dict:
    return json.loads(
        (project / ".fuzzkit" / "runs" / run_id / "meta.json").read_text(encoding="utf-8")
    )


@pytest.fixture(scope="module")
def fuzzed_demo(tmp_path_factory: pytest.TempPathFactory) -> FuzzedDemo:
    """Initialise and fuzz one copy of the demo project for the whole module."""
    # Keep the directory name "vulnerable-parser": the sandbox image tag
    # includes the project directory name, so copies made from this fixture
    # reuse the cached image instead of rebuilding it.
    project = _copy_demo(tmp_path_factory.mktemp("fuzzed") / "vulnerable-parser")

    init = run_cli(project, "init", ".", timeout=120)
    assert init.returncode == 0, _combined(init)
    assert (project / "fuzzkit.yaml").is_file()
    assert (project / ".fuzzkit" / "targets" / "decode-escapes.py").is_file()
    assert (project / ".fuzzkit" / "targets" / "parse-packet.py").is_file()

    run = run_cli(
        project,
        "run",
        "--time",
        f"{RUN_SECONDS}s",
        "--workers",
        str(WORKERS),
        "--backend",
        "docker",
        timeout=RUN_SECONDS * 4 + 240,
    )
    assert run.returncode == 0, _combined(run)
    return FuzzedDemo(project=project, init_output=_combined(init), run_output=_combined(run))


def test_fuzzing_run_finds_all_three_seeded_bugs(fuzzed_demo: FuzzedDemo):
    project = fuzzed_demo.project
    output = fuzzed_demo.run_output

    # init selected both public functions without any manual edits.
    assert "decode-escapes" in fuzzed_demo.init_output
    assert "parse-packet" in fuzzed_demo.init_output

    # The fuzzing run found and minimised all three seeded bugs.
    crashes = _index(project)
    assert len(crashes) == 3, list(crashes.values())
    by_signature = {}
    for record in crashes.values():
        assert record["status"] == "open"
        assert record["input_size"] <= record["original_input_size"]
        assert record["minimized"] == (record["input_size"] < record["original_input_size"])
        assert record["worker_ids"], record
        assert record["regressed_at"] is None
        crash_run = record["runs"][-1]
        crash_dir = project / ".fuzzkit" / "runs" / crash_run / f"crash-{record['id']}"
        assert (crash_dir / "input").is_file()
        assert (crash_dir / "meta.json").is_file()
        by_signature.setdefault((record["target"], record["exception_type"]), []).append(record)

    # Two distinct crashes in parse_packet and one in decode_escapes.
    assert sorted((target, exc) for target, exc in by_signature) == [
        ("decode-escapes", "IndexError"),
        ("parse-packet", "IndexError"),
        ("parse-packet", "ZeroDivisionError"),
    ]

    # Every minimised input is the exact 1-minimal reproducer for its bug.
    stored = sorted(
        (
            project / ".fuzzkit" / "runs" / r["runs"][-1] / f"crash-{r['id']}" / "input"
        ).read_bytes()
        for r in crashes.values()
    )
    assert stored == sorted(
        [MINIMAL_EMPTY_EXTENDED, MINIMAL_RATIO_ZERO, MINIMAL_TRAILING_ESCAPE]
    )

    # Per-run metadata and statistics were written.
    run_id = crashes[next(iter(crashes))]["runs"][-1]
    run_meta = _run_meta(project, run_id)
    assert run_meta["kind"] == "fuzz"
    assert run_meta["status"] == "completed"
    assert run_meta["backend"] == "docker"
    assert run_meta["image"]
    assert len(run_meta["crashes"]) == 3
    assert run_meta["unreproduced"] == []
    stats = json.loads(
        (project / ".fuzzkit" / "runs" / run_meta["run_id"] / "stats.json").read_text(
            encoding="utf-8"
        )
    )
    assert stats["totals"]["crashes_unique"] == 3
    assert stats["totals"]["execs"] > 0
    assert stats["targets"]["parse-packet"]["max_cov"] > 0
    # The run output lists each unique crash and the repro hint.
    for crash_id in crashes:
        assert f"crash-{crash_id}" in output
    assert "No crashes found" not in output

    # Every crash reproduces with `fuzzkit repro`, with or without the prefix.
    for crash_id in crashes:
        repro = run_cli(project, "repro", crash_id, "--backend", "docker", timeout=120)
        assert repro.returncode == 0, _combined(repro)
        assert "Crash reproduced." in _combined(repro), _combined(repro)
    prefixed = run_cli(
        project, "repro", f"crash-{next(iter(crashes))}", "--backend", "docker", timeout=120
    )
    assert prefixed.returncode == 0, _combined(prefixed)

    # Reports include crashes, minimal inputs and coverage charts.
    report = run_cli(project, "report", "--run", run_id, timeout=60)
    assert report.returncode == 0, _combined(report)
    run_dir = project / ".fuzzkit" / "runs" / run_id
    markdown = (run_dir / "report.md").read_text(encoding="utf-8")
    html = (run_dir / "report.html").read_text(encoding="utf-8")
    assert "## Crashes in this run (3)" in markdown
    for crash_id in crashes:
        assert crash_id in markdown
        assert crash_id in html
    for crash in crashes.values():
        assert crash["exception_type"] in markdown
    assert "<svg" in html
    assert f"fuzzkit repro {next(iter(crashes))}" in markdown

    sarif = json.loads((run_dir / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    sarif_run = sarif["runs"][0]
    assert sarif_run["properties"]["runId"] == run_id
    assert len(sarif_run["results"]) == 3
    assert len(sarif_run["tool"]["driver"]["rules"]) == 3
    sarif_ids = {
        result["partialFingerprints"]["fuzzkitCrashId/v1"] for result in sarif_run["results"]
    }
    assert sarif_ids == set(crashes)
    for result in sarif_run["results"]:
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "src/vulnparser/parser.py"
        assert location["region"]["startLine"] > 0


def test_ci_detects_crashes_on_buggy_code_within_a_minute(fuzzed_demo: FuzzedDemo, tmp_path: Path):
    # Copy the already-fuzzed project (including its corpus and crash index).
    project = tmp_path / "vulnerable-parser"
    shutil.copytree(
        fuzzed_demo.project,
        project,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".work", ".build"),
    )
    assert len(_index(project)) == 3

    started = time.monotonic()
    result = run_cli(project, "ci", "--backend", "docker", "--report", timeout=120)
    elapsed = time.monotonic() - started
    output = _combined(result)

    assert result.returncode == 1, output
    assert elapsed < 60, f"CI took {elapsed:.1f}s"
    assert "CI failed: regression detected in target(s):" in output
    assert "CI passed" not in output

    # A CI run is recorded and its report was rendered.
    ci_runs = [
        run_id
        for run_id in (p.name for p in (project / ".fuzzkit" / "runs").iterdir())
        if _run_meta(project, run_id).get("kind") == "ci"
    ]
    assert len(ci_runs) == 1
    ci_meta = _run_meta(project, ci_runs[0])
    assert ci_meta["status"] == "failed"
    assert ci_meta["crashes"], ci_meta
    ci_dir = project / ".fuzzkit" / "runs" / ci_runs[0]
    assert (ci_dir / "report.md").is_file()
    assert (ci_dir / "report.html").is_file()
    ci_sarif = json.loads((ci_dir / "report.sarif").read_text(encoding="utf-8"))
    assert ci_sarif["runs"][0]["properties"]["kind"] == "ci"
    assert ci_sarif["runs"][0]["results"]
    report_md = (ci_dir / "report.md").read_text(encoding="utf-8")
    assert "| Kind | ci |" in report_md
    assert "Regression results" in report_md
    # Bugs are still open; none of them was ever fixed, so nothing regressed
    # in the "previously fixed" sense.
    after = _index(project)
    for crash_id, record in after.items():
        assert record["status"] == "open"
        assert record["regressed_at"] is None


def test_ci_passes_on_fixed_code_and_catches_regression(
    fuzzed_demo: FuzzedDemo, tmp_path: Path
):
    project = tmp_path / "vulnerable-parser"
    shutil.copytree(
        fuzzed_demo.project,
        project,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".work", ".build"),
    )
    crashes = _index(project)
    assert len(crashes) == 3
    crash_ids = set(crashes)

    parser_path = project / "src" / "vulnparser" / "parser.py"
    original = parser_path.read_text(encoding="utf-8")

    fixes = [
        (
            "        count = payload[0]  # BUG 1: empty extended payload -> IndexError\n",
            "        if not payload:\n"
            "            raise ParseError(\"empty extended payload\")\n"
            "        count = payload[0]\n",
        ),
        (
            "        scale = payload[0]\n"
            "        # BUG 2: scale == 0 is accepted and blows up with ZeroDivisionError.\n",
            "        scale = payload[0]\n"
            "        if scale == 0:\n"
            "            raise ParseError(\"ratio scale must be positive\")\n",
        ),
        (
            "        i += 1\n"
            "        esc = text[i]  # BUG 3: trailing backslash -> IndexError\n",
            "        i += 1\n"
            "        if i >= n:\n"
            "            raise ParseError(\"trailing backslash\")\n"
            "        esc = text[i]\n",
        ),
    ]
    fixed = original
    for old, new in fixes:
        assert old in fixed, f"fix pattern not found in demo parser: {old!r}"
        fixed = fixed.replace(old, new)
    parser_path.write_text(fixed, encoding="utf-8")

    # Clean (fixed) code: CI passes, marks every known crash as fixed and
    # completes well within the one minute budget.
    started = time.monotonic()
    passed = run_cli(project, "ci", "--backend", "docker", "--report", timeout=120)
    elapsed = time.monotonic() - started
    output = _combined(passed)
    assert passed.returncode == 0, output
    assert "CI passed" in output
    assert elapsed < 60, f"CI took {elapsed:.1f}s"

    records = _index(project)
    assert {cid for cid, r in records.items() if r["status"] == "fixed"} == crash_ids
    assert all(r["regressed_at"] is None for r in records.values())
    fixed_run_id = next(iter({r["fixed_at"] for r in records.values()}))
    meta = _run_meta(project, fixed_run_id)
    assert meta["kind"] == "ci"
    assert meta["status"] == "passed"
    assert set(meta["fixed"]) == crash_ids
    assert meta["regressed"] == []
    assert meta["crashes"] == []
    report_md = (project / ".fuzzkit" / "runs" / fixed_run_id / "report.md").read_text(
        encoding="utf-8"
    )
    assert "Fixed after regression" in report_md or "Fixed" in report_md
    # A passing CI run has no SARIF results, so Code Scanning closes the alerts.
    fixed_sarif = json.loads(
        (project / ".fuzzkit" / "runs" / fixed_run_id / "report.sarif").read_text(
            encoding="utf-8"
        )
    )
    fixed_props = fixed_sarif["runs"][0]["properties"]
    assert fixed_sarif["runs"][0]["results"] == []
    assert set(fixed_props["fixedCrashIds"]) == crash_ids

    # Restore the buggy parser: CI must fail fast and flag the regressed crash.
    parser_path.write_text(original, encoding="utf-8")
    started = time.monotonic()
    regressed = run_cli(project, "ci", "--backend", "docker", timeout=120)
    elapsed = time.monotonic() - started
    output = _combined(regressed)
    assert regressed.returncode == 1, output
    assert elapsed < 60, f"CI took {elapsed:.1f}s"
    assert "REGRESSED" in output
    assert "CI failed: regression detected in target(s):" in output

    records = _index(project)
    reopened = {cid for cid, r in records.items() if r["status"] == "open"}
    regressed_ids = {cid for cid, r in records.items() if r["regressed_at"] is not None}
    assert reopened and reopened <= crash_ids
    assert regressed_ids == reopened
    for cid in regressed_ids:
        assert records[cid]["fixed_at"] is None
        assert cid in output
        assert records[cid]["regressed_at"] is not None
        assert records[cid]["regressed_at"] != fixed_run_id
    regressed_run_id = next(iter({records[cid]["regressed_at"] for cid in regressed_ids}))
    reg_meta = _run_meta(project, regressed_run_id)
    assert reg_meta["status"] == "failed"
    assert set(reg_meta["regressed"]) == regressed_ids
    assert reg_meta["crashes"] == [{"id": cid} for cid in sorted(regressed_ids)]
    # Only crashes actually observed in the failing run are reopened; the
    # libFuzzer run stops at the first crash, so the others stay fixed.
    still_fixed = crash_ids - regressed_ids
    for cid in still_fixed:
        assert records[cid]["status"] == "fixed"
        assert records[cid]["fixed_at"] == fixed_run_id
        assert records[cid]["regressed_at"] is None


def _sandbox_probe() -> str:
    return "\n".join(
        [
            "import os, pathlib, socket",
            "print('UID=%d' % os.getuid())",
            "try:",
            "    s = socket.create_connection(('1.1.1.1', 80), timeout=2)",
            "    s.close()",
            "    print('NETWORK=OPEN')",
            "except OSError as exc:",
            "    print('NETWORK=BLOCKED', type(exc).__name__)",
            "for label, target in [",
            "    ('PROJECT_WRITE', '/opt/project/pwned.txt'),",
            "    ('ROOTFS_WRITE', '/pwned.txt'),",
            "    ('WORK_WRITE', '/work/pwned.txt'),",
            "]:",
            "    try:",
            "        pathlib.Path(target).write_text('x')",
            "        print(label + '=WRITABLE')",
            "    except OSError as exc:",
            "        print(label + '=BLOCKED', type(exc).__name__)",
            "pathlib.Path('/tmp/probe-ok.txt').write_text('ok')",
            "print('TMP_WRITE=OK')",
        ]
    )


def test_sandbox_blocks_network_and_writes_outside_temp_dir(fuzzed_demo: FuzzedDemo):
    project = fuzzed_demo.project
    config = FuzzkitConfig.load(project / "fuzzkit.yaml")
    backend = DockerBackend(project, config)
    try:
        backend.prepare()
        result = backend._run_container(
            command=["python", "-c", _sandbox_probe()],
            volumes={},
            on_line=None,
            wait_seconds=60,
            kind="sandbox-probe",
        )
    finally:
        backend.close()

    output = result.output
    assert result.exit_code == 0, output
    # Runs as the unprivileged sandbox user, not root.
    assert "UID=10001" in output, output
    # No network access.
    assert "NETWORK=BLOCKED" in output, output
    assert "NETWORK=OPEN" not in output
    # The project mount and the container root filesystem are read-only.
    assert "PROJECT_WRITE=BLOCKED" in output, output
    assert "ROOTFS_WRITE=BLOCKED" in output, output
    assert "WORK_WRITE=BLOCKED" in output, output
    assert "WRITABLE" not in output
    # The private tmpfs /tmp remains writable for legitimate scratch files.
    assert "TMP_WRITE=OK" in output, output

    # The probe did not leak a file into the host project directory.
    assert not list(project.rglob("pwned.txt"))
