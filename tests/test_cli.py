import json
from pathlib import Path

import pytest
from fakes import FakeBackend, crashing_repro_handler, write_fake_project
from typer.testing import CliRunner

from fuzzkit import __version__
from fuzzkit import ci as ci_module
from fuzzkit.cli import app
from fuzzkit.config import FuzzkitConfig
from fuzzkit.runner import orchestrator
from fuzzkit.runner.stream import ExecResult

runner = CliRunner()


@pytest.fixture(autouse=True)
def wide_terminal(monkeypatch):
    """Give Rich a wide terminal so tables and paths are not wrapped."""
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("LINES", "50")


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    write_fake_project(root, workers=1, seed=3, time="3s")
    return root


def _patch(monkeypatch, project: Path, **handlers) -> FakeBackend:
    config = FuzzkitConfig.load(project / "fuzzkit.yaml")
    backend = FakeBackend(project, config)
    for key, value in handlers.items():
        setattr(backend, key, value)
    factory = lambda *a, **k: backend
    monkeypatch.setattr(orchestrator, "create_backend", factory)
    monkeypatch.setattr(ci_module, "create_backend", factory)
    return backend


def _crashing_fuzz(payload: bytes):
    state = {"attempts": 0}

    def fuzz(spec, on_line):
        state["attempts"] += 1
        on_line("#5\tNEW cov: 8 ft: 6 corp: 1/1b lim: 4096 exec/s: 10 rss: 20Mb")
        if state["attempts"] == 1:
            (Path(spec.out_dir) / "crash-1").write_bytes(payload)
            return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)
        return ExecResult(exit_code=0, output="Done 2 runs in 1 second(s)", duration=0.01)

    return fuzz


def _run_with_crash(project: Path, monkeypatch, payload: bytes = b"aaaa\xffbbbb"):
    backend = _patch(
        monkeypatch,
        project,
        fuzz_handler=_crashing_fuzz(payload),
        repro_handler=crashing_repro_handler(project),
    )
    result = runner.invoke(app, ["run", "--project", str(project), "--time", "3s", "--workers", "1", "--no-minimize"])
    assert result.exit_code == 1, result.output
    index = json.loads((project / ".fuzzkit" / "crashes" / "index.json").read_text(encoding="utf-8"))
    crash_id = next(iter(index["crashes"]))
    return backend, crash_id, result


def test_version_and_help():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"fuzzkit {__version__}" in result.output

    result = runner.invoke(app, [])
    assert "init" in result.output and "run" in result.output and "ci" in result.output


def test_init_command_on_demo_and_errors(project: Path, tmp_path: Path, monkeypatch):
    # Use the real demo project copy to exercise the analyzer end to end.
    demo_src = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-parser"
    demo = tmp_path / "demo"
    import shutil

    shutil.copytree(demo_src, demo)
    for leftover in ("fuzzkit.yaml", ".fuzzkit"):
        target = demo / leftover
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()

    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["init", str(demo)])
    assert result.exit_code == 0, result.output
    assert "Initialized" in result.output
    assert "Selected targets" in result.output
    assert "decode_escapes" in result.output
    assert "fuzzkit.yaml" in (demo / "fuzzkit.yaml").name
    assert (demo / "fuzzkit.yaml").is_file()
    assert (demo / ".fuzzkit" / "targets").is_dir()
    assert f"cd {demo.resolve()}" in result.output
    assert "fuzzkit run --time 30s --workers 2" in result.output

    # Running init again refuses unless --force is passed.
    result = runner.invoke(app, ["init", str(demo)])
    assert result.exit_code == 2
    assert "already exists" in result.output
    result = runner.invoke(app, ["init", str(demo), "--force", "--no-seeds", "--max-targets", "1"])
    assert result.exit_code == 0, result.output

    # Without a config, init still refuses to clobber existing harnesses
    # unless --force is passed.
    monkeypatch.chdir(demo)
    (demo / "fuzzkit.yaml").unlink()
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 2
    assert "Existing harnesses would be overwritten" in result.output

    # Running from inside the project omits the "cd" hint.
    result = runner.invoke(app, ["init", "--force"])
    assert result.exit_code == 0, result.output
    assert "cd " not in result.output

    result = runner.invoke(app, ["init", str(tmp_path / "does-not-exist")])
    assert result.exit_code == 2
    assert "Directory does not exist" in result.output

    result = runner.invoke(app, ["init", str(demo), "--force", "--max-targets", "0"])
    assert result.exit_code == 2
    assert "--max-targets must be >= 1" in result.output

    empty = tmp_path / "empty"
    empty.mkdir()
    result = runner.invoke(app, ["init", str(empty)])
    assert result.exit_code == 2
    assert "No fuzzable functions found" in result.output


def test_init_command_reports_seeds(project: Path):
    (project / "fuzzkit.yaml").unlink()
    result = runner.invoke(app, ["init", str(project), "--force"])
    assert result.exit_code == 0, result.output
    assert "Selected targets" in result.output
    assert "fuzzkit run" in result.output


def test_run_command_shows_crash_summary(project: Path, monkeypatch):
    backend, crash_id, result = _run_with_crash(project, monkeypatch)
    assert backend.prepared and backend.closed
    assert "Run " in result.output
    assert "Unique crashes" in result.output
    assert f"crash-{crash_id}" in result.output
    assert "ValueError: boom" in result.output
    assert "Reproduce a crash with: fuzzkit repro <crash-id>" in result.output
    assert "Artifacts: .fuzzkit/runs/" in result.output
    assert "next: fuzzkit report --run " in result.output
    assert result.exit_code == 1


def test_run_command_without_crashes(project: Path, monkeypatch):
    backend = _patch(monkeypatch, project)
    result = runner.invoke(
        app, ["run", "--project", str(project), "--time", "2s", "--workers", "1", "--backend", "docker"]
    )
    assert result.exit_code == 0, result.output
    assert "No crashes found in this run." in result.output
    assert 1 <= backend.fuzz_calls[0]["seconds"] <= 2


def test_run_command_validation_errors(project: Path, tmp_path: Path, monkeypatch):
    _patch(monkeypatch, project)
    cases = [
        (["run", "-p", str(project), "--time", "0s"], "--time must be positive"),
        (["run", "-p", str(project), "--time", "nonsense"], "nonsense"),
        (["run", "-p", str(project), "--workers", "0"], "--workers must be >= 1"),
        (["run", "-p", str(project), "--backend", "qemu"], "Unknown backend"),
        (["run", "-p", str(project), "--target", "missing"], "Unknown target 'missing'"),
        (["run", "-p", str(tmp_path / "nope")], "Directory does not exist"),
        (["run", "-p", str(tmp_path)], "fuzzkit.yaml"),
    ]
    for args, expected in cases:
        result = runner.invoke(app, args)
        assert result.exit_code == 2, (args, result.output)
        assert expected in result.output, (args, result.output)


def test_report_command(project: Path, tmp_path: Path, monkeypatch):
    _run_with_crash(project, monkeypatch)
    runs = sorted((project / ".fuzzkit" / "runs").iterdir())
    run_id = runs[-1].name

    result = runner.invoke(app, ["report", "-p", str(project)])
    assert result.exit_code == 0, result.output
    assert f"Report for run {run_id} written:" in result.output
    assert "md:" in result.output and "html:" in result.output and "sarif:" in result.output
    assert (runs[-1] / "report.md").is_file()
    assert (runs[-1] / "report.html").is_file()
    assert json.loads((runs[-1] / "report.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"

    out_dir = tmp_path / "out"
    result = runner.invoke(
        app, ["report", "-p", str(project), "--run", run_id, "--format", "markdown", "-o", str(out_dir)]
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "report.md").is_file()
    assert not (out_dir / "report.html").exists()
    assert not (out_dir / "report.sarif").exists()

    sarif_dir = tmp_path / "sarif-out"
    result = runner.invoke(
        app, ["report", "-p", str(project), "--run", run_id, "--format", "sarif", "-o", str(sarif_dir)]
    )
    assert result.exit_code == 0, result.output
    assert (sarif_dir / "report.sarif").is_file()
    assert not (sarif_dir / "report.md").exists()

    prefixed_dir = tmp_path / "prefixed-out"
    result = runner.invoke(
        app,
        [
            "report",
            "-p",
            str(project),
            "--run",
            run_id,
            "--format",
            "sarif",
            "--path-prefix",
            "sub/pkg",
            "-o",
            str(prefixed_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    prefixed_sarif = json.loads(
        (prefixed_dir / "report.sarif").read_text(encoding="utf-8")
    )
    prefixed_uri = prefixed_sarif["runs"][0]["results"][0]["locations"][0][
        "physicalLocation"
    ]["artifactLocation"]["uri"]
    assert prefixed_uri == "sub/pkg/src/mylib/codec.py"

    result = runner.invoke(
        app,
        [
            "report",
            "-p",
            str(project),
            "--run",
            run_id,
            "--format",
            "sarif",
            "--path-prefix",
            "../escape",
            "-o",
            str(tmp_path / "bad-prefix"),
        ],
    )
    assert result.exit_code == 2
    assert "path-prefix" in result.output

    result = runner.invoke(app, ["report", "-p", str(project), "--format", "pdf"])
    assert result.exit_code == 2
    assert "Unknown report format" in result.output

    result = runner.invoke(app, ["report", "-p", str(project), "--run", "nope"])
    assert result.exit_code == 2
    assert "not found" in result.output

    empty = tmp_path / "empty"
    empty.mkdir()
    result = runner.invoke(app, ["report", "-p", str(empty)])
    assert result.exit_code == 2
    assert "No runs found" in result.output


def test_repro_command(project: Path, monkeypatch):
    backend, crash_id, _ = _run_with_crash(project, monkeypatch)

    result = runner.invoke(app, ["repro", crash_id, "-p", str(project)])
    assert result.exit_code == 0, result.output
    assert "Crash reproduced." in result.output
    assert f"crash-{crash_id}" in result.output
    assert "ValueError" in result.output
    assert "exception:ValueError @ src/mylib/codec.py:decode:10" in result.output
    assert "Minimal input" in result.output
    assert "Input size" in result.output
    assert "9 bytes" in result.output

    # The "crash-" prefix is accepted too.
    result = runner.invoke(app, ["repro", f"crash-{crash_id}", "-p", str(project)])
    assert result.exit_code == 0, result.output

    backend.repro_handler = lambda target, data: ExecResult(exit_code=0, output="fine", duration=0.01)
    result = runner.invoke(app, ["repro", crash_id, "-p", str(project)])
    assert result.exit_code == 1
    assert "did NOT reproduce" in result.output

    result = runner.invoke(app, ["repro", "deadbeef", "-p", str(project)])
    assert result.exit_code == 2
    assert "Unknown crash id" in result.output

    result = runner.invoke(app, ["repro", crash_id, "-p", str(project), "--backend", "nope"])
    assert result.exit_code == 2
    assert "Unknown backend" in result.output


def test_ci_command_pass_fail_and_report(project: Path, monkeypatch):
    # First, find a crash with a fuzzing run.
    backend, crash_id, _ = _run_with_crash(project, monkeypatch)
    payload = b"aaaa\xffbbbb"

    # Clean CI: replay passes.
    result = runner.invoke(app, ["ci", "-p", str(project)])
    assert result.exit_code == 0, result.output
    assert "CI run " in result.output
    assert "PASSED" in result.output
    assert "CI passed" in result.output

    # Failing CI with report: the known crash reproduces again.
    def regress(target, corpus_dir, artifacts_dir):
        (Path(artifacts_dir) / "crash-regressed").write_bytes(payload)
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.02)

    backend.regress_handler = regress
    result = runner.invoke(
        app, ["ci", "-p", str(project), "--report", "--path-prefix", "sub/pkg"]
    )
    assert result.exit_code == 1, result.output
    assert "CI failed: regression detected in target(s): decode" in result.output
    assert f"crash-{crash_id}" in result.output
    assert "Report (md):" in result.output
    latest = (project / ".fuzzkit" / "latest_run").read_text(encoding="utf-8").strip()
    ci_run_dir = project / ".fuzzkit" / "runs" / latest
    assert (ci_run_dir / "report.md").is_file()
    assert (ci_run_dir / "report.html").is_file()
    ci_sarif = json.loads((ci_run_dir / "report.sarif").read_text(encoding="utf-8"))
    assert ci_sarif["runs"][0]["properties"]["runId"] == latest
    assert ci_sarif["runs"][0]["results"]
    ci_uri = ci_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert ci_uri.startswith("sub/pkg/")
    assert json.loads((ci_run_dir / "meta.json").read_text(encoding="utf-8"))["kind"] == "ci"

    # If the crash was marked fixed before, the same failure is a regression.
    index_path = project / ".fuzzkit" / "crashes" / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for record in index["crashes"].values():
        record["status"] = "fixed"
        record["fixed_at"] = "old-fix"
        record["regressed_at"] = None
    index_path.write_text(json.dumps(index), encoding="utf-8")

    result = runner.invoke(app, ["ci", "-p", str(project)])
    assert result.exit_code == 1, result.output
    assert "REGRESSED" in result.output
    assert "previously fixed crash has REGRESSED" in result.output

    result = runner.invoke(app, ["ci", "-p", str(project), "--backend", "nope"])
    assert result.exit_code == 2
    assert "Unknown backend" in result.output


def test_ci_command_target_filter_and_errors(project: Path, monkeypatch):
    _patch(monkeypatch, project)
    result = runner.invoke(app, ["ci", "-p", str(project), "--target", "missing"])
    assert result.exit_code == 2
    assert "Unknown target 'missing'" in result.output

    harness = project / ".fuzzkit" / "targets" / "decode.py"
    harness.unlink()
    result = runner.invoke(app, ["ci", "-p", str(project)])
    assert result.exit_code == 2
    assert "Harness file for target 'decode' not found" in result.output

    (project / "fuzzkit.yaml").write_text("version: 99\n", encoding="utf-8")
    result = runner.invoke(app, ["run", "-p", str(project), "--time", "2s"])
    assert result.exit_code == 2
    assert "Unsupported" in result.output or "version" in result.output
