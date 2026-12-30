import hashlib
from pathlib import Path

import pytest
from fakes import FakeBackend, python_crash_output, write_fake_project

from fuzzkit import ci as ci_module
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.runner.stream import ExecResult
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord, crash_id_for
from fuzzkit.util import read_json, sha256_hex, write_json

SIG_A = "exception:ValueError @ src/mylib/codec.py:decode:10"
SIG_B = "exception:ZeroDivisionError @ src/mylib/codec.py:helper:20"
SIG_N = "exception:RuntimeError @ src/mylib/codec.py:decode:30"
ID_A = crash_id_for("decode", SIG_A)
ID_B = crash_id_for("decode", SIG_B)
ID_N = crash_id_for("decode", SIG_N)
PAYLOAD_A = b"AAAA\xff"
PAYLOAD_B = b"BBBB\xff"
PAYLOAD_N = b"NNNN\xff"


def _setup(tmp_path: Path, *, seeds: bool = True):
    project = tmp_path / "proj"
    # Note: pair with _patch_backend(monkeypatch, backend).
    config = write_fake_project(project, workers=1, seed=1, time="5s")
    if not seeds:
        config.targets[0].seeds = []
        config.save(project / "fuzzkit.yaml")
    backend = FakeBackend(project, config)
    return project, config, backend


def _patch_backend(monkeypatch, backend):
    monkeypatch.setattr(ci_module, "create_backend", lambda *a, **k: backend)


def _seed_crash(
    workspace: Workspace,
    *,
    crash_id: str,
    signature: str,
    payload: bytes,
    exception_type: str = "ValueError",
    message: str = "boom",
    status: str = "open",
    run_id: str = "run-old",
    first_seen: str = "2026-01-01T00:00:00Z",
) -> None:
    run_dir = workspace.run_dir(run_id)
    crash_dir = run_dir / f"crash-{crash_id}"
    crash_dir.mkdir(parents=True, exist_ok=True)
    write_json(run_dir / "meta.json", {"run_id": run_id, "kind": "fuzz", "status": "completed"})
    (crash_dir / "input").write_bytes(payload)
    canonical_dir = workspace.crashes_dir / crash_id
    canonical_dir.mkdir(parents=True, exist_ok=True)
    (canonical_dir / "input").write_bytes(payload)
    record = CrashRecord(
        id=crash_id,
        target="decode",
        kind="exception",
        signature=signature,
        exception_type=exception_type,
        message=message,
        input_sha256=sha256_hex(payload),
        input_size=len(payload),
        original_input_size=len(payload),
        run_id=run_id,
        runs=[run_id],
        first_seen=first_seen,
        last_seen=first_seen,
        status=status,
        fixed_at="old-fix" if status == "fixed" else None,
        entry="mylib.codec:decode",
        harness=".fuzzkit/targets/decode.py",
        backend="fake",
        image="fuzzkit/fake:test",
    )
    write_json(crash_dir / "meta.json", {**record.to_dict(), "run_id": run_id})
    index = CrashIndex(workspace)
    index.upsert(record, seen_at=first_seen)
    index.save()


def _repro_handler(project: Path):
    def handler(target, data: bytes) -> ExecResult:
        if data.startswith(b"A"):
            output = python_crash_output(
                "src/mylib/codec.py", 10, "decode", "ValueError", "boom", project_root=project
            )
        elif data.startswith(b"B"):
            output = python_crash_output(
                "src/mylib/codec.py", 20, "helper", "ZeroDivisionError",
                "division by zero", project_root=project,
            )
        elif data.startswith(b"N"):
            output = python_crash_output(
                "src/mylib/codec.py", 30, "decode", "RuntimeError", "new bug",
                project_root=project,
            )
        else:
            return ExecResult(exit_code=0, output="Executed input", duration=0.01)
        return ExecResult(exit_code=77, output=output, duration=0.01)

    return handler


def test_ci_skips_target_without_corpus_or_crashes(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path, seeds=False)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)

    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is True
    assert len(outcome.targets) == 1
    result = outcome.targets[0]
    assert result.target == "decode"
    assert result.status == "skipped"
    assert result.inputs == 0
    assert result.message == "no saved corpus or crash inputs yet"
    assert result.known_crash_ids == []
    assert outcome.crash_ids == []
    assert outcome.fixed_ids == []
    assert outcome.regressed_ids == []
    assert backend.regress_calls == []
    assert backend.prepared is True and backend.closed is True
    assert workspace.latest_run_file.read_text(encoding="utf-8").strip() == outcome.run_id
    meta = read_json(outcome.run_dir / "meta.json")
    assert meta["kind"] == "ci"
    assert meta["status"] == "passed"
    assert meta["result_targets"][0]["status"] == "skipped"
    stats = read_json(outcome.run_dir / "stats.json")
    assert stats["kind"] == "ci"
    assert stats["totals"] == {"inputs": 0, "crashes": 0, "fixed": 0, "regressed": 0}


def test_ci_pass_replays_corpus_crash_inputs_and_marks_fixed(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)
    corpus_dir = workspace.target_corpus_dir("decode")
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "saved-entry").write_bytes(b"saved-corpus-bytes")

    observed = {}

    def regress(target, corpus_dir, artifacts_dir):
        observed["target"] = target.name
        observed["files"] = sorted(
            p.read_bytes() for p in Path(corpus_dir).iterdir() if p.is_file()
        )
        observed["artifacts_dir"] = Path(artifacts_dir)
        observed["artifacts_exists"] = Path(artifacts_dir).is_dir()
        return ExecResult(exit_code=0, output="Done 5 runs in 1 second(s)", duration=0.02)

    backend.regress_handler = regress
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is True
    result = outcome.targets[0]
    assert result.status == "passed"
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.fixed_ids == [ID_A]
    assert result.known_crash_ids == [ID_A]
    assert result.crash_ids == []
    assert result.inputs == 3  # saved corpus + known crash input + starter seed
    assert outcome.fixed_ids == [ID_A]
    assert outcome.crash_ids == [] and outcome.regressed_ids == []

    # The corpus given to the regress harness contains all three inputs by content.
    assert observed["target"] == "decode"
    assert observed["files"] == sorted([b"saved-corpus-bytes", PAYLOAD_A, b"OKseed"])
    assert observed["artifacts_exists"] is True
    assert len(backend.regress_calls) == 1
    call = backend.regress_calls[0]
    assert call["inputs"] == sorted(
        hashlib.sha1(data).hexdigest() for data in observed["files"]
    )

    index = CrashIndex(workspace)
    stored = index.get(ID_A)
    assert stored.status == "fixed"
    assert stored.fixed_at == outcome.run_id
    assert stored.regressed_at is None

    meta = read_json(outcome.run_dir / "meta.json")
    assert meta["kind"] == "ci"
    assert meta["status"] == "passed"
    assert meta["fixed"] == [ID_A]
    assert meta["regressed"] == []
    assert meta["crashes"] == []
    assert meta["result_targets"][0]["fixed_ids"] == [ID_A]
    assert workspace.latest_run_id(kind="ci") == outcome.run_id
    # Work tree is cleaned up.
    assert not (workspace.fuzzkit_dir / ".work" / outcome.run_id).exists()


def test_ci_failure_reports_regressed_and_new_crashes(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A, status="fixed")
    _seed_crash(workspace, crash_id=ID_B, signature=SIG_B, payload=PAYLOAD_B)

    def regress(target, corpus_dir, artifacts_dir):
        # libFuzzer found the regressed bug A and a brand new bug N.
        (Path(artifacts_dir) / "crash-regressed").write_bytes(PAYLOAD_A)
        (Path(artifacts_dir) / "crash-new").write_bytes(PAYLOAD_N)
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.05)

    backend.regress_handler = regress
    backend.repro_handler = _repro_handler(project)
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is False
    assert [t.target for t in outcome.failed_targets] == ["decode"]
    assert outcome.crash_ids == sorted([ID_A, ID_N])
    assert outcome.regressed_ids == [ID_A]
    assert outcome.fixed_ids == []

    result = outcome.targets[0]
    assert result.status == "failed"
    assert result.exit_code == 77
    assert result.crash_ids == sorted([ID_A, ID_N])
    assert result.regressed_ids == [ID_A]
    assert result.fixed_ids == []
    assert result.known_crash_ids == sorted([ID_A, ID_B])
    assert result.message == ""

    # Triage replayed only the two fuzzer artifacts (not the whole corpus).
    assert backend.repro_calls == [PAYLOAD_A, PAYLOAD_N]
    index = CrashIndex(workspace)
    a = index.get(ID_A)
    assert a.status == "open"
    assert a.regressed_at == outcome.run_id
    assert a.fixed_at is None
    assert a.runs == ["run-old", outcome.run_id]
    assert a.first_seen == "2026-01-01T00:00:00Z"
    # An open crash that did not reproduce in the failing run stays open,
    # it is not silently marked fixed.
    b = index.get(ID_B)
    assert b.status == "open"
    assert b.fixed_at is None
    n = index.get(ID_N)
    assert n.status == "open" and n.regressed_at is None
    assert (outcome.run_dir / f"crash-{ID_A}" / "input").read_bytes() == PAYLOAD_A
    assert (outcome.run_dir / f"crash-{ID_N}" / "input").read_bytes() == PAYLOAD_N

    meta = read_json(outcome.run_dir / "meta.json")
    assert meta["kind"] == "ci"
    assert meta["status"] == "failed"
    assert meta["crashes"] == [{"id": cid} for cid in sorted([ID_A, ID_N])]
    assert meta["regressed"] == [ID_A]
    assert meta["fixed"] == []
    assert meta["result_targets"][0]["regressed_ids"] == [ID_A]


def test_ci_failure_falls_back_to_replaying_known_crashes(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path, seeds=False)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)

    # The regress run fails without emitting artifacts; CI then replays each
    # known crash input through the normal reproduction path.
    backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=1, output="libFuzzer: fatal error", duration=0.03
    )
    backend.repro_handler = _repro_handler(project)
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is False
    result = outcome.targets[0]
    assert result.status == "failed"
    assert result.crash_ids == [ID_A]
    assert result.regressed_ids == []  # it was open before this run
    assert result.message == ""
    assert backend.repro_calls == [PAYLOAD_A, PAYLOAD_A]  # fallback replay + triage repro
    index = CrashIndex(workspace)
    assert index.get(ID_A).status == "open"
    assert index.get(ID_A).regressed_at is None
    assert outcome.regressed_ids == []


def test_ci_failure_without_artifacts_or_known_crashes_explains_error(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    # Only a starter seed is in the regression corpus; no known crashes.
    workspace.target_corpus_dir("decode").mkdir(parents=True, exist_ok=True)
    (workspace.target_corpus_dir("decode") / "entry").write_bytes(b"corpus")

    backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=3,
        output="noise line 1\nnoise line 2\nfatal: target crashed on import\nnoise line 4",
        duration=0.03,
    )
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is False
    result = outcome.targets[0]
    assert result.status == "failed"
    assert result.exit_code == 3
    assert result.crash_ids == []
    assert result.known_crash_ids == []
    assert result.message.startswith("regression run failed (exit 3):")
    assert "fatal: target crashed on import" in result.message
    assert outcome.crash_ids == []
    assert read_json(outcome.run_dir / "meta.json")["status"] == "failed"


def test_ci_pass_leaves_open_crash_with_missing_input_open(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)
    # The crash input artifact is missing (canonical cache and run dir).
    (workspace.crashes_dir / ID_A / "input").unlink()
    crash_dir = workspace.run_dir("run-old") / f"crash-{ID_A}"
    (crash_dir / "input").unlink()

    backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=0, output="Done 1 runs in 0 second(s)", duration=0.02
    )
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is True
    result = outcome.targets[0]
    assert result.status == "passed"
    assert result.known_crash_ids == []
    assert result.fixed_ids == []
    stored = CrashIndex(workspace).get(ID_A)
    assert stored.status == "open"
    assert stored.fixed_at is None


def test_ci_replays_crash_from_canonical_cache_after_restore(tmp_path: Path, monkeypatch):
    """The GitHub Action caches only ``.fuzzkit/crashes``; CI must still replay."""
    import shutil

    project, config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)

    restored = tmp_path / "fresh"
    restored.mkdir()
    write_fake_project(restored, workers=1, seed=1, time="5s")
    shutil.copytree(workspace.crashes_dir, Workspace(restored).crashes_dir)
    # No .fuzzkit/runs directory at all in the fresh checkout.
    assert not Workspace(restored).runs_dir.exists()

    fresh_backend = FakeBackend(restored, config)
    fresh_backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=0, output="Done 1 runs in 0 second(s)", duration=0.02
    )
    monkeypatch.setattr(ci_module, "create_backend", lambda *a, **k: fresh_backend)
    outcome = ci_module.run_ci(restored, backend_name="fake")

    assert outcome.passed is True
    result = outcome.targets[0]
    assert result.known_crash_ids == [ID_A]
    assert result.fixed_ids == [ID_A]
    stored = CrashIndex(Workspace(restored)).get(ID_A)
    assert stored.status == "fixed"


def test_ci_skips_oversized_seeds_large_artifacts_and_symlinks(tmp_path: Path, monkeypatch):
    from fuzzkit.runner.orchestrator import MAX_ARTIFACT_BYTES, MAX_CORPUS_FILE_BYTES

    project, _config, backend = _setup(tmp_path, seeds=False)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)

    seed_dir = workspace.target_corpus_dir("decode")
    seed_dir.mkdir(parents=True, exist_ok=True)
    (seed_dir / "small-seed").write_bytes(b"small")
    (seed_dir / "huge-seed").write_bytes(b"H" * (MAX_CORPUS_FILE_BYTES + 1))
    outside = tmp_path / "outside-secret"
    outside.write_bytes(b"secret")
    (seed_dir / "link-seed").symlink_to(outside)

    seen = {}

    def regress(target, corpus_dir, artifacts_dir):
        seen["files"] = sorted(p.read_bytes() for p in Path(corpus_dir).iterdir())
        adir = Path(artifacts_dir)
        (adir / "crash-ok").write_bytes(PAYLOAD_N)
        (adir / "notes.txt").write_bytes(b"not an artifact")
        (adir / "crash-huge").write_bytes(b"Z" * (MAX_ARTIFACT_BYTES + 1))
        (adir / "crash-link").symlink_to(outside)
        return ExecResult(
            exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.05
        )

    backend.regress_handler = regress
    backend.repro_handler = _repro_handler(project)
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert seen["files"] == sorted([PAYLOAD_A, b"small"])
    assert outcome.passed is False
    result = outcome.targets[0]
    assert result.crash_ids == [ID_N]
    assert result.regressed_ids == []
    assert backend.repro_calls == [PAYLOAD_N]


def test_ci_fallback_ignores_nonzero_exit_without_crash_evidence(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path, seeds=False)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)

    backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=1, output="INFO: fuzzing\nplain log line\n", duration=0.03
    )
    # The fallback replay exits nonzero but without any crash evidence and
    # without a signal: it must not be treated as reproduced.
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=1, output="INFO: running target\nlog noise\n", duration=0.01
    )
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is False
    result = outcome.targets[0]
    assert result.crash_ids == []
    assert outcome.crash_ids == []
    assert CrashIndex(workspace).get(ID_A).status == "open"


def test_ci_fallback_ignores_infra_failure_with_traceback(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path, seeds=False)
    _patch_backend(monkeypatch, backend)
    workspace = Workspace(project)
    _seed_crash(workspace, crash_id=ID_A, signature=SIG_A, payload=PAYLOAD_A)

    backend.regress_handler = lambda target, corpus_dir, artifacts_dir: ExecResult(
        exit_code=1, output="ERROR: libFuzzer: fuzz target exited", duration=0.03
    )
    infra_output = (
        "Traceback (most recent call last):\n"
        '  File "/fuzz/harness.py", line 1, in <module>\n'
        "    import target\n"
        "ImportError: no module named target\n"
        "fatal: could not import target module\n"
    )
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=1, output=infra_output, duration=0.01
    )
    outcome = ci_module.run_ci(project, backend_name="fake")

    assert outcome.passed is False
    assert outcome.crash_ids == []
    assert outcome.targets[0].crash_ids == []


def test_ci_validation_errors(tmp_path: Path, monkeypatch):
    project, _config, backend = _setup(tmp_path)
    _patch_backend(monkeypatch, backend)

    with pytest.raises(FuzzkitError, match="Unknown target 'nope'"):
        ci_module.run_ci(project, target_names=["nope"], backend_name="fake")

    (project / ".fuzzkit" / "targets" / "decode.py").unlink()
    with pytest.raises(FuzzkitError, match="Harness file for target 'decode' not found"):
        ci_module.run_ci(project, backend_name="fake")
    assert backend.regress_calls == []
