import threading
from pathlib import Path

import pytest
from fakes import (
    FakeBackend,
    crashing_repro_handler,
    write_fake_project,
)

from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.runner import orchestrator
from fuzzkit.runner.stream import ExecResult
from fuzzkit.triage.dedupe import CrashIndex, crash_id_for
from fuzzkit.util import read_json


def _fake_backend(monkeypatch, project: Path) -> FakeBackend:
    config = FuzzkitConfig.load(project / "fuzzkit.yaml")
    backend = FakeBackend(project, config)
    monkeypatch.setattr(orchestrator, "create_backend", lambda *a, **k: backend)
    return backend


def test_run_fuzz_restarts_workers_dedupes_and_merges_corpus(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=2, seed=7, time="10s")
    backend = _fake_backend(monkeypatch, project)
    backend.repro_handler = crashing_repro_handler(project)

    lock = threading.Lock()
    attempts: dict[int, int] = {}
    marker = b"aaaa\xffbbbb"

    def fuzz(spec, on_line):
        with lock:
            attempt = attempts.get(spec.worker_id, 0) + 1
            attempts[spec.worker_id] = attempt
        on_line(f"#{attempt * 5}\tNEW cov: {attempt * 4} ft: {attempt * 3} corp: 1/1b lim: 4096 exec/s: 10 rss: 20Mb")
        if attempt == 1:
            (Path(spec.out_dir) / f"crash-{spec.worker_id}").write_bytes(marker)
            return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)
        # Second attempt succeeds without a crash and contributes a corpus entry.
        (Path(spec.corpus_dir) / f"found-{spec.worker_id}").write_bytes(f"corpus-{spec.worker_id}".encode())
        return ExecResult(exit_code=0, output="Done 2 runs in 1 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz
    logs: list[str] = []
    outcome = orchestrator.run_fuzz(
        project,
        time_seconds=10,
        workers=2,
        seed=7,
        backend_name="docker",  # patched; name is ignored
        minimize=False,
        log=logs.append,
    )

    assert backend.prepared is True
    assert backend.closed is True
    assert len(backend.fuzz_calls) == 4  # both workers restarted after finding a crash
    assert {call["target"] for call in backend.fuzz_calls} == {"decode"}
    assert {call["worker_id"] for call in backend.fuzz_calls} == {0, 1}
    initial = [c for c in backend.fuzz_calls if c["seed"] in (7, 8)]
    assert len(initial) == 2
    restarted = [c for c in backend.fuzz_calls if c["seed"] not in (7, 8)]
    assert sorted(c["seed"] for c in restarted) == [7 + 7919, 8 + 7919]
    assert all(call["seconds"] >= 1 for call in backend.fuzz_calls)

    workspace = Workspace(project)
    assert outcome.run_dir == workspace.run_dir(outcome.run_id)
    assert outcome.meta["kind"] == "fuzz"
    assert outcome.meta["status"] == "completed"
    assert outcome.meta["backend"] == "fake"
    assert outcome.meta["image"] == "fuzzkit/fake:test"
    assert outcome.meta["seed"] == 7
    assert outcome.meta["workers"] == 2
    assert outcome.meta["requested_seconds"] == 10
    assert outcome.meta["targets"] == [
        {
            "name": "decode",
            "entry": "mylib.codec:decode",
            "harness": ".fuzzkit/targets/decode.py",
            "timeout_seconds": 5,
        }
    ]
    assert outcome.meta["config_snapshot"] == "config.yaml"
    assert outcome.meta["finished_at"]
    assert (outcome.run_dir / "config.yaml").is_file()
    assert (outcome.run_dir / "meta.json").is_file()
    assert (outcome.run_dir / "stats.json").is_file()
    assert workspace.latest_run_file.read_text(encoding="utf-8").strip() == outcome.run_id

    # One unique crash, merged across both workers.
    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.id == crash_id_for("decode", "exception:ValueError @ src/mylib/codec.py:decode:10")
    assert crash.worker_ids == [0, 1]
    assert crash.input_size == len(marker)
    assert (outcome.run_dir / f"crash-{crash.id}" / "input").read_bytes() == marker
    assert outcome.meta["crashes"] == [
        {"id": crash.id, "target": "decode", "summary": "ValueError: boom", "kind": "exception"}
    ]
    assert outcome.meta["unreproduced"] == []
    # 2 workers x 2 attempts: the restarted attempt reports its own counter
    # starting from zero (#5 then #10), so attempts accumulate: 2 * (5 + 10).
    assert backend.repro_calls == [marker]

    stats = outcome.stats
    target = stats["targets"]["decode"]
    assert target["seconds"] == 10
    assert target["total_execs"] == 30
    assert target["exec_per_sec"] == 20  # 2 workers x max 10 exec/s
    assert target["max_cov"] == 8
    assert target["max_ft"] == 6
    # 1 starter seed + 1 found corpus entry per worker.
    assert target["corpus_entries"] == 3
    assert target["new_corpus_entries"] == 3
    assert target["raw_crashes"] == 2
    assert len(target["workers"]) == 2
    for worker in target["workers"]:
        assert worker["attempts"] == 2
        assert worker["artifacts"] == 1
        assert worker["error"] is None

    assert stats["totals"]["execs"] == 30
    assert stats["totals"]["crashes_raw"] == 2
    assert stats["totals"]["crashes_unique"] == 1
    assert stats["totals"]["corpus_entries"] == 3
    assert stats["totals"]["new_corpus_entries"] == 3

    # Corpus entries are persisted by content hash and the per-worker logs exist.
    names = sorted(p.name for p in workspace.target_corpus_dir("decode").iterdir())
    assert len(names) == 3 and all(len(n) == 40 for n in names)
    assert sorted(p.name for p in (outcome.run_dir / "corpus" / "decode").iterdir()) == names
    raw_log = outcome.run_dir / "raw" / "decode" / "worker-0.log"
    assert raw_log.is_file()
    assert "NEW cov: 4" in raw_log.read_text(encoding="utf-8")
    archived = sorted(p.name for p in (outcome.run_dir / "raw" / "decode").glob("worker-0-a1-crash-0"))
    assert len(archived) == 1

    # Scratch work directory is cleaned up; crash index is updated.
    assert not (workspace.fuzzkit_dir / ".work" / outcome.run_id).exists()
    index = CrashIndex(workspace)
    assert index.get(crash.id).worker_ids == [0, 1]
    assert read_json(outcome.run_dir / "meta.json")["status"] == "completed"
    assert any("crash-" + crash.id in line for line in logs)


def test_run_fuzz_stops_worker_after_stale_repeated_artifacts(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=11, time="20s")
    backend = _fake_backend(monkeypatch, project)
    backend.repro_handler = crashing_repro_handler(project)

    def fuzz(spec, on_line):
        (Path(spec.out_dir) / "crash-same").write_bytes(b"same\xffpayload")
        (Path(spec.out_dir) / "slow-unit-ignored").write_bytes(b"not a crash")
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)

    backend.fuzz_handler = fuzz
    outcome = orchestrator.run_fuzz(
        project, time_seconds=20, workers=1, seed=11, backend_name="fake", minimize=False
    )

    # Attempt 1 finds the artifact, attempts 2 and 3 re-find the exact same
    # bytes, after which the worker gives up instead of looping forever.
    assert len(backend.fuzz_calls) == 3
    worker_stats = outcome.stats["targets"]["decode"]["workers"][0]
    assert worker_stats["attempts"] == 3
    assert worker_stats["artifacts"] == 3
    assert outcome.stats["targets"]["decode"]["raw_crashes"] == 3
    assert len(outcome.crashes) == 1
    assert outcome.crashes[0].worker_ids == [0]
    # Identical artifacts are grouped: only one reproduction is attempted.
    assert backend.repro_calls == [b"same\xffpayload"]
    assert outcome.stats["totals"]["crashes_raw"] == 3
    assert outcome.stats["totals"]["crashes_unique"] == 1


def test_run_fuzz_reports_worker_failure_without_artifact(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=2, seed=1, time="5s")
    backend = _fake_backend(monkeypatch, project)

    def fuzz(spec, on_line):
        if spec.worker_id == 0:
            return ExecResult(exit_code=2, output="Traceback...\nfatal: cannot import target", duration=0.01)
        return ExecResult(exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz
    logs: list[str] = []
    outcome = orchestrator.run_fuzz(
        project, time_seconds=5, workers=2, seed=1, backend_name="fake", log=logs.append
    )

    assert outcome.crashes == []
    assert outcome.meta["status"] == "completed"
    workers = {w["worker_id"]: w for w in outcome.stats["targets"]["decode"]["workers"]}
    assert workers[0]["exit_code"] == 2
    assert workers[0]["error"].startswith("worker exited with code 2 without an artifact")
    assert "cannot import target" in workers[0]["error"]
    assert workers[1]["error"] is None
    assert any("worker 0 failed" in line for line in logs)


def test_run_fuzz_backend_exception_is_recorded_per_worker(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=1, time="5s")
    backend = _fake_backend(monkeypatch, project)

    def fuzz(spec, on_line):
        raise RuntimeError("docker daemon went away")

    backend.fuzz_handler = fuzz
    logs: list[str] = []
    with pytest.raises(FuzzkitError, match="All workers for target 'decode' failed"):
        orchestrator.run_fuzz(
            project, time_seconds=5, workers=1, seed=1, backend_name="fake", log=logs.append
        )
    workspace = Workspace(project)
    assert not workspace.latest_run_file.exists()  # failed runs are not advertised
    run_dir = sorted(workspace.runs_dir.iterdir())[-1]
    assert backend.closed is True
    worker = read_json(run_dir / "stats.json")["targets"]["decode"]["workers"][0]
    assert worker["attempts"] == 0
    assert worker["exit_code"] == -1
    assert worker["error"] == "docker daemon went away"
    assert read_json(run_dir / "meta.json")["status"] == "failed"
    assert any("docker daemon went away" in line for line in logs)


def test_run_fuzz_validation_errors(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project)
    backend = _fake_backend(monkeypatch, project)

    with pytest.raises(FuzzkitError, match="Unknown target 'nope'"):
        orchestrator.run_fuzz(project, target_names=["nope"], backend_name="fake")
    assert backend.fuzz_calls == []

    (project / ".fuzzkit" / "targets" / "decode.py").unlink()
    with pytest.raises(FuzzkitError, match="Harness file for target 'decode' not found"):
        orchestrator.run_fuzz(project, backend_name="fake")
    assert backend.fuzz_calls == []


def test_run_fuzz_keyboard_interrupt_marks_run_interrupted(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=1, time="5s")
    backend = _fake_backend(monkeypatch, project)

    def fuzz(spec, on_line):
        raise KeyboardInterrupt

    backend.fuzz_handler = fuzz
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run_fuzz(project, time_seconds=5, workers=1, seed=1, backend_name="fake")

    workspace = Workspace(project)
    assert backend.closed is True
    latest = workspace.latest_run_id()
    assert latest is not None
    meta = read_json(workspace.run_dir(latest) / "meta.json")
    assert meta["status"] == "interrupted"
    assert meta["error"] == "Interrupted by user"


def _run_one_crash(tmp_path: Path, monkeypatch, payload: bytes = b"aaaa\xffbbbb"):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=3, time="5s")
    backend = _fake_backend(monkeypatch, project)
    backend.repro_handler = crashing_repro_handler(project)

    def fuzz(spec, on_line):
        (Path(spec.out_dir) / "crash-1").write_bytes(payload)
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)

    backend.fuzz_handler = fuzz
    outcome = orchestrator.run_fuzz(
        project, time_seconds=5, workers=1, seed=3, backend_name="fake", minimize=False
    )
    assert len(outcome.crashes) == 1
    return project, backend, outcome.crashes[0].id


def test_reproduce_crash_replays_recorded_input(tmp_path: Path, monkeypatch):
    project, backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")

    assert out.crash_id == crash_id
    assert out.reproduced is True
    assert out.backend == "fake"
    assert out.image == "fuzzkit/fake:test"
    assert out.input_size == len(b"aaaa\xffbbbb")
    assert out.exec_result.exit_code == 77
    assert out.normalized.exception_type == "ValueError"
    assert out.record is not None and out.record.id == crash_id
    assert out.crash_dir is not None and (out.crash_dir / "input").is_file()
    # One reproduction during triage, one explicit replay now.
    assert backend.repro_calls == [b"aaaa\xffbbbb", b"aaaa\xffbbbb"]


def test_reproduce_crash_without_index_rebuilds_from_runs(tmp_path: Path, monkeypatch):
    project, _backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    workspace = Workspace(project)
    workspace.index_path.unlink()
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is True
    assert out.record is not None
    assert out.record.id == crash_id
    assert workspace.index_path.is_file()  # rebuilt and saved by rebuild_from_runs


def test_reproduce_crash_not_reproduced_and_unknown(tmp_path: Path, monkeypatch):
    project, backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    backend.repro_handler = lambda target, data: ExecResult(exit_code=0, output="no crash", duration=0.01)
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is False
    assert out.normalized.kind == "unknown"

    with pytest.raises(FuzzkitError, match="Unknown crash id"):
        orchestrator.reproduce_crash(project, "deadbeef", backend_name="fake")


def test_reproduce_crash_uses_canonical_input_when_run_dir_missing(tmp_path: Path, monkeypatch):
    project, _backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    workspace = Workspace(project)
    run_id = workspace.list_run_ids()[0]
    run_input = workspace.run_dir(run_id) / f"crash-{crash_id}" / "input"
    assert run_input.is_file()
    run_input.unlink()
    canonical = workspace.crashes_dir / crash_id / "input"
    assert canonical.is_file()

    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is True
    assert out.input_size == len(b"aaaa\xffbbbb")


def test_reproduce_crash_requires_crash_evidence_not_just_nonzero_exit(tmp_path: Path, monkeypatch):
    project, backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    # Plain nonzero exit without recognized crash output is not a reproduction.
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=1, output="INFO: running\nsome log line\n", duration=0.01
    )
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is False

    # Infrastructure failures are never counted, even with a traceback.
    infra = (
        "Traceback (most recent call last):\n"
        '  File "/src/project/mylib/codec.py", line 10, in decode\n'
        "    import x\n"
        "ImportError: missing\n"
        "fatal: could not import target module\n"
    )
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=1, output=infra, duration=0.01
    )
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is False

    # Killed by a signal is a reproduction even without crash text.
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=-11, output="", duration=0.01
    )
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is True


def test_reproduce_crash_detects_timeout_and_uses_snapshot_config(tmp_path: Path, monkeypatch):
    project, backend, crash_id = _run_one_crash(tmp_path, monkeypatch)
    # Change timeout in the live config: reproduction should use the run snapshot.
    config = FuzzkitConfig.load(project / "fuzzkit.yaml")
    config.targets[0].timeout_seconds = 99
    config.save(project / "fuzzkit.yaml")

    seen = {}

    def repro(target, data):
        seen["timeout"] = target.timeout_seconds if hasattr(target, "timeout_seconds") else None
        return ExecResult(exit_code=0, output="hung", timed_out=True, duration=5.0)

    backend.repro_handler = repro
    # Inspect the target passed to backend.reproduce via the handler wrapper.
    original = backend.reproduce

    def wrapped_reproduce(target, harness_path, data, timeout_seconds):
        seen["timeout_arg"] = timeout_seconds
        return original(target, harness_path, data, timeout_seconds)

    backend.reproduce = wrapped_reproduce  # type: ignore[method-assign]
    out = orchestrator.reproduce_crash(project, crash_id, backend_name="fake")
    assert out.reproduced is True
    assert out.normalized.kind == "timeout"
    assert seen["timeout_arg"] == 5  # snapshot value, not the edited 99


def test_run_worker_always_makes_first_attempt_even_with_expired_deadline(tmp_path: Path):
    project = tmp_path / "proj"
    config = write_fake_project(project, workers=1, seed=5, time="5s")
    backend = FakeBackend(project, config)

    def fuzz_handler(spec, on_line):
        on_line("Done 3 runs in 1 second(s)")
        return ExecResult(exit_code=0, output="Done 3 runs in 1 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz_handler
    target = config.targets[0]
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    spec = orchestrator.WorkerSpec(
        target=target,
        worker_id=0,
        seconds=5,
        seed=5,
        corpus_dir=tmp_path / "corpus",
        out_dir=tmp_path / "out",
        project_dir=project,
        harness_path=project / target.harness,
    )
    import time

    payload, crashes = orchestrator._run_worker(
        backend, spec, run_dir, deadline=time.monotonic() - 5.0
    )
    assert len(backend.fuzz_calls) == 1
    assert backend.fuzz_calls[0]["seconds"] >= 1
    assert payload["attempts"] == 1
    assert payload["error"] is None
    assert payload["execs"] == 3
    assert crashes == []


def test_run_fuzz_alternating_duplicate_artifacts_are_detected_as_stale(
    tmp_path: Path, monkeypatch
):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=11, time="30s")
    backend = _fake_backend(monkeypatch, project)
    backend.repro_handler = crashing_repro_handler(project)
    counter = {"n": 0}
    payloads = [b"first\xff", b"second\xff"]

    def fuzz(spec, on_line):
        payload = payloads[counter["n"] % 2]
        counter["n"] += 1
        (Path(spec.out_dir) / "crash-dup").write_bytes(payload)
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)

    backend.fuzz_handler = fuzz
    outcome = orchestrator.run_fuzz(
        project, time_seconds=30, workers=1, seed=11, backend_name="fake", minimize=False
    )
    # A, B, A, B: the third and fourth attempts add nothing new, so the
    # worker stops after two stale attempts instead of retrying until timeout.
    assert len(backend.fuzz_calls) == 4
    worker = outcome.stats["targets"]["decode"]["workers"][0]
    assert worker["attempts"] == 4
    assert worker["artifacts"] == 4
    assert len(outcome.crashes) == 1


def test_run_fuzz_filters_non_artifacts_and_oversized_files(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=3, time="10s")
    backend = _fake_backend(monkeypatch, project)
    monkeypatch.setattr(orchestrator, "MAX_ARTIFACT_BYTES", 8)
    state = {"attempts": 0}

    def fuzz(spec, on_line):
        state["attempts"] += 1
        out = Path(spec.out_dir)
        if state["attempts"] == 1:
            (out / "crash-ok").write_bytes(b"boom\xff")
            (out / "timeout-ok").write_bytes(b"to\xff")
            (out / "slow-unit-x").write_bytes(b"slow")
            (out / "crash-big").write_bytes(b"0123456789")
            (out / "notes.txt").write_bytes(b"unrelated junk")
            return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)
        return ExecResult(exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz
    backend.repro_handler = crashing_repro_handler(project)
    outcome = orchestrator.run_fuzz(
        project, time_seconds=10, workers=1, seed=3, backend_name="fake", minimize=False
    )
    target_stats = outcome.stats["targets"]["decode"]
    assert target_stats["raw_crashes"] == 2
    assert outcome.stats["totals"]["crashes_raw"] == 2
    archived = sorted(
        p.name for p in (outcome.run_dir / "raw" / "decode").glob("worker-0-a1-*")
    )
    assert archived == [
        "worker-0-a1-crash-ok",
        "worker-0-a1-slow-unit-x",
        "worker-0-a1-timeout-ok",
    ]


def test_run_fuzz_worker_seeds_are_positive_for_zero_or_negative_seed(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=2, seed=0, time="2s")
    backend = _fake_backend(monkeypatch, project)
    backend.fuzz_handler = lambda spec, on_line: ExecResult(
        exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01
    )
    outcome = orchestrator.run_fuzz(
        project, time_seconds=2, workers=2, seed=0, backend_name="fake"
    )
    seeds = [call["seed"] for call in backend.fuzz_calls]
    assert len(seeds) == 2
    assert all(1 <= seed <= orchestrator.SEED_MODULUS for seed in seeds)
    assert sorted(seeds) == sorted([orchestrator._normalize_seed(0), 1])
    assert outcome.stats["targets"]["decode"]["total_execs"] == 0
    assert orchestrator._normalize_seed(-5) >= 1
    assert orchestrator._derive_seed(orchestrator._normalize_seed(0), 0) >= 1


def test_run_fuzz_merges_seeds_added_after_first_run(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    config = write_fake_project(project, workers=1, seed=4, time="2s")
    (project / "newseed.bin").write_bytes(b"NEWSEED")
    config.targets[0].seeds.append("newseed.bin")
    config.save(project / "fuzzkit.yaml")

    backend1 = _fake_backend(monkeypatch, project)

    def fuzz1(spec, on_line):
        (Path(spec.corpus_dir) / "found").write_bytes(b"corpus-from-run")
        return ExecResult(exit_code=0, output="Done 1 runs in 1 second(s)", duration=0.01)

    backend1.fuzz_handler = fuzz1
    orchestrator.run_fuzz(project, time_seconds=2, workers=1, seed=4, backend_name="fake")

    seen: list[set[bytes]] = []
    backend2 = _fake_backend(monkeypatch, project)

    def fuzz2(spec, on_line):
        seen.append({p.read_bytes() for p in Path(spec.corpus_dir).iterdir() if p.is_file()})
        return ExecResult(exit_code=0, output="Done 1 runs in 1 second(s)", duration=0.01)

    backend2.fuzz_handler = fuzz2
    orchestrator.run_fuzz(project, time_seconds=2, workers=1, seed=4, backend_name="fake")
    assert len(seen) == 1
    assert {b"OKseed", b"NEWSEED", b"corpus-from-run"} <= seen[0]


def test_run_fuzz_interrupt_stops_and_joins_workers_before_cleanup(tmp_path: Path, monkeypatch):
    import os
    import signal
    import time

    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=1, time="10s")
    backend = _fake_backend(monkeypatch, project)
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    stop_calls: list[float] = []

    def fuzz(spec, on_line):
        started.set()
        release.wait(5)
        finished.set()
        return ExecResult(exit_code=0, output="Done 1 runs in 1 second(s)", duration=0.01)

    def stop():
        stop_calls.append(time.monotonic())
        release.set()

    backend.fuzz_handler = fuzz
    backend.stop = stop  # type: ignore[method-assign]

    def interrupt_when_started():
        if started.wait(5):
            time.sleep(0.05)
            # A real SIGINT (like Ctrl-C), unlike _thread.interrupt_main(),
            # wakes the main thread out of its blocking Future.result() wait.
            os.kill(os.getpid(), signal.SIGINT)

    threading.Thread(target=interrupt_when_started, daemon=True).start()
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run_fuzz(
            project, time_seconds=10, workers=1, seed=1, backend_name="fake"
        )
    assert len(stop_calls) == 1
    assert release.is_set()
    assert finished.is_set()  # executor.shutdown(wait=True) joined the worker
    assert backend.closed is True
    workspace = Workspace(project)
    run_id = workspace.latest_run_id()
    assert run_id is not None
    meta = read_json(workspace.run_dir(run_id) / "meta.json")
    assert meta["status"] == "interrupted"
    assert not (workspace.fuzzkit_dir / ".work" / run_id).exists()


def test_run_fuzz_all_workers_failing_is_an_error(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=2, seed=1, time="10s")
    backend = _fake_backend(monkeypatch, project)
    backend.fuzz_handler = lambda spec, on_line: ExecResult(
        exit_code=-1, output="container exploded", duration=0.01
    )
    with pytest.raises(FuzzkitError, match="All workers for target 'decode' failed"):
        orchestrator.run_fuzz(
            project, time_seconds=10, workers=2, seed=1, backend_name="fake"
        )
    assert backend.closed is True
    meta = read_json(Workspace(project).run_dir(Workspace(project).latest_run_id()) / "meta.json")
    assert meta["status"] == "failed"


def test_run_fuzz_backend_creation_failure_finalizes_run_metadata(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project)

    def broken_create(*args, **kwargs):
        raise FuzzkitError("unknown backend")

    monkeypatch.setattr(orchestrator, "create_backend", broken_create)
    with pytest.raises(FuzzkitError, match="unknown backend"):
        orchestrator.run_fuzz(project, time_seconds=5, workers=1, seed=1, backend_name="fake")
    workspace = Workspace(project)
    run_ids = workspace.list_run_ids()
    assert len(run_ids) == 1
    meta = read_json(workspace.run_dir(run_ids[0]) / "meta.json")
    assert meta["status"] == "failed"
    assert meta["error"] == "unknown backend"
    assert meta["finished_at"] is not None
    assert not workspace.latest_run_file.exists()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"time_seconds": 0},
        {"time_seconds": -1},
        {"time_seconds": True},
        {"time_seconds": 1.5},
        {"workers": 0},
        {"workers": True},
        {"workers": 1.5},
        {"seed": "1"},
        {"seed": True},
    ],
)
def test_run_fuzz_rejects_invalid_cli_values(tmp_path: Path, monkeypatch, kwargs):
    project = tmp_path / "proj"
    write_fake_project(project)
    backend = _fake_backend(monkeypatch, project)
    with pytest.raises(FuzzkitError):
        orchestrator.run_fuzz(project, backend_name="fake", **kwargs)
    assert backend.fuzz_calls == []
    assert not (project / ".fuzzkit" / "runs").exists()


def test_run_fuzz_caps_merged_corpus_and_cleans_overflowing_out_files(
    tmp_path: Path, monkeypatch
):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=3, time="10s")
    backend = _fake_backend(monkeypatch, project)
    monkeypatch.setattr(orchestrator, "MAX_CORPUS_FILE_BYTES", 4)
    monkeypatch.setattr(orchestrator, "MAX_OUT_FILES_PER_ATTEMPT", 2)
    state = {"attempts": 0}

    def fuzz(spec, on_line):
        state["attempts"] += 1
        out = Path(spec.out_dir)
        if state["attempts"] == 1:
            (out / "crash-a").write_bytes(b"a\xff")
            (out / "crash-b").write_bytes(b"b\xff")
            (out / "crash-c").write_bytes(b"c\xff")
            return ExecResult(
                exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01
            )
        # Overflow files from attempt 1 must not leak into attempt 2.
        assert not (out / "crash-c").exists()
        (spec.corpus_dir / "small").write_bytes(b"ok")
        (spec.corpus_dir / "huge").write_bytes(b"123456789")
        return ExecResult(exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz
    outcome = orchestrator.run_fuzz(
        project, time_seconds=10, workers=1, seed=3, backend_name="fake", minimize=False
    )
    archived = sorted(
        p.name for p in (outcome.run_dir / "raw" / "decode").glob("worker-0-a1-*")
    )
    assert archived == ["worker-0-a1-crash-a", "worker-0-a1-crash-b"]
    run_corpus = outcome.run_dir / "corpus" / "decode"
    assert sorted(p.read_bytes() for p in run_corpus.iterdir()) == [b"ok"]
    persistent = Workspace(project).target_corpus_dir("decode")
    assert sorted(p.read_bytes() for p in persistent.iterdir()) == [b"ok"]


def test_reproduce_crash_rejects_unsafe_crash_id(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project)
    _fake_backend(monkeypatch, project)
    with pytest.raises(FuzzkitError, match="Unsafe crash id"):
        orchestrator.reproduce_crash(project, "../outside", backend_name="fake")


def test_run_fuzz_keeps_artifact_when_junk_sorts_before_it(tmp_path: Path, monkeypatch):
    project = tmp_path / "proj"
    write_fake_project(project, workers=1, seed=3, time="10s")
    backend = _fake_backend(monkeypatch, project)
    backend.repro_handler = crashing_repro_handler(project)
    monkeypatch.setattr(orchestrator, "MAX_OUT_FILES_PER_ATTEMPT", 1)
    state = {"attempts": 0}

    def fuzz(spec, on_line):
        state["attempts"] += 1
        out = Path(spec.out_dir)
        if state["attempts"] == 1:
            (out / "aaa-junk").write_bytes(b"junk")
            (out / "crash-keep").write_bytes(b"keep\xff")
            return ExecResult(
                exit_code=77,
                output="SUMMARY: libFuzzer: fuzz target exited",
                duration=0.01,
            )
        assert not (out / "aaa-junk").exists()
        assert not (out / "crash-keep").exists()
        return ExecResult(exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01)

    backend.fuzz_handler = fuzz
    outcome = orchestrator.run_fuzz(
        project, time_seconds=10, workers=1, seed=3, backend_name="fake", minimize=False
    )
    archived = sorted(
        p.name for p in (outcome.run_dir / "raw" / "decode").glob("worker-0-a1-*")
    )
    assert archived == ["worker-0-a1-crash-keep"]
    assert outcome.stats["targets"]["decode"]["raw_crashes"] == 1
