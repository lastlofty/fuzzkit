from pathlib import Path

from fakes import (
    FakeBackend,
    crashing_repro_handler,
    python_crash_output,
    write_fake_project,
)

from fuzzkit.paths import Workspace
from fuzzkit.runner.stream import ExecResult
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord, crash_id_for
from fuzzkit.triage.triage import (
    ARTIFACT_KINDS,
    RawCrash,
    kind_hint_from_name,
    reproduce_raw,
    triage_raw_crashes,
)
from fuzzkit.util import read_json, sha256_hex


def _setup(tmp_path: Path):
    config = write_fake_project(tmp_path)
    workspace = Workspace(tmp_path)
    backend = FakeBackend(tmp_path, config)
    run_id = "20990101-000000-test"
    run_dir = workspace.run_dir(run_id)
    run_dir.mkdir(parents=True)
    return workspace, config, backend, run_id, run_dir


def test_kind_hint_from_name():
    assert set(ARTIFACT_KINDS.values()) == {"crash", "timeout", "oom", "leak", "slow"}
    assert kind_hint_from_name("crash-deadbeef") == "crash"
    assert kind_hint_from_name("timeout-1234") == "timeout"
    assert kind_hint_from_name("oom-1234") == "oom"
    assert kind_hint_from_name("leak-1234") == "leak"
    assert kind_hint_from_name("slow-unit-1234") == "slow"
    assert kind_hint_from_name("something-else") == "crash"


def test_dedupes_identical_artifacts_across_workers(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    backend.repro_handler = crashing_repro_handler(tmp_path)
    payload = b"aaaa\xffbbbb"
    raw = [
        RawCrash("decode", "crash", payload, worker_id=0, raw_name="crash-a"),
        RawCrash("decode", "crash", payload, worker_id=1, raw_name="crash-b"),
        RawCrash("decode", "crash", payload, worker_id=1, raw_name="crash-c"),
    ]

    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=False,
    )

    # Identical artifacts are grouped before spending a reproduction on them.
    assert backend.repro_calls == [payload]
    assert outcome.unreproduced == []
    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    signature = "exception:ValueError @ src/mylib/codec.py:decode:10"
    assert crash.id == crash_id_for("decode", signature)
    assert crash.target == "decode"
    assert crash.kind == "exception"
    assert crash.exception_type == "ValueError"
    assert crash.message == "boom"
    assert crash.signature == signature
    assert crash.summary == "ValueError: boom"
    assert crash.entry == "mylib.codec:decode"
    assert crash.harness == ".fuzzkit/targets/decode.py"
    assert crash.backend == "fake"
    assert crash.image == "fuzzkit/fake:test"
    assert crash.worker_ids == [0, 1]
    assert crash.input_sha256 == sha256_hex(payload)
    assert crash.input_size == len(payload)
    assert crash.original_input_size == len(payload)
    assert crash.minimized is False
    assert crash.minimization_attempts == 0
    assert crash.status == "open"
    assert crash.first_seen == crash.last_seen
    assert crash.runs == [run_id]
    assert crash.run_id == run_id
    user_frames = [f for f in crash.frames if f["is_user"]]
    assert user_frames and user_frames[0]["file"] == "src/mylib/codec.py"
    assert crash.frames[0]["file"] == "/fuzz/harness.py"
    assert crash.frames[0]["is_harness"] is True
    assert "ValueError: boom" in crash.stack
    assert crash.repro["exit_code"] == 77
    assert crash.repro["minimized"] is False

    crash_dir = run_dir / f"crash-{crash.id}"
    assert (crash_dir / "input").read_bytes() == payload
    # Canonical cacheable copy of the input for CI/`repro` after cache restore.
    assert (workspace.crashes_dir / crash.id / "input").read_bytes() == payload
    meta = read_json(crash_dir / "meta.json")
    assert meta["id"] == crash.id
    assert meta["run_id"] == run_id
    assert meta["input"] == "input"
    assert meta["command"] == f"fuzzkit repro {crash.id}"

    index_data = read_json(workspace.index_path)
    assert list(index_data["crashes"]) == [crash.id]
    stored = index_data["crashes"][crash.id]
    assert stored["status"] == "open"
    assert stored["worker_ids"] == [0, 1]
    assert stored["runs"] == [run_id]
    assert meta["first_seen"] == stored["first_seen"]

    reloaded = CrashIndex(workspace)
    assert reloaded.get(crash.id).summary == "ValueError: boom"
    assert reloaded.crash_dir(crash.id) == crash_dir


def test_minimizes_and_merges_same_signature_from_different_inputs(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    backend.repro_handler = crashing_repro_handler(tmp_path)
    large = b"aaaaaaaa\xffbbbb"  # 13 bytes, worker 0
    small = b"cccc\xffdddd"  # 9 bytes, worker 1
    raw = [
        RawCrash("decode", "crash", large, worker_id=0, raw_name="crash-large"),
        RawCrash("decode", "crash", small, worker_id=1, raw_name="crash-small"),
    ]

    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=True,
        max_attempts=200,
        max_seconds=5.0,
    )

    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.worker_ids == [0, 1]
    assert crash.minimized is True
    assert crash.original_input_size == len(small)
    assert crash.minimization_attempts > 0
    stored_input = (run_dir / f"crash-{crash.id}" / "input").read_bytes()
    assert stored_input == b"\xff"
    assert crash.input_size == 1
    assert crash.input_sha256 == sha256_hex(stored_input)
    # One initial repro for the smallest artifact, ddmin attempts, then one
    # initial repro for the large artifact (which is merged without minimizing).
    assert backend.repro_calls[0] == small
    assert backend.repro_calls[-1] == large
    assert len(backend.repro_calls) < 1 + 200 + 1


def test_large_artifact_not_replaced_by_bigger_duplicate(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    backend.repro_handler = crashing_repro_handler(tmp_path)
    # Same length after minimization would be b"\xff"; use a marker that ddmin
    # cannot shrink below two bytes to exercise the size comparison.
    backend.repro_handler = lambda target, data: (
        ExecResult(exit_code=77, output=python_crash_output(
            "src/mylib/codec.py", line=10, function="decode", project_root=tmp_path
        ), duration=0.01)
        if data.endswith(b"\xff") and len(data) >= 2 and data[0:1] in (b"a", b"b")
        else ExecResult(exit_code=0, output="ok", duration=0.01)
    )
    # Artifacts are tried smallest-first, then by content hash.
    first, second = sorted([b"a\xff", b"b\xff"], key=sha256_hex)
    raw = [
        RawCrash("decode", "crash", first, worker_id=0, raw_name="crash-a"),
        RawCrash("decode", "crash", second, worker_id=1, raw_name="crash-b"),
    ]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=False,
    )
    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.worker_ids == [0, 1]
    # Equal length input from worker 1 does not replace the first stored one.
    assert (run_dir / f"crash-{crash.id}" / "input").read_bytes() == first


def test_small_artifacts_are_minimized_too(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    # libFuzzer artifacts are often tiny but not 1-minimal: a 7-byte input
    # containing the crash byte must still be reduced to just that byte.
    payload = b"PKT\x07\x00\x00\x00"
    backend.repro_handler = crashing_repro_handler(tmp_path, crash_marker=b"\x07")
    raw = [RawCrash("decode", "crash", payload, worker_id=0, raw_name="crash-small")]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=True,
        max_attempts=200,
        max_seconds=5.0,
    )
    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.minimized is True
    assert crash.original_input_size == len(payload)
    assert crash.input_size == 1
    assert crash.minimization_attempts > 0
    stored = (run_dir / f"crash-{crash.id}" / "input").read_bytes()
    assert stored == b"\x07"


def test_unreproduced_and_failed_reproductions(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)

    def handler(target, data: bytes) -> ExecResult:
        if data == b"explode":
            raise RuntimeError("engine exploded")
        return ExecResult(exit_code=0, output="Executed input\n", duration=0.01)

    backend.repro_handler = handler
    raw = [
        RawCrash("decode", "crash", b"no-crash", worker_id=0, raw_name="crash-1"),
        RawCrash("decode", "crash", b"explode", worker_id=0, raw_name="crash-2"),
    ]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
    )
    assert outcome.crashes == []
    assert len(outcome.unreproduced) == 2
    by_name = {u["raw_name"]: u for u in outcome.unreproduced}
    assert by_name["crash-1"]["reason"] == "Executed input"
    assert by_name["crash-1"]["size"] == len(b"no-crash")
    assert by_name["crash-1"]["sha256"] == sha256_hex(b"no-crash")
    assert by_name["crash-2"]["reason"] == "reproduce failed: engine exploded"
    assert not list(run_dir.glob("crash-*"))
    assert not workspace.index_path.exists() or read_json(workspace.index_path)["crashes"] == {}


def test_oom_artifact_is_reproduced_without_minimization(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=0, output="ERROR: libFuzzer: out-of-memory", duration=0.05
    )
    raw = [RawCrash("decode", "oom", b"x" * 64, worker_id=0, raw_name="oom-1")]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=True,
    )
    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.kind == "oom"
    assert crash.exception_type == "OutOfMemory"
    assert crash.signature == "oom"
    assert crash.minimized is False
    assert crash.input_size == 64
    assert len(backend.repro_calls) == 1  # no minimization attempts


def test_distinct_crashes_and_fixed_crash_regresses(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)

    def handler(target, data: bytes) -> ExecResult:
        if data.startswith(b"A"):
            output = python_crash_output(
                "src/mylib/codec.py", line=10, function="decode",
                exc_type="ValueError", message="boom", project_root=tmp_path,
            )
        else:
            output = python_crash_output(
                "src/mylib/codec.py", line=20, function="helper",
                exc_type="ZeroDivisionError", message="division by zero", project_root=tmp_path,
            )
        return ExecResult(exit_code=77, output=output, duration=0.01)

    backend.repro_handler = handler
    sig_a = "exception:ValueError @ src/mylib/codec.py:decode:10"
    sig_b = "exception:ZeroDivisionError @ src/mylib/codec.py:helper:20"
    id_a = crash_id_for("decode", sig_a)
    id_b = crash_id_for("decode", sig_b)

    # A crash with signature A was found earlier and marked fixed.
    index = CrashIndex(workspace)
    old = CrashRecord(
        id=id_a,
        target="decode",
        kind="exception",
        signature=sig_a,
        exception_type="ValueError",
        message="boom",
        input_sha256=sha256_hex(b"A"),
        input_size=1,
        run_id="old-run",
        runs=["old-run"],
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        status="fixed",
        fixed_at="fix-run",
    )
    index.upsert(old, seen_at="2026-01-01T00:00:00Z")
    index.save()

    raw = [
        RawCrash("decode", "crash", b"A-input", worker_id=0, raw_name="crash-a"),
        RawCrash("decode", "crash", b"B-input", worker_id=0, raw_name="crash-b"),
    ]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=False,
    )
    by_id = {c.id: c for c in outcome.crashes}
    assert set(by_id) == {id_a, id_b}
    assert by_id[id_a].regressed_at == run_id
    assert by_id[id_a].status == "open"
    assert by_id[id_a].runs == ["old-run", run_id]
    assert by_id[id_a].first_seen == "2026-01-01T00:00:00Z"
    assert by_id[id_b].regressed_at is None
    assert by_id[id_b].kind == "exception"

    reloaded = CrashIndex(workspace)
    stored_a = reloaded.get(id_a)
    assert stored_a.status == "open"
    assert stored_a.regressed_at == run_id
    assert stored_a.fixed_at is None
    assert stored_a.runs == ["old-run", run_id]
    assert stored_a.first_seen == "2026-01-01T00:00:00Z"
    assert reloaded.get(id_b).status == "open"
    assert (run_dir / f"crash-{id_a}" / "input").read_bytes() == b"A-input"
    assert (run_dir / f"crash-{id_b}" / "input").read_bytes() == b"B-input"


def test_reproduce_raw_normalizes_and_reports_meta(tmp_path: Path):
    workspace, config, backend, _run_id, _run_dir = _setup(tmp_path)
    backend.repro_handler = crashing_repro_handler(tmp_path)
    normalized, reproduced, meta = reproduce_raw(
        workspace=workspace,
        config=config,
        backend=backend,
        target_name="decode",
        data=b"x\xffy",
        kind_hint="crash",
    )
    assert reproduced is True
    assert normalized.kind == "exception"
    assert normalized.signature == "exception:ValueError @ src/mylib/codec.py:decode:10"
    assert meta["backend"] == "fake"
    assert meta["image"] == "fuzzkit/fake:test"
    assert meta["exit_code"] == 77
    assert meta["timed_out"] is False
    assert "ValueError: boom" in meta["output_tail"]
    assert backend.repro_calls == [b"x\xffy"]


def test_minimization_error_keeps_reproduced_crash(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    calls = []

    def handler(target, data: bytes) -> ExecResult:
        calls.append(data)
        if len(calls) == 1:
            return ExecResult(
                exit_code=77,
                output=python_crash_output(
                    "src/mylib/codec.py", line=10, function="decode", project_root=tmp_path
                ),
                duration=0.01,
            )
        raise RuntimeError("engine died mid-minimization")

    backend.repro_handler = handler
    raw = [RawCrash("decode", "crash", b"abcdef\xffgh", worker_id=0, raw_name="crash-x")]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=True,
    )

    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.minimized is False
    assert crash.minimization_attempts == 0
    assert crash.input_size == len(b"abcdef\xffgh")
    assert (run_dir / f"crash-{crash.id}" / "input").read_bytes() == b"abcdef\xffgh"
    assert (workspace.crashes_dir / crash.id / "input").read_bytes() == b"abcdef\xffgh"
    assert backend.repro_calls[0] == b"abcdef\xffgh"


def test_minimization_refreshes_metadata_from_final_confirming_replay(tmp_path: Path):
    workspace, config, backend, run_id, run_dir = _setup(tmp_path)
    outputs = []

    def handler(target, data: bytes) -> ExecResult:
        outputs.append(data)
        variant = "initial" if len(outputs) == 1 else "final"
        output = python_crash_output(
            "src/mylib/codec.py",
            line=10,
            function="decode",
            message=f"boom {variant}",
            project_root=tmp_path,
        )
        return ExecResult(exit_code=77, output=output, duration=0.01 * len(outputs))

    backend.repro_handler = handler
    raw = [RawCrash("decode", "crash", b"xxxx\xffyyyy", worker_id=0, raw_name="crash-x")]
    outcome = triage_raw_crashes(
        workspace=workspace,
        config=config,
        run_id=run_id,
        run_dir=run_dir,
        raw_crashes=raw,
        backend=backend,
        minimize=True,
        max_attempts=200,
        max_seconds=5.0,
    )

    assert len(outcome.crashes) == 1
    crash = outcome.crashes[0]
    assert crash.minimized is True
    assert crash.input_size == 1
    assert crash.message == "boom final"
    assert crash.summary == "ValueError: boom final"
    assert crash.repro["duration_seconds"] == round(0.01 * len(outputs), 3)
    assert "ValueError: boom final" in crash.repro["output_tail"]
    stored = read_json(run_dir / f"crash-{crash.id}" / "meta.json")
    assert stored["message"] == "boom final"


def test_duplicate_replacement_refreshes_crash_fields(tmp_path: Path):
    from fuzzkit.triage.normalize import NormalizedCrash, StackFrame
    from fuzzkit.triage.triage import _apply_repro_details

    _workspace, _config, backend, run_id, _ = _setup(tmp_path)
    previous = CrashRecord(
        id="aaaa1111",
        target="decode",
        kind="exception",
        signature="exception:ValueError @ src/mylib/codec.py:decode:10",
        exception_type="ValueError",
        message="first message",
        summary="ValueError: first message",
        input_sha256="0" * 64,
        input_size=100,
        original_input_size=100,
        minimized=False,
        minimization_attempts=7,
        frames=[],
        stack="old stack",
        entry="old.entry",
        harness="old-harness",
        backend="old-backend",
        image="old-image",
        run_id=run_id,
        repro={"exit_code": 1, "timed_out": False, "duration_seconds": 9.9},
    )
    normalized = NormalizedCrash(
        kind="exception",
        exception_type="ValueError",
        message="second message",
        frames=[StackFrame("src/mylib/codec.py", 10, "decode", is_user=True)],
        signature=previous.signature,
        stack="new stack",
        summary="ValueError: second message",
    )
    data = b"small"
    _apply_repro_details(
        previous,
        normalized=normalized,
        repro_meta={
            "backend": backend.name,
            "image": backend.image_ref,
            "exit_code": 77,
            "timed_out": False,
            "duration_seconds": 0.02,
            "output_tail": "ValueError: second message",
        },
        data=data,
        minimized=False,
        attempts=0,
        original_input_size=len(data),
        reproduced_at="2030-01-01T00:00:00Z",
    )
    assert previous.message == "second message"
    assert previous.summary == "ValueError: second message"
    assert previous.stack == "new stack"
    assert previous.input_sha256 == sha256_hex(data)
    assert previous.input_size == len(data)
    assert previous.original_input_size == len(data)
    assert previous.minimization_attempts == 0
    assert previous.frames == [
        {"file": "src/mylib/codec.py", "line": 10, "function": "decode", "is_user": True, "is_harness": False}
    ]
    assert previous.repro["exit_code"] == 77
    assert previous.repro["duration_seconds"] == 0.02
    assert previous.repro["minimized"] is False
    assert previous.repro["reproduced_at"] == "2030-01-01T00:00:00Z"


def test_reproduce_raw_timeout_is_reproduced_without_exit_code(tmp_path: Path):
    workspace, config, backend, _, _ = _setup(tmp_path)
    backend.repro_handler = lambda target, data: ExecResult(
        exit_code=0, output="hung", timed_out=True, duration=5.0
    )
    normalized, reproduced, meta = reproduce_raw(
        workspace=workspace,
        config=config,
        backend=backend,
        target_name="decode",
        data=b"slow",
        kind_hint="timeout",
    )
    assert reproduced is True
    assert normalized.kind == "timeout"
    assert normalized.signature == "timeout"
    assert meta["timed_out"] is True
