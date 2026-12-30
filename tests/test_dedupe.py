from pathlib import Path

from fuzzkit.paths import Workspace
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord, crash_id_for
from fuzzkit.util import read_json, write_json


def make_record(crash_id: str = "aaaa1111", target: str = "parse", run_id: str = "run-1", **overrides) -> CrashRecord:
    base = dict(
        id=crash_id,
        target=target,
        kind="exception",
        signature="exception:ValueError @ src/mod.py:parse:10",
        exception_type="ValueError",
        message="boom",
        input_sha256="0" * 64,
        input_size=3,
        original_input_size=3,
        run_id=run_id,
        worker_ids=[0],
        frames=[{"file": "src/mod.py", "line": 10, "function": "parse", "is_user": True, "is_harness": False}],
        stack="Traceback ...",
        summary="ValueError: boom",
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        runs=[run_id],
        entry="pkg.mod:parse",
        harness=".fuzzkit/targets/parse.py",
        backend="docker",
        image="fuzzkit/proj:abc",
    )
    base.update(overrides)
    return CrashRecord(**base)


def test_crash_id_is_deterministic_per_target_and_signature():
    a = crash_id_for("parse", "exception:ValueError @ a.py:f:1")
    assert a == crash_id_for("parse", "exception:ValueError @ a.py:f:1")
    assert a != crash_id_for("other", "exception:ValueError @ a.py:f:1")
    assert a != crash_id_for("parse", "exception:ValueError @ a.py:f:2")
    assert len(a) == 8
    assert all(c in "0123456789abcdef" for c in a)


def test_record_roundtrip():
    record = make_record(minimized=True, original_input_size=50, regressed_at="run-9")
    data = record.to_dict()
    assert data["command"] == "fuzzkit repro aaaa1111"
    assert data["input"] == "input"
    restored = CrashRecord.from_dict(data)
    assert restored == record


def test_record_from_minimal_dict():
    record = CrashRecord.from_dict({"id": "x", "target": "t"})
    assert record.kind == "unknown"
    assert record.status == "open"
    assert record.input_size == 0
    assert record.original_input_size is None


def test_index_insert_and_reload(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    assert index.all() == []
    record = index.upsert(make_record(), seen_at="2026-02-01T10:00:00Z")
    assert record.first_seen == "2026-01-01T00:00:00Z"
    assert record.last_seen == "2026-02-01T10:00:00Z"
    assert record.runs == ["run-1"]
    index.save()
    assert workspace.index_path.is_file()

    reloaded = CrashIndex(workspace)
    assert list(reloaded.crashes) == ["aaaa1111"]
    assert reloaded.get("aaaa1111") == record
    assert reloaded.get("nope") is None


def test_index_upsert_merges_existing(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(worker_ids=[0], runs=["run-1"], run_id="run-1"))
    second = make_record(
        message="boom again",
        input_sha256="1" * 64,
        input_size=1,
        worker_ids=[1, 2],
        runs=["run-2"],
        run_id="run-2",
        first_seen="2026-03-01T00:00:00Z",
    )
    merged = index.upsert(second, seen_at="2026-03-01T00:00:00Z")
    assert merged.first_seen == "2026-01-01T00:00:00Z"  # original first_seen wins
    assert merged.last_seen == "2026-03-01T00:00:00Z"
    assert merged.run_id == "run-2"
    assert merged.runs == ["run-1", "run-2"]
    assert merged.worker_ids == [0, 1, 2]
    assert merged.message == "boom again"
    assert merged.input_size == 1
    assert len(index.crashes) == 1


def test_index_fixed_and_reopened_on_regression(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(target="parse"))
    index.upsert(make_record(crash_id="bbbb2222", target="other", run_id="run-1"))
    fixed = index.mark_fixed("parse", "run-fix")
    assert [c.id for c in fixed] == ["aaaa1111"]
    assert fixed[0].status == "fixed"
    assert fixed[0].fixed_at == "run-fix"
    assert index.get("bbbb2222").status == "open"
    assert index.mark_fixed("parse", "run-fix-2") == []

    reopened = index.upsert(make_record(run_id="run-regress", runs=["run-regress"]))
    assert reopened.status == "open"
    assert reopened.regressed_at == "run-regress"
    assert reopened.fixed_at is None
    assert reopened.runs == ["run-1", "run-regress"]


def test_index_for_target_and_ordering(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(crash_id="cccc3333", target="b", first_seen="2026-01-02T00:00:00Z"), seen_at="2026-01-02T00:00:00Z")
    index.upsert(make_record(crash_id="aaaa1111", target="a", first_seen="2026-01-03T00:00:00Z"), seen_at="2026-01-03T00:00:00Z")
    index.upsert(make_record(crash_id="bbbb2222", target="a", first_seen="2026-01-01T00:00:00Z"), seen_at="2026-01-01T00:00:00Z")
    assert [c.id for c in index.all()] == ["bbbb2222", "cccc3333", "aaaa1111"]
    assert [c.id for c in index.for_target("a")] == ["bbbb2222", "aaaa1111"]
    assert index.planned_id("a", "sig") == crash_id_for("a", "sig")


def test_rebuild_from_runs(tmp_path: Path):
    workspace = Workspace(tmp_path)
    r1 = workspace.run_dir("20260101-000000-aaaa")
    r2 = workspace.run_dir("20260102-000000-bbbb")
    for run_dir in (r1, r2):
        (run_dir / "meta.json").parent.mkdir(parents=True, exist_ok=True)
        write_json(run_dir / "meta.json", {"run_id": run_dir.name})
    first = make_record(
        run_id="20260101-000000-aaaa",
        runs=["20260101-000000-aaaa"],
        first_seen="2026-01-01T00:00:00Z",
        message="first",
        input_size=5,
    )
    later = make_record(
        run_id="20260102-000000-bbbb",
        runs=["20260102-000000-bbbb"],
        first_seen="2026-01-02T00:00:00Z",
        message="later",
        input_size=1,
        minimized=True,
    )
    other = make_record(
        crash_id="ffff9999",
        target="parse",
        run_id="20260102-000000-bbbb",
        runs=["20260102-000000-bbbb"],
        first_seen="2026-01-02T00:00:00Z",
        status="fixed",
        fixed_at="run-fix",
    )
    for run_dir, record in ((r1, first), (r2, later), (r2, other)):
        crash_dir = run_dir / f"crash-{record.id}"
        crash_dir.mkdir(parents=True, exist_ok=True)
        write_json(crash_dir / "meta.json", record.to_dict())
    # Junk entries are ignored
    junk = r1 / "crash-junk" / "meta.json"
    write_json(junk, {"no_id": True})
    (r1 / "crash-broken").mkdir()
    (r1 / "crash-broken" / "meta.json").write_text("{not json", encoding="utf-8")

    index = CrashIndex(workspace)
    index.rebuild_from_runs()
    assert set(index.crashes) == {"aaaa1111", "ffff9999"}
    record = index.get("aaaa1111")
    assert record.first_seen == "2026-01-01T00:00:00Z"  # earliest kept
    assert record.runs == ["20260101-000000-aaaa", "20260102-000000-bbbb"]
    assert record.message == "later"  # latest artifact details win
    assert record.minimized is True
    assert record.input_size == 1
    assert index.get("ffff9999").status == "fixed"
    saved = read_json(workspace.index_path)
    assert set(saved["crashes"]) == {"aaaa1111", "ffff9999"}
    assert saved["version"] == 1


def test_index_upsert_updates_entry(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(entry="pkg.mod:old"))
    updated = index.upsert(make_record(entry="pkg.mod:new", run_id="run-2", runs=["run-2"]))
    assert updated.entry == "pkg.mod:new"
    assert index.get("aaaa1111").entry == "pkg.mod:new"


def test_mark_fixed_only_selected_clears_regressed_at(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(status="open", regressed_at="run-regress"))
    index.upsert(make_record(crash_id="bbbb2222", target="parse", run_id="run-1"))

    # Only the replayed crash id may be marked fixed; a crash whose input was
    # missing (not replayed) stays open.
    fixed = index.mark_fixed("parse", "run-fix", only={"bbbb2222"})
    assert [c.id for c in fixed] == ["bbbb2222"]
    assert index.get("aaaa1111").status == "open"
    assert index.get("aaaa1111").regressed_at == "run-regress"

    fixed_again = index.mark_fixed("parse", "run-fix-2", only={"aaaa1111"})
    assert [c.id for c in fixed_again] == ["aaaa1111"]
    assert fixed_again[0].status == "fixed"
    assert fixed_again[0].fixed_at == "run-fix-2"
    assert fixed_again[0].regressed_at is None


def test_rebuild_applies_ci_fixed_and_regressed_state(tmp_path: Path):
    workspace = Workspace(tmp_path)
    r1 = "20260101-000000-aaaa"
    r2 = "20260102-000000-bbbb"
    r3 = "20260103-000000-cccc"
    r4 = "20260104-000000-dddd"
    for run_id in (r1, r2, r3, r4):
        run_dir = workspace.run_dir(run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        write_json(run_dir / "meta.json", {"run_id": run_id, "kind": "fuzz"})

    record = make_record(run_id=r1, runs=[r1])
    crash_dir = workspace.run_dir(r1) / f"crash-{record.id}"
    crash_dir.mkdir(parents=True)
    write_json(crash_dir / "meta.json", record.to_dict())

    write_json(workspace.run_dir(r2) / "meta.json", {"kind": "ci", "fixed": [record.id]})
    write_json(workspace.run_dir(r3) / "meta.json", {"kind": "ci", "regressed": [record.id]})
    write_json(workspace.run_dir(r4) / "meta.json", {"kind": "ci", "fixed": [record.id]})

    index = CrashIndex(workspace)
    index.rebuild_from_runs()
    rebuilt = index.get(record.id)
    assert rebuilt.status == "fixed"
    assert rebuilt.fixed_at == r4
    assert rebuilt.regressed_at is None
    assert read_json(workspace.index_path)["crashes"][record.id]["status"] == "fixed"

    # Removing the last fixing run leaves it open/regressed.
    import shutil

    shutil.rmtree(workspace.run_dir(r4))
    index = CrashIndex(workspace)
    index.rebuild_from_runs()
    rebuilt = index.get(record.id)
    assert rebuilt.status == "open"
    assert rebuilt.regressed_at == r3
    assert rebuilt.fixed_at is None


def test_input_path_prefers_canonical_cache_then_run_dir(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(run_id="run-2", runs=["run-2"]))
    assert index.input_path("aaaa1111") is None

    run_input = workspace.run_dir("run-2") / "crash-aaaa1111" / "input"
    run_input.parent.mkdir(parents=True)
    run_input.write_bytes(b"legacy")
    assert index.input_path("aaaa1111") == run_input

    canonical = workspace.crashes_dir / "aaaa1111" / "input"
    canonical.parent.mkdir(parents=True)
    canonical.write_bytes(b"canonical")
    assert index.input_path("aaaa1111") == canonical


def test_crash_dir_lookup_prefers_record_run_then_searches(tmp_path: Path):
    workspace = Workspace(tmp_path)
    index = CrashIndex(workspace)
    index.upsert(make_record(run_id="run-2", runs=["run-1", "run-2"]))
    expected = workspace.run_dir("run-2") / "crash-aaaa1111"
    expected.mkdir(parents=True)
    fallback_dir = workspace.run_dir("run-1") / "crash-aaaa1111"
    assert index.crash_dir("aaaa1111") == expected

    # Remove record's run dir; the fallback search finds the older run
    import shutil

    shutil.rmtree(expected.parent)
    fallback_dir.mkdir(parents=True)
    write_json(fallback_dir.parent / "meta.json", {"run_id": "run-1"})
    assert index.crash_dir("aaaa1111") == fallback_dir
    assert index.crash_dir("missing") is None
