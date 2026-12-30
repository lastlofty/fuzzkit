import json
from pathlib import Path

import pytest

from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.report import FORMATS, write_reports
from fuzzkit.report.builder import build_report_context, preview_bytes
from fuzzkit.report.html import render_html, sparkline_svg
from fuzzkit.report.markdown import render_markdown
from fuzzkit.report.sarif import FINGERPRINT_KEY, SARIF_SCHEMA, render_sarif
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord
from fuzzkit.util import write_json

RUN_ID = "20260101-000000-aaaa"
STARTED = "2026-01-01T00:00:00Z"
FINISHED = "2026-01-01T00:01:01Z"


def _timeline(levels):
    return [
        {
            "t": 0.1 * (i + 1),
            "execs": 10 * (i + 1),
            "cov": cov,
            "ft": cov * 2,
            "exec_per_sec": 100,
            "corpus_entries": i + 1,
            "corpus_bytes": 100 * (i + 1),
        }
        for i, cov in enumerate(levels)
    ]


def _write_run(workspace: Workspace, run_id: str, meta: dict, stats: dict | None = None) -> Path:
    run_dir = workspace.run_dir(run_id)
    (run_dir).mkdir(parents=True, exist_ok=True)
    base_meta = {
        "run_id": run_id,
        "kind": "fuzz",
        "status": "completed",
        "started_at": STARTED,
        "finished_at": FINISHED,
        "duration_seconds": 61,
        "backend": "docker",
        "image": "fuzzkit/demo:abc123",
        "seed": 42,
        "targets": [
            {
                "name": "parse",
                "entry": "pkg.mod:parse",
                "harness": ".fuzzkit/targets/parse.py",
                "timeout_seconds": 30,
            }
        ],
        "crashes": [],
        "unreproduced": [],
    }
    base_meta.update(meta)
    write_json(run_dir / "meta.json", base_meta)
    if stats is not None:
        write_json(run_dir / "stats.json", stats)
    return run_dir


def _fuzz_stats(levels=(5, 20, 40)):
    workers = [
        {
            "worker_id": 1,
            "seed": 43,
            "exit_code": 0,
            "execs": 12345,
            "cov": max(levels),
            "ft": max(levels) * 2,
            "exec_per_sec": 100,
            "corpus_entries": 5,
            "duration_seconds": 1.0,
            "timeline": _timeline(levels),
        },
        {
            "worker_id": 0,
            "seed": 42,
            "exit_code": 77,
            "execs": 100,
            "cov": 3,
            "ft": 6,
            "exec_per_sec": 50,
            "corpus_entries": 1,
            "duration_seconds": 0.1,
            "timeline": _timeline([1, 2, 3]),
        },
    ]
    return {
        "run_id": RUN_ID,
        "totals": {
            "execs": 12345,
            "exec_per_sec": 150,
            "crashes_raw": 0,
            "crashes_unique": 0,
            "corpus_entries": 5,
            "new_corpus_entries": 2,
        },
        "targets": {
            "parse": {
                "seconds": 60,
                "workers": workers,
                "total_execs": 12345,
                "exec_per_sec": 150,
                "max_cov": max(levels),
                "max_ft": max(levels) * 2,
                "corpus_entries": 5,
                "corpus_bytes": 2048,
                "new_corpus_entries": 2,
                "raw_crashes": 0,
            }
        },
    }


def _crash_payload(cid: str, **overrides) -> dict:
    base = {
        "id": cid,
        "target": "parse",
        "entry": "pkg.mod:parse",
        "kind": "exception",
        "exception_type": "ValueError",
        "message": "bad",
        "summary": "ValueError: bad",
        "signature": "exception:ValueError @ src/mod.py:parse:10",
        "input_size": 5,
        "original_input_size": 5,
        "minimized": False,
        "minimization_attempts": 0,
        "first_seen": STARTED,
        "last_seen": STARTED,
        "runs": [RUN_ID],
        "run_id": RUN_ID,
        "stack": "Traceback (most recent call last):\nValueError: bad",
        "repro": {"exit_code": 77, "duration_seconds": 0.12, "backend": "docker"},
        "command": f"fuzzkit repro {cid}",
    }
    base.update(overrides)
    return base


def _index_record(cid: str, **overrides) -> CrashRecord:
    base = dict(
        id=cid,
        target="parse",
        kind="exception",
        signature=f"exception:ValueError:{cid}",
        exception_type="ValueError",
        message="bad",
        input_sha256="0" * 64,
        input_size=5,
        run_id=RUN_ID,
        runs=[RUN_ID],
        first_seen=STARTED,
        last_seen=STARTED,
        status="open",
        entry="pkg.mod:parse",
        harness=".fuzzkit/targets/parse.py",
    )
    base.update(overrides)
    return CrashRecord(**base)


def test_preview_bytes():
    small = preview_bytes(b"hello")
    assert small == {
        "size": 5,
        "truncated": False,
        "repr": "b'hello'",
        "hex": b"hello".hex(),
        "ascii": "hello",
        "printable_ratio": 1.0,
    }
    data = b"A\x00\tB" + b"Z" * 20
    preview = preview_bytes(data, limit=8)
    assert preview["size"] == len(data)
    assert preview["truncated"] is True
    assert preview["repr"].endswith("...")
    assert len(preview["hex"]) == 16
    assert preview["ascii"] == "A..BZZZZ"
    assert preview["printable_ratio"] == 7 / 8
    assert preview_bytes(b"") == {
        "size": 0,
        "truncated": False,
        "repr": "b''",
        "hex": "",
        "ascii": "",
        "printable_ratio": 0.0,
    }


def test_empty_fuzz_report_context_and_renderers(tmp_path: Path):
    workspace = Workspace(tmp_path)
    stats = _fuzz_stats()
    run_dir = _write_run(
        workspace,
        RUN_ID,
        {"unreproduced": [{"target": "parse", "raw_name": "crash-x", "reason": "bad"}]},
        stats,
    )

    ctx = build_report_context(workspace, RUN_ID)
    assert ctx["run_id"] == RUN_ID
    assert ctx["kind"] == "fuzz"
    assert ctx["status"] == "completed"
    assert ctx["duration"] == "1m01s"
    assert ctx["duration_seconds"] == 61
    assert ctx["total_execs"] == 12345
    assert ctx["crashes"] == [] and ctx["new_crashes"] == []
    assert ctx["fixed_ids"] == [] and ctx["regressed_ids"] == []
    assert ctx["totals"]["crashes_unique"] == 0
    assert ctx["targets"][0]["name"] == "parse"
    assert ctx["targets"][0]["max_cov"] == 40
    assert ctx["targets"][0]["max_ft"] == 80
    assert ctx["targets"][0]["has_chart"] is True
    # The worker with the best coverage timeline is used for the chart.
    chart = ctx["targets"][0]["chart"]
    assert [p["cov"] for p in chart] == [5, 20, 40]
    assert len(ctx["unreproduced"]) == 1
    assert ctx["known"] == []

    md = render_markdown(ctx)
    assert f"# Fuzzkit report — `{RUN_ID}`" in md
    assert "| Backend | docker (`fuzzkit/demo:abc123`) |" in md
    assert "| Executions | 12,345 |" in md
    assert "| Unique crashes | 0 (new: 0) |" in md
    assert "| Corpus entries | 5 (+2 new) |" in md
    assert "## Targets & coverage" in md
    assert "### `parse`" in md
    assert "Executions: 12,345" in md
    assert "Coverage: 40 edges / 80 features" in md
    assert "Coverage growth (edges over time, sampled):" in md
    assert "min 5 -> max 40 edges" in md
    assert "## Crashes in this run (0)" in md
    assert "No crashes recorded in this run." in md
    assert "## Unreproduced artifacts (1)" in md
    assert "| parse | crash-x | bad |" in md
    assert "### New in this run (0)" in md
    assert "Nothing new found in this run." in md
    assert "No crashes were confirmed fixed in this run." in md
    assert "No regressions in this run." in md
    assert "No crashes are known for this project yet." in md
    assert "{%" not in md and "{{" not in md

    html = render_html(ctx)
    assert html.startswith("<!doctype html>")
    assert "Fuzzkit report" in html
    assert RUN_ID in html
    assert '<svg class="spark"' in html
    assert "fuzzkit/demo:abc123" in html
    assert "No crashes recorded in this run." in html
    assert "Unreproduced artifacts" in html
    assert "Nothing new found in this run." in html
    assert "Target <code>parse</code>" in html
    assert '<div class="label">Executions</div>' in html
    assert '<div class="label">Coverage</div>' in html
    assert "{%" not in html and "{{" not in html
    assert run_dir == workspace.run_dir(RUN_ID)


def test_chart_selection_and_downsampling(tmp_path: Path):
    workspace = Workspace(tmp_path)
    stats = _fuzz_stats(levels=tuple(range(200)))
    _write_run(workspace, RUN_ID, {}, stats)
    ctx = build_report_context(workspace, RUN_ID)
    chart = ctx["targets"][0]["chart"]
    assert len(chart) <= 121
    assert chart[0]["cov"] == 0
    assert chart[-1]["cov"] == 199
    assert [p["cov"] for p in chart] == sorted(p["cov"] for p in chart)


def test_build_context_missing_run_and_corrupt_meta(tmp_path: Path):
    workspace = Workspace(tmp_path)
    with pytest.raises(FuzzkitError, match="Run 'nope' not found"):
        build_report_context(workspace, "nope")
    run_dir = workspace.run_dir("bad")
    run_dir.mkdir(parents=True)
    (run_dir / "meta.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        build_report_context(workspace, "bad")


def test_crash_report_includes_trophies_and_escapes_html(tmp_path: Path):
    workspace = Workspace(tmp_path)
    stats = _fuzz_stats()
    stats["totals"].update({"crashes_raw": 3, "crashes_unique": 1})
    stats["targets"]["parse"]["raw_crashes"] = 3
    stats["targets"]["parse"]["new_corpus_entries"] = 2

    run_dir = _write_run(workspace, RUN_ID, {}, stats)
    payload = b"\x00abc\xff"
    crash_dir = run_dir / "crash-deadbeef"
    crash_dir.mkdir()
    (crash_dir / "input").write_bytes(payload)
    crash = _crash_payload(
        "deadbeef",
        summary="ValueError: bad <tag> & worse",
        stack="Traceback <script>alert(1)</script>\nValueError: bad",
        input_size=len(payload),
        original_input_size=40,
        minimized=True,
        minimization_attempts=7,
        runs=[RUN_ID, "20260102-000000-bbbb"],
    )
    write_json(crash_dir / "meta.json", crash)

    # Known-crash index with open, fixed (from meta) and regressed (from meta).
    index = CrashIndex(workspace)
    index.upsert(_index_record("deadbeef", first_seen="2025-12-31T00:00:00Z"))
    index.upsert(
        _index_record(
            "f1xed001", status="fixed", fixed_at=RUN_ID, exception_type="ZeroDivisionError",
            summary="ZeroDivisionError: fixed one",
        )
    )
    index.upsert(
        _index_record(
            "re9re550", status="open", regressed_at=RUN_ID, fixed_at=None,
            exception_type="IndexError", summary="IndexError: regressed again",
        )
    )
    index.save()
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    meta["fixed"] = ["f1xed001", "re9re550"]
    meta["regressed"] = ["re9re550"]
    write_json(run_dir / "meta.json", meta)

    ctx = build_report_context(workspace, RUN_ID)
    assert ctx["fixed_ids"] == ["f1xed001", "re9re550"]
    # An id listed as fixed takes precedence over regressed.
    assert ctx["regressed_ids"] == []
    assert [c["id"] for c in ctx["fixed_crashes"]] == ["f1xed001", "re9re550"]
    assert ctx["regressed_crashes"] == []
    assert len(ctx["crashes"]) == 1
    c = ctx["crashes"][0]
    assert c["is_new"] is True
    assert c["command"] == "fuzzkit repro deadbeef"
    assert c["repro_count"] == 2
    assert c["preview"]["size"] == len(payload)
    assert c["preview"]["repr"] == repr(payload)
    assert c["preview"]["hex"] == payload.hex()
    assert [x["id"] for x in ctx["new_crashes"]] == ["deadbeef"]
    assert [row["id"] for row in ctx["known"]] == ["deadbeef", "f1xed001", "re9re550"]

    md = render_markdown(ctx)
    assert "## Crashes in this run (1)" in md
    assert "### `ValueError` — `crash-deadbeef` _(new in this run)_" in md
    assert "**Summary:** ValueError: bad <tag> & worse" in md
    assert "minimized from 40 bytes in 7 attempts" in md
    assert "**Seen in runs:** 2" in md
    assert "**Reproduce:** `fuzzkit repro deadbeef`" in md
    assert "Reproduction:** exit 77 in 0.12s on `docker`" in md
    assert "```text" in md and repr(payload) in md
    assert "hex:   " + payload.hex() in md
    assert "### New in this run (1)" in md
    assert "`crash-deadbeef` — `ValueError` in `parse`: ValueError: bad <tag> & worse" in md
    assert "### Fixed after regression (2)" in md
    assert "fixed in run `" + RUN_ID + "`" in md
    assert "### Regressed (0)" in md
    assert "No regressions in this run." in md
    assert "fixed" in md

    html = render_html(ctx)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "bad &lt;tag&gt; &amp; worse" in html
    assert "crash-deadbeef" in html
    assert "minimized from 40 bytes in 7 attempts" in html
    assert "fuzzkit repro deadbeef" in html
    assert "new" in html
    assert "fixed" in html

    # A crash that was already known before this run is not "new".
    crash2 = _crash_payload("deadbeef", first_seen="2025-12-31T00:00:00Z", runs=[RUN_ID])
    write_json(crash_dir / "meta.json", crash2)
    ctx2 = build_report_context(workspace, RUN_ID)
    assert ctx2["crashes"][0]["is_new"] is False
    assert ctx2["new_crashes"] == []
    md2 = render_markdown(ctx2)
    assert "_(new in this run)_" not in md2
    assert "Nothing new found in this run." in md2
    html2 = render_html(ctx2)
    assert 'class="badge neutral">known<' in html2


def test_regressed_crash_from_index_without_meta_lists(tmp_path: Path):
    workspace = Workspace(tmp_path)
    _write_run(workspace, RUN_ID, {}, _fuzz_stats())
    index = CrashIndex(workspace)
    index.upsert(
        _index_record("abc12345", status="fixed", fixed_at=RUN_ID, exception_type="ValueError")
    )
    index.upsert(
        _index_record(
            "def67890", status="open", regressed_at=RUN_ID, fixed_at=None,
            exception_type="IndexError",
        )
    )
    index.save()
    ctx = build_report_context(workspace, RUN_ID)
    # Fall back to index fields when meta.json has no fixed/regressed lists.
    assert ctx["fixed_ids"] == ["abc12345"]
    assert ctx["regressed_ids"] == ["def67890"]
    md = render_markdown(ctx)
    assert "previously fixed, back again" in md
    assert "fixed (regressed)" not in md
    assert "open (regressed)" in md
    html = render_html(ctx)
    assert "Regressed (1)" in html


def test_ci_report_rendering(tmp_path: Path):
    workspace = Workspace(tmp_path)
    ci_id = "20260103-000000-cccc"
    meta = {
        "kind": "ci",
        "status": "failed",
        "started_at": STARTED,
        "finished_at": FINISHED,
        "duration_seconds": 2,
        "backend": "docker",
        "image": "fuzzkit/demo:abc123",
        "crashes": [{"id": "abc12345"}],
        "fixed": ["fix00001"],
        "regressed": ["abc12345"],
        "targets": [
            {
                "name": "parse",
                "entry": "pkg.mod:parse",
                "harness": ".fuzzkit/targets/parse.py",
            }
        ],
        "result_targets": [
            {
                "target": "parse",
                "status": "failed",
                "inputs": 7,
                "known_crash_ids": ["abc12345"],
                "crash_ids": ["abc12345"],
                "fixed_ids": [],
                "regressed_ids": ["abc12345"],
                "duration_seconds": 1.5,
                "exit_code": 77,
                "timed_out": False,
                "message": "",
            }
        ],
    }
    stats = {
        "kind": "ci",
        "totals": {"inputs": 7, "crashes": 1, "fixed": 1, "regressed": 1},
        "targets": {
            "parse": {
                "target": "parse",
                "status": "failed",
                "inputs": 7,
                "known_crash_ids": ["abc12345"],
                "crash_ids": ["abc12345"],
                "fixed_ids": [],
                "regressed_ids": ["abc12345"],
                "duration_seconds": 1.5,
                "exit_code": 77,
                "timed_out": False,
                "message": "",
            }
        },
    }
    run_dir = _write_run(workspace, ci_id, meta, stats)
    crash_dir = run_dir / "crash-abc12345"
    crash_dir.mkdir()
    (crash_dir / "input").write_bytes(b"x")
    write_json(crash_dir / "meta.json", _crash_payload("abc12345", first_seen=STARTED, input_size=1))
    index = CrashIndex(workspace)
    index.upsert(
        _index_record("abc12345", regressed_at=ci_id, fixed_at=None, first_seen=STARTED)
    )
    index.upsert(
        _index_record("fix00001", status="fixed", fixed_at=ci_id, first_seen=STARTED)
    )
    index.save()

    ctx = build_report_context(workspace, ci_id)
    assert ctx["kind"] == "ci"
    assert ctx["status"] == "failed"
    assert ctx["total_execs"] == 0
    assert ctx["ci_targets"][0]["status"] == "failed"
    assert ctx["fixed_ids"] == ["fix00001"]
    assert ctx["regressed_ids"] == ["abc12345"]

    for target in ctx["targets"]:
        assert target["stats"] == {}
        assert target["workers"] == []
        assert target["chart"] == []
        assert target["has_chart"] is False
        assert target["max_cov"] == 0
        assert target["max_ft"] == 0

    md = render_markdown(ctx)
    assert "| Kind | ci |" in md
    assert "| Inputs replayed | 7 |" in md
    # CI stats.json holds CiTargetResult dicts, not fuzz statistics.
    assert "Executions:" not in md
    assert "Coverage:" not in md
    assert "| Unique crashes | 1 |" in md
    assert "| Fixed in this run | 1 |" in md
    assert "| Regressed in this run | 1 |" in md
    assert "## Regression results" in md
    assert "❌ failed" in md
    assert "| `parse` | ❌ failed | 7 | abc12345 | abc12345 | 1.5s |  |" in md
    assert "### Regressed (1)" in md
    assert "previously fixed, back again" in md

    html = render_html(ctx)
    assert "Regression results" in html
    assert "Inputs replayed" in html
    assert "Regressed (1)" in html
    assert "regressed" in html
    assert "Executions" not in html
    assert "Coverage growth" not in html


def test_sparkline_svg_edge_cases():
    assert sparkline_svg([]) == ""
    assert sparkline_svg([{"cov": 1}]) == ""
    points = [{"cov": 5}, {"cov": 5}, {"cov": 5}]
    svg = sparkline_svg(points, "cov", gid="test")
    assert '<svg class="spark"' in svg
    assert "3 samples" in svg
    assert "grad-test" in svg
    assert "6" in svg  # flat series still gets a non-zero upper axis bound


def test_sarif_export_rules_locations_and_fingerprints(tmp_path: Path):
    workspace = Workspace(tmp_path)
    run_dir = _write_run(workspace, RUN_ID, {}, _fuzz_stats())
    crash_dir = run_dir / "crash-deadbeef"
    crash_dir.mkdir()
    (crash_dir / "input").write_bytes(b"PKT\x00")
    write_json(
        crash_dir / "meta.json",
        _crash_payload(
            "deadbeef",
            target="parse-packet",
            summary="ValueError: bad <input>",
            frames=[
                {"file": "/fuzz/harness.py", "line": 21, "function": "TestOneInput", "is_user": False, "is_harness": True},
                {"file": "/etc/passwd", "line": 1, "function": "leak", "is_user": True, "is_harness": False},
                {"file": "src/mod.py", "line": 99, "function": "caller", "is_user": True, "is_harness": False},
                {"file": "src/mod.py", "line": 10, "function": "parse", "is_user": True, "is_harness": False},
            ],
        ),
    )
    timeout_dir = run_dir / "crash-time0001"
    timeout_dir.mkdir()
    (timeout_dir / "input").write_bytes(b"x")
    write_json(
        timeout_dir / "meta.json",
        _crash_payload(
            "time0001",
            kind="timeout",
            exception_type="Timeout",
            summary="Timeout: Execution timed out after 30s",
            frames=[],
            input_size=1,
        ),
    )

    ctx = build_report_context(workspace, RUN_ID)
    doc = json.loads(render_sarif(ctx))
    assert doc["$schema"] == SARIF_SCHEMA
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "fuzzkit"
    assert driver["version"]
    assert run["automationDetails"] == {"id": "fuzzkit/"}
    assert run["properties"]["runId"] == RUN_ID
    assert run["properties"]["status"] == "completed"

    rules = {rule["id"]: rule for rule in driver["rules"]}
    results = {result["partialFingerprints"][FINGERPRINT_KEY]: result for result in run["results"]}
    assert set(results) == {"deadbeef", "time0001"}
    assert len(driver["rules"]) == 2

    exception = results["deadbeef"]
    assert exception["ruleId"] == "fuzzkit/parse-packet/deadbeef"
    assert driver["rules"][exception["ruleIndex"]]["id"] == exception["ruleId"]
    assert exception["level"] == "error" and exception["kind"] == "fail"
    assert "ValueError: bad <input>" in exception["message"]["text"]
    assert "fuzzkit repro deadbeef" in exception["message"]["text"]
    assert "b'PKT\\x00'" in exception["message"]["text"]
    location = exception["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/mod.py"
    assert location["physicalLocation"]["region"] == {"startLine": 10}
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "parse"
    assert exception["properties"]["isNew"] is True
    assert exception["properties"]["target"] == "parse-packet"
    assert rules[exception["ruleId"]]["defaultConfiguration"]["level"] == "error"
    assert "security" in rules[exception["ruleId"]]["properties"]["tags"]

    # Frame-less crashes fall back to the stable harness location, not the
    # run-specific artifact path (GitHub computes fingerprints from repo files).
    timeout = results["time0001"]
    fallback = timeout["locations"][0]["physicalLocation"]
    assert fallback["artifactLocation"]["uri"] == ".fuzzkit/targets/parse.py"
    assert fallback["region"] == {"startLine": 1}

    # Unknown targets without a harness mapping still get a safe relative URI.
    unknown = _crash_payload("unk00001", target="missing-target", frames=[])
    unknown_dir = run_dir / "crash-unk00001"
    unknown_dir.mkdir()
    (unknown_dir / "meta.json").write_text(json.dumps(unknown), encoding="utf-8")
    ctx = build_report_context(workspace, RUN_ID)
    doc = json.loads(render_sarif(ctx))
    unknown_result = next(
        result
        for result in doc["runs"][0]["results"]
        if result["partialFingerprints"][FINGERPRINT_KEY] == "unk00001"
    )
    fallback = unknown_result["locations"][0]["physicalLocation"]
    assert fallback["artifactLocation"]["uri"] == f".fuzzkit/runs/{RUN_ID}/crash-unk00001/input"

    # GitHub limits rule descriptions to 1024 characters.
    rule = next(
        rule
        for rule in doc["runs"][0]["tool"]["driver"]["rules"]
        if rule["id"] == "fuzzkit/parse-packet/deadbeef"
    )
    assert len(rule["fullDescription"]["text"]) <= 1024
    assert "detected a crash" in rule["fullDescription"]["text"]


def test_sarif_empty_results_for_fixed_crashes(tmp_path: Path):
    workspace = Workspace(tmp_path)
    ci_id = "20260102-000000-cccc"
    meta = {
        "run_id": ci_id,
        "kind": "ci",
        "status": "passed",
        "started_at": "2026-01-02T00:00:00Z",
        "finished_at": "2026-01-02T00:00:02Z",
        "targets": [],
        "crashes": [],
        "fixed": ["fix00001"],
        "regressed": [],
        "result_targets": [],
    }
    _write_run(workspace, ci_id, meta, {"kind": "ci", "totals": {}, "targets": {}})
    index = CrashIndex(workspace)
    index.upsert(
        _index_record("fix00001", status="fixed", fixed_at=ci_id, first_seen=STARTED)
    )
    index.save()

    ctx = build_report_context(workspace, ci_id)
    doc = json.loads(render_sarif(ctx))
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["properties"]["fixedCrashIds"] == ["fix00001"]
    assert run["properties"]["regressedCrashIds"] == []


def test_write_reports_formats_and_errors(tmp_path: Path):
    workspace = Workspace(tmp_path)
    run_dir = _write_run(workspace, RUN_ID, {}, _fuzz_stats())
    assert FORMATS == ("md", "html", "sarif")

    written = write_reports(workspace, RUN_ID)
    assert set(written) == {"md", "html", "sarif"}
    assert written["md"] == run_dir / "report.md"
    assert written["html"] == run_dir / "report.html"
    assert written["sarif"] == run_dir / "report.sarif"
    assert "Fuzzkit report" in written["md"].read_text(encoding="utf-8")
    assert "<!doctype html>" in written["html"].read_text(encoding="utf-8")
    sarif = json.loads(written["sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    out_dir = tmp_path / "export"
    written_md = write_reports(workspace, RUN_ID, formats=("md",), output_dir=out_dir)
    assert list(written_md) == ["md"]
    assert (out_dir / "report.md").is_file()
    assert not (out_dir / "report.html").exists()
    assert not (out_dir / "report.sarif").exists()

    with pytest.raises(FuzzkitError, match="Unknown report format"):
        write_reports(workspace, RUN_ID, formats=("pdf",))
    with pytest.raises(FuzzkitError, match="not found"):
        write_reports(workspace, "missing-run")


def test_sarif_exception_uses_innermost_frame_and_sanitizer_uses_first():
    ctx = {
        "run_id": RUN_ID,
        "kind": "fuzz",
        "status": "completed",
        "targets": [{"name": "parse", "harness": ".fuzzkit/targets/parse.py"}],
        "crashes": [
            {
                "id": "exc00001",
                "target": "parse",
                "kind": "exception",
                "summary": "ValueError: boom",
                "frames": [
                    {
                        "file": "pkg/outer.py",
                        "line": 42,
                        "function": "outer",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": "pkg/inner.py",
                        "line": 7,
                        "function": "inner",
                        "is_user": True,
                        "is_harness": False,
                    },
                ],
            },
            {
                "id": "san00001",
                "target": "parse",
                "kind": "sanitizer",
                "summary": "AddressSanitizer",
                "frames": [
                    {
                        "file": "pkg/crash.py",
                        "line": 11,
                        "function": "boom",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": "pkg/outer.py",
                        "line": 42,
                        "function": "outer",
                        "is_user": True,
                        "is_harness": False,
                    },
                ],
            },
            {
                "id": "sig00001",
                "target": "parse",
                "kind": "signal",
                "summary": "SIGSEGV",
                "frames": [
                    {
                        "file": "pkg/crash.py",
                        "line": 13,
                        "function": "segv",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": "pkg/main.py",
                        "line": 1,
                        "function": "main",
                        "is_user": True,
                        "is_harness": False,
                    },
                ],
            },
            {
                "id": "nonuser1",
                "target": "parse",
                "kind": "exception",
                "summary": "ValueError",
                "frames": [
                    {
                        "file": "pkg/first.py",
                        "line": 1,
                        "function": "first",
                        "is_user": False,
                        "is_harness": False,
                    },
                    {
                        "file": "pkg/last.py",
                        "line": 2,
                        "function": "last",
                        "is_user": False,
                        "is_harness": False,
                    },
                ],
            },
        ],
    }
    doc = json.loads(render_sarif(ctx))
    results = {
        result["partialFingerprints"][FINGERPRINT_KEY]: result
        for result in doc["runs"][0]["results"]
    }

    exc_location = results["exc00001"]["locations"][0]
    assert exc_location["physicalLocation"]["artifactLocation"]["uri"] == "pkg/inner.py"
    assert exc_location["physicalLocation"]["region"]["startLine"] == 7
    assert exc_location["logicalLocations"][0]["fullyQualifiedName"] == "inner"

    for crash_id, uri, line in (
        ("san00001", "pkg/crash.py", 11),
        ("sig00001", "pkg/crash.py", 13),
    ):
        location = results[crash_id]["locations"][0]
        assert location["physicalLocation"]["artifactLocation"]["uri"] == uri
        assert location["physicalLocation"]["region"]["startLine"] == line

    # Without user frames, exceptions fall back to the last non-harness frame.
    nonuser = results["nonuser1"]["locations"][0]["physicalLocation"]
    assert nonuser["artifactLocation"]["uri"] == "pkg/last.py"
    assert nonuser["region"]["startLine"] == 2


@pytest.mark.parametrize(
    "bad_path",
    [
        "..",
        ".",
        "foo/..",
        "foo/../bar.py",
        "foo/./bar.py",
        "/etc/passwd",
        "C:\\src\\mod.py",
        "file:///tmp/x.py",
        "https:evil",
    ],
)
def test_sarif_skips_unsafe_frame_uris(bad_path: str):
    ctx = {
        "run_id": RUN_ID,
        "kind": "fuzz",
        "status": "completed",
        "targets": [{"name": "parse", "harness": ".fuzzkit/targets/parse.py"}],
        "crashes": [
            {
                "id": "bad00001",
                "target": "parse",
                "kind": "exception",
                "summary": "boom",
                "frames": [
                    {
                        "file": "src/safe.py",
                        "line": 5,
                        "function": "safe",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": bad_path,
                        "line": 9,
                        "function": "bad",
                        "is_user": True,
                        "is_harness": False,
                    },
                ],
            }
        ],
    }
    doc = json.loads(render_sarif(ctx))
    location = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/safe.py"
    assert location["region"]["startLine"] == 5


def test_sarif_all_unsafe_frames_use_harness_fallback():
    ctx = {
        "run_id": RUN_ID,
        "kind": "fuzz",
        "status": "completed",
        "targets": [{"name": "parse", "harness": ".fuzzkit/targets/parse.py"}],
        "crashes": [
            {
                "id": "bad00002",
                "target": "parse",
                "kind": "exception",
                "summary": "boom",
                "frames": [
                    {
                        "file": "..",
                        "line": 1,
                        "function": "one",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": "foo/..",
                        "line": 2,
                        "function": "two",
                        "is_user": True,
                        "is_harness": False,
                    },
                    {
                        "file": "/abs/path.py",
                        "line": 3,
                        "function": "three",
                        "is_user": True,
                        "is_harness": False,
                    },
                ],
            }
        ],
    }
    doc = json.loads(render_sarif(ctx))
    location = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == ".fuzzkit/targets/parse.py"
    assert location["region"]["startLine"] == 1


def test_sarif_rule_name_truncated_while_id_stays_stable():
    target = "parse-" + "x" * 300
    crash_id = "long0001"
    ctx = {
        "run_id": RUN_ID,
        "kind": "fuzz",
        "status": "completed",
        "targets": [{"name": target, "harness": ".fuzzkit/targets/parse.py"}],
        "crashes": [
            {
                "id": crash_id,
                "target": target,
                "kind": "exception",
                "summary": "ValueError: boom",
                "frames": [],
            }
        ],
    }
    doc = json.loads(render_sarif(ctx))
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert len(rule["name"]) <= 255
    assert rule["name"] == f"Fuzzkit_{target}_{crash_id}".replace("-", "_")[:255]
    assert rule["id"] == f"fuzzkit/{target}/{crash_id}"
    assert len(rule["id"]) > 255


def test_sarif_and_write_reports_path_prefix(tmp_path: Path):
    workspace = Workspace(tmp_path)
    run_dir = _write_run(workspace, RUN_ID, {}, _fuzz_stats())
    crash_dir = run_dir / "crash-pfx00001"
    crash_dir.mkdir()
    write_json(
        crash_dir / "meta.json",
        _crash_payload(
            "pfx00001",
            frames=[
                {
                    "file": "src/my mod.py",
                    "line": 12,
                    "function": "parse",
                    "is_user": True,
                    "is_harness": False,
                }
            ],
        ),
    )
    timeout_dir = run_dir / "crash-tmo00001"
    timeout_dir.mkdir()
    write_json(
        timeout_dir / "meta.json",
        _crash_payload("tmo00001", kind="timeout", summary="Timeout", frames=[]),
    )
    unknown_dir = run_dir / "crash-unk00001"
    unknown_dir.mkdir()
    write_json(
        unknown_dir / "meta.json",
        _crash_payload("unk00001", target="missing-target", frames=[]),
    )

    ctx = build_report_context(workspace, RUN_ID)

    def locations(prefix: str | None) -> dict[str, dict]:
        doc = json.loads(render_sarif(ctx, path_prefix=prefix))
        return {
            result["partialFingerprints"][FINGERPRINT_KEY]: result["locations"][0][
                "physicalLocation"
            ]
            for result in doc["runs"][0]["results"]
        }

    prefixed = locations("  sub\\pkg/  ")
    assert prefixed["pfx00001"]["artifactLocation"]["uri"] == "sub/pkg/src/my%20mod.py"
    assert prefixed["tmo00001"]["artifactLocation"]["uri"] == (
        "sub/pkg/.fuzzkit/targets/parse.py"
    )
    assert prefixed["unk00001"]["artifactLocation"]["uri"] == (
        f"sub/pkg/.fuzzkit/runs/{RUN_ID}/crash-unk00001/input"
    )

    for prefix in (None, "", "   ", ".", "./"):
        unchanged = locations(prefix)
        assert unchanged["pfx00001"]["artifactLocation"]["uri"] == "src/my%20mod.py"
        assert unchanged["tmo00001"]["artifactLocation"]["uri"] == (
            ".fuzzkit/targets/parse.py"
        )

    out_dir = tmp_path / "prefix-out"
    written = write_reports(
        workspace, RUN_ID, formats=("sarif",), output_dir=out_dir, path_prefix="sub/pkg"
    )
    data = json.loads(written["sarif"].read_text(encoding="utf-8"))
    uri = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri.startswith("sub/pkg/")

    for bad in ("/abs", "..", "foo/..", "foo/./bar", "C:\\abs", "https:evil"):
        with pytest.raises(FuzzkitError, match="path-prefix"):
            render_sarif(ctx, path_prefix=bad)
        with pytest.raises(FuzzkitError, match="path-prefix"):
            write_reports(
                workspace,
                RUN_ID,
                formats=("md",),
                output_dir=tmp_path / "bad-out",
                path_prefix=bad,
            )
