import json
import re
from pathlib import Path

import pytest
import test_report as tr
from typer.testing import CliRunner

from fuzzkit.cli import app
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.report.dashboard import (
    collect_dashboard_data,
    render_dashboard_html,
    write_dashboard,
)
from fuzzkit.triage.dedupe import CrashIndex
from fuzzkit.util import write_json

runner = CliRunner()

RUN_OLD = "20260101-000000-aaaa"
RUN_NEW = "20260102-000000-bbbb"


def _embedded_data(html: str) -> dict:
    match = re.search(
        r'<script id="fuzzkit-data" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert match is not None
    return json.loads(match.group(1))


def _seed_workspace(tmp_path: Path) -> Workspace:
    workspace = Workspace(tmp_path)
    old_dir = tr._write_run(
        workspace,
        RUN_OLD,
        {
            "status": "completed",
            "started_at": "2026-01-01T00:00:00Z",
            "crashes": [{"id": "c1"}],
        },
        tr._fuzz_stats(),
    )
    crash = tr._crash_payload("c1", run_id=RUN_OLD, runs=[RUN_OLD])
    crash_dir = old_dir / "crash-c1"
    crash_dir.mkdir(parents=True, exist_ok=True)
    write_json(crash_dir / "meta.json", crash)
    (crash_dir / "input").write_bytes(b"bad input")

    index = CrashIndex(workspace)
    index.upsert(tr._index_record("c1", run_id=RUN_OLD, runs=[RUN_OLD]))
    index.save()

    tr._write_run(
        workspace,
        RUN_NEW,
        {
            "status": "completed",
            "started_at": "2026-01-02T00:00:00Z",
            "fixed": ["c1"],
            "targets": [
                {
                    "name": "parse",
                    "entry": "pkg.mod:parse",
                    "harness": ".fuzzkit/targets/parse.py",
                    "timeout_seconds": 30,
                }
            ],
        },
        tr._fuzz_stats(),
    )
    index = CrashIndex(workspace)
    index.mark_fixed("parse", RUN_NEW, only={"c1"})
    index.save()
    return workspace


def test_collect_dashboard_data_history_known_and_truncation(tmp_path: Path):
    workspace = _seed_workspace(tmp_path)

    data = collect_dashboard_data(workspace)
    assert [run["run_id"] for run in data["runs"]] == [RUN_NEW, RUN_OLD]
    assert data["totals"]["runs"] == 2
    assert data["totals"]["fuzz_runs"] == 2
    assert data["totals"]["ci_runs"] == 0
    assert data["totals"]["truncated"] is False
    assert data["known_counts"] == {"open": 0, "fixed": 1, "regressed": 0}
    assert data["runs"][0]["fixed_ids"] == ["c1"]
    assert data["runs"][1]["new_ids"] == ["c1"]

    old_run = data["runs"][1]
    assert old_run["total_execs"] == 12345
    assert old_run["targets"][0]["max_cov"] == 40
    assert old_run["targets"][0]["has_chart"] is True
    assert len(old_run["targets"][0]["chart"]) == 3
    assert old_run["targets"][0]["workers"][0]["worker_id"] == 1
    old_crash = old_run["crashes"][0]
    assert old_crash["id"] == "c1"
    assert old_crash["preview"]["ascii"] == "bad input"
    # Private underscore-prefixed fields (including raw bytes) are stripped.
    assert not any(key.startswith("_") for key in old_crash)

    known = data["known"][0]
    assert known["id"] == "c1"
    assert known["status"] == "fixed"
    assert known["repro_count"] == 1
    assert known["preview"]["ascii"] == "bad input"
    # The whole payload must be JSON-serializable.
    json.dumps(data)

    limited = collect_dashboard_data(workspace, max_runs=1)
    assert [run["run_id"] for run in limited["runs"]] == [RUN_NEW]
    assert limited["totals"]["truncated"] is True
    assert limited["totals"]["available_runs"] == 2
    # Known crashes are project-wide, not limited to the selected runs.
    assert limited["known_counts"]["fixed"] == 1


def test_collect_dashboard_data_skips_broken_runs_and_counts_ci(tmp_path: Path):
    workspace = _seed_workspace(tmp_path)
    broken = workspace.run_dir("20260103-000000-cccc")
    broken.mkdir(parents=True)
    write_json(broken / "meta.json", ["not", "an", "object"])
    tr._write_run(
        workspace,
        "20260104-000000-dddd",
        {"kind": "ci", "status": "passed", "targets": [], "fixed": [], "regressed": []},
        {},
    )

    data = collect_dashboard_data(workspace)
    assert data["totals"]["skipped_runs"] == 1
    assert data["runs"][0]["run_id"] == "20260104-000000-dddd"
    assert data["runs"][0]["kind"] == "ci"
    assert data["runs"][0]["total_execs"] == 0
    assert data["totals"]["fuzz_runs"] == 2
    assert data["totals"]["ci_runs"] == 1

    with pytest.raises(FuzzkitError):
        collect_dashboard_data(workspace, max_runs=0)


def test_render_dashboard_html_is_self_contained_and_escapes_untrusted_data():
    payload = {
        "generated_at": "2026-01-02T00:00:00Z",
        "project": '</script><script>alert("project")</script>',
        "runs": [
            {
                "run_id": "20260102-000000-bbbb",
                "kind": "fuzz",
                "status": "completed",
                "started_at": "2026-01-02T00:00:00Z",
                "finished_at": "2026-01-02T00:01:00Z",
                "duration_seconds": 60,
                "duration": "1m00s",
                "backend": "docker",
                "image": "img",
                "seed": 1,
                "error": "",
                "targets": [],
                "crashes": [
                    {
                        "id": "c1",
                        "target": "parse",
                        "kind": "exception",
                        "exception_type": "ValueError",
                        "summary": "</script><img src=x onerror=alert(1)>",
                        "signature": "sig",
                        "preview": {"size": 3, "repr": "b'abc'", "hex": "616263", "ascii": "abc"},
                    }
                ],
                "new_ids": [],
                "fixed_ids": [],
                "regressed_ids": [],
                "fixed_crashes": [],
                "regressed_crashes": [],
                "ci_targets": [],
                "unreproduced": [],
                "totals": {},
                "total_execs": 10,
            }
        ],
        "known": [],
        "known_counts": {"open": 0, "fixed": 0, "regressed": 0},
        "totals": {"runs": 1, "fuzz_runs": 1, "ci_runs": 0, "truncated": False},
        "max_runs": 30,
    }
    html = render_dashboard_html(payload)

    # Only the JSON data script and the inline application script are present.
    assert html.count("<script") == 2
    assert "</script><script>alert" not in html
    assert "<img src=x" not in html
    assert "<script src=" not in html
    assert "<link " not in html
    # The only URL is the SVG namespace; no external resources are fetched.
    assert html.replace("http://www.w3.org/2000/svg", "").count("http") == 0
    data = _embedded_data(html)
    assert data["project"] == '</script><script>alert("project")</script>'
    assert data["runs"][0]["crashes"][0]["summary"] == "</script><img src=x onerror=alert(1)>"

    # The script builds DOM nodes with textContent; no HTML sinks are used.
    script = html.split('id="fuzzkit-data"', 1)[1]
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script


def test_write_dashboard_paths(tmp_path: Path):
    workspace = _seed_workspace(tmp_path)

    default_path = write_dashboard(workspace)
    assert default_path == workspace.fuzzkit_dir / "dashboard.html"
    assert default_path.is_file()
    assert "Fuzzkit dashboard" in default_path.read_text(encoding="utf-8")

    explicit = tmp_path / "out" / "ui.html"
    assert write_dashboard(workspace, explicit) == explicit
    assert explicit.is_file()

    out_dir = tmp_path / "site"
    out_dir.mkdir()
    assert write_dashboard(workspace, out_dir) == out_dir / "dashboard.html"
    assert (out_dir / "dashboard.html").is_file()


def test_dashboard_empty_workspace(tmp_path: Path):
    workspace = Workspace(tmp_path)
    data = collect_dashboard_data(workspace)
    assert data["runs"] == []
    assert data["known"] == []
    assert data["totals"]["runs"] == 0
    html = render_dashboard_html(data)
    assert "Fuzzkit dashboard" in html
    assert _embedded_data(html)["runs"] == []
    target = write_dashboard(workspace)
    assert target.is_file()


def test_dashboard_cli(tmp_path: Path):
    workspace = _seed_workspace(tmp_path)
    result = runner.invoke(app, ["dashboard", "--project", str(workspace.root)])
    assert result.exit_code == 0, result.output
    target = workspace.fuzzkit_dir / "dashboard.html"
    assert target.is_file()
    assert str(target) in result.output

    out = tmp_path / "custom.html"
    result = runner.invoke(
        app,
        ["dashboard", "--project", str(workspace.root), "--output", str(out), "--runs", "1"],
    )
    assert result.exit_code == 0, result.output
    data = _embedded_data(out.read_text(encoding="utf-8"))
    assert [run["run_id"] for run in data["runs"]] == [RUN_NEW]
    assert data["totals"]["truncated"] is True

    bad = runner.invoke(app, ["dashboard", "--project", str(workspace.root), "--runs", "0"])
    assert bad.exit_code == 2
    assert "at least 1" in bad.output
