"""Collect everything the Markdown/HTML reporters need for one run."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.triage.dedupe import CrashIndex
from fuzzkit.util import human_duration, read_json, utcnow


def preview_bytes(data: bytes, limit: int = 96) -> dict:
    shown = data[:limit]
    printable = sum(1 for b in shown if 32 <= b < 127 or b in (9, 10, 13))
    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in shown)
    return {
        "size": len(data),
        "truncated": len(data) > limit,
        "repr": repr(shown) + ("..." if len(data) > limit else ""),
        "hex": shown.hex(),
        "ascii": ascii_preview,
        "printable_ratio": printable / len(shown) if shown else 0.0,
    }


def _load_run_crashes(run_dir: Path) -> list[dict]:
    crashes: list[dict] = []
    for meta_path in sorted(run_dir.glob("crash-*/meta.json")):
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        crash_dir = meta_path.parent
        input_path = crash_dir / "input"
        input_data = b""
        if input_path.is_file():
            try:
                input_data = input_path.read_bytes()
            except OSError:
                pass
        data["_dir"] = str(crash_dir)
        data["_input_bytes"] = input_data
        crashes.append(data)
    crashes.sort(key=lambda c: (c.get("first_seen", ""), c.get("id", "")))
    return crashes


def _target_chart_points(target_stats: dict) -> list[dict]:
    workers = target_stats.get("workers") or []
    best: list[dict] = []
    best_cov = -1
    for worker in workers:
        timeline = worker.get("timeline") or []
        max_cov = max((p.get("cov", 0) for p in timeline), default=0)
        if timeline and max_cov > best_cov:
            best_cov = max_cov
            best = timeline
    return best


def _downsample(points: list[dict], limit: int = 120) -> list[dict]:
    if len(points) <= limit:
        return points
    step = len(points) / limit
    sampled = [points[int(i * step)] for i in range(limit)]
    if sampled[-1] is not points[-1]:
        sampled.append(points[-1])
    return sampled


def build_report_context(workspace: Workspace, run_id: str) -> dict:
    run_dir = workspace.run_dir(run_id)
    meta = read_json(run_dir / "meta.json")
    if not isinstance(meta, dict):
        raise FuzzkitError(f"Run {run_id!r} not found (no meta.json in {run_dir})")
    stats = read_json(run_dir / "stats.json", default={}) or {}
    index = CrashIndex(workspace)
    crashes = _load_run_crashes(run_dir)

    started_at = meta.get("started_at", "")
    new_crashes: list[dict] = []
    for crash in crashes:
        first_seen = crash.get("first_seen", "")
        crash["preview"] = preview_bytes(crash.get("_input_bytes", b""))
        crash["is_new"] = bool(first_seen and started_at and first_seen >= started_at)
        crash["command"] = f"fuzzkit repro {crash.get('id', '')}"
        crash["repro_count"] = len(crash.get("runs", []))
        if crash["is_new"]:
            new_crashes.append(crash)

    all_known = index.all()
    by_id = {c.id: c for c in all_known}
    fixed_ids = list(meta.get("fixed", [])) or [
        c.id for c in all_known if c.fixed_at == run_id
    ]
    regressed_ids = list(meta.get("regressed", [])) or [
        c.id for c in all_known if c.regressed_at == run_id
    ]
    regressed_ids = [cid for cid in regressed_ids if cid not in fixed_ids]
    fixed_crashes = [by_id[cid].to_dict() for cid in fixed_ids if cid in by_id]
    regressed_crashes = [by_id[cid].to_dict() for cid in regressed_ids if cid in by_id]
    new_ids = [c.get("id", "") for c in new_crashes]

    targets: list[dict] = []
    stats_targets = stats.get("targets") or {}
    is_ci = meta.get("kind") == "ci"
    for target_meta in meta.get("targets", []):
        name = target_meta.get("name", "")
        if is_ci:
            # CI stats.json entries are CiTargetResult dicts, not fuzz worker
            # statistics; the CI results table renders from ci_targets.
            tstats: dict = {}
            workers: list = []
            chart: list = []
            max_cov = 0
            max_ft = 0
        else:
            tstats = stats_targets.get(name) or {}
            workers = tstats.get("workers") or []
            chart = _downsample(_target_chart_points(tstats)) if workers else []
            max_cov = tstats.get("max_cov", max((w.get("cov", 0) for w in workers), default=0))
            max_ft = tstats.get("max_ft", max((w.get("ft", 0) for w in workers), default=0))
        targets.append(
            {
                **target_meta,
                "stats": tstats,
                "workers": workers,
                "chart": chart,
                "has_chart": len(chart) > 1,
                "max_cov": max_cov,
                "max_ft": max_ft,
            }
        )
    # CI runs store per-target results separately
    ci_targets = meta.get("result_targets") or []
    ci_by_target = {t.get("target"): t for t in ci_targets}
    for target in targets:
        if target["name"] in ci_by_target:
            target["ci"] = ci_by_target[target["name"]]

    totals = stats.get("totals") or {}
    if meta.get("kind") == "ci":
        total_execs = 0
    else:
        total_execs = int(totals.get("execs", 0))
        totals.setdefault("crashes_unique", len(crashes))
        totals.setdefault("corpus_entries", sum(int(t.get("corpus_entries", 0)) for t in targets))

    known_rows = []
    for record in all_known:
        known_rows.append(
            {
                "id": record.id,
                "target": record.target,
                "kind": record.kind,
                "summary": record.summary or record.exception_type,
                "first_seen": record.first_seen,
                "last_seen": record.last_seen,
                "status": record.status,
                "runs": len(record.runs),
                "fixed_at": record.fixed_at,
                "regressed_at": record.regressed_at,
            }
        )

    return {
        "run_id": run_id,
        "kind": meta.get("kind", "fuzz"),
        "meta": meta,
        "status": meta.get("status", "unknown"),
        "started_at": meta.get("started_at", ""),
        "finished_at": meta.get("finished_at", ""),
        "duration": human_duration(meta.get("duration_seconds") or 0),
        "duration_seconds": meta.get("duration_seconds") or 0,
        "targets": targets,
        "crashes": crashes,
        "new_crashes": new_crashes,
        "new_ids": new_ids,
        "fixed_crashes": fixed_crashes,
        "regressed_crashes": regressed_crashes,
        "fixed_ids": fixed_ids,
        "regressed_ids": regressed_ids,
        "ci_targets": ci_targets,
        "totals": totals,
        "total_execs": total_execs,
        "known": known_rows,
        "unreproduced": meta.get("unreproduced") or [],
        "generated_at": utcnow(),
    }
