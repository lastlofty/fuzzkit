"""Markdown report renderer."""

from __future__ import annotations

from fuzzkit.util import human_duration

_BLOCKS = "▁▂▃▄▅▆▇█"


def _cell(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list]) -> str:
    lines = [
        "| " + " | ".join(_cell(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    return "\n".join(lines)


def _sparkline(points: list[dict], key: str, width: int = 60) -> str:
    values = [float(p.get(key) or 0) for p in points]
    if len(values) < 2:
        return ""
    if len(values) > width:
        step = len(values) / width
        values = [values[int(i * step)] for i in range(width)]
    lo, hi = min(values), max(values)
    if hi == lo:
        return _BLOCKS[3] * len(values)
    out = []
    for v in values:
        idx = int(round((v - lo) / (hi - lo) * (len(_BLOCKS) - 1)))
        out.append(_BLOCKS[max(0, min(len(_BLOCKS) - 1, idx))])
    return "".join(out)


def _format_bytes(n: int) -> str:
    n = int(n or 0)
    if n < 1024:
        return f"{n} B"
    if n < 1024**2:
        return f"{n / 1024:.1f} KiB"
    return f"{n / 1024**2:.1f} MiB"


def render_markdown(ctx: dict) -> str:
    meta = ctx["meta"]
    totals = ctx["totals"]
    out: list[str] = []
    out.append(f"# Fuzzkit report — `{ctx['run_id']}`")
    out.append("")
    out.append(f"_Generated {ctx['generated_at']} by fuzzkit_")
    out.append("")
    out.append("## Summary")
    out.append("")
    summary_rows = [
        ["Run id", f"`{ctx['run_id']}`"],
        ["Kind", ctx["kind"]],
        ["Status", f"`{ctx['status']}`"],
        [
            "Backend",
            f"{meta.get('backend') or '—'}"
            + (f" (`{meta.get('image')}`)" if meta.get("image") else ""),
        ],
        ["Started", ctx["started_at"]],
        ["Finished", ctx["finished_at"]],
        ["Duration", ctx["duration"]],
    ]
    if ctx["kind"] == "ci":
        summary_rows.append(["Inputs replayed", totals.get("inputs", 0)])
        summary_rows.append(["Unique crashes", len(set(ctx["crash_ids"])) if "crash_ids" in ctx else totals.get("crashes", 0)])
        summary_rows.append(["Fixed in this run", len(ctx["fixed_ids"])])
        summary_rows.append(["Regressed in this run", len(ctx["regressed_ids"])])
    else:
        summary_rows.append(["Executions", f"{ctx['total_execs']:,}"])
        summary_rows.append(
            ["Exec/s (sum of workers)", f"{int(totals.get('exec_per_sec', 0)):,}"]
        )
        summary_rows.append(
            [
                "Unique crashes",
                f"{len(ctx['crashes'])} (new: {len(ctx['new_crashes'])})",
            ]
        )
        summary_rows.append(
            ["Corpus entries", f"{totals.get('corpus_entries', 0)} (+{totals.get('new_corpus_entries', 0)} new)"]
        )
        summary_rows.append(["Seed", meta.get("seed", "—")])
        summary_rows.append(["Fixed in this run", len(ctx["fixed_ids"])])
        summary_rows.append(["Regressed in this run", len(ctx["regressed_ids"])])
    if meta.get("error"):
        summary_rows.append(["Error", meta["error"]])
    out.append(_table(["Metric", "Value"], summary_rows))
    out.append("")

    # ------------------------------------------------------------------ CI
    if ctx["kind"] == "ci" and ctx["ci_targets"]:
        out.append("## Regression results")
        out.append("")
        rows = []
        for t in ctx["ci_targets"]:
            status = {"passed": "✅ passed", "failed": "❌ failed", "skipped": "⏭ skipped"}.get(
                t.get("status", ""), t.get("status", "")
            )
            rows.append(
                [
                    f"`{t.get('target')}`",
                    status,
                    t.get("inputs", 0),
                    ", ".join(t.get("known_crash_ids") or []) or "—",
                    ", ".join(t.get("crash_ids") or []) or "—",
                    f"{t.get('duration_seconds', 0)}s",
                    t.get("message", ""),
                ]
            )
        out.append(
            _table(
                ["Target", "Status", "Inputs", "Known crash inputs", "Crashes", "Time", "Message"],
                rows,
            )
        )
        out.append("")

    # --------------------------------------------------------- Targets
    if ctx["targets"]:
        out.append("## Targets & coverage")
        out.append("")
        for target in ctx["targets"]:
            out.append(f"### `{target['name']}`")
            out.append("")
            out.append(f"- Entry: `{target.get('entry', '')}`")
            out.append(f"- Harness: `{target.get('harness', '')}`")
            if target.get("timeout_seconds") is not None:
                out.append(f"- Per-input timeout: {target.get('timeout_seconds')}s")
            st = target.get("stats") or {}
            if st:
                out.append(
                    f"- Executions: {int(st.get('total_execs', 0)):,} "
                    f"({int(st.get('exec_per_sec', 0)):,} exec/s total)"
                )
                out.append(
                    f"- Coverage: {target.get('max_cov', 0)} edges / {target.get('max_ft', 0)} features"
                )
                out.append(
                    f"- Corpus: {st.get('corpus_entries', 0)} entries "
                    f"({_format_bytes(st.get('corpus_bytes', 0))}), "
                    f"+{st.get('new_corpus_entries', 0)} new"
                )
            out.append("")
            workers = target.get("workers") or []
            if workers:
                rows = []
                for w in workers:
                    rows.append(
                        [
                            w.get("worker_id", ""),
                            w.get("seed", ""),
                            w.get("exit_code", ""),
                            f"{int(w.get('execs', 0)):,}",
                            w.get("cov", 0),
                            w.get("ft", 0),
                            f"{int(w.get('exec_per_sec', 0)):,}",
                            w.get("corpus_entries", 0),
                            f"{w.get('duration_seconds', 0)}s",
                        ]
                    )
                out.append(
                    _table(
                        ["Worker", "Seed", "Exit", "Execs", "Cov", "Ft", "Exec/s", "Corpus", "Time"],
                        rows,
                    )
                )
                out.append("")
            if target.get("has_chart"):
                chart = target["chart"]
                out.append("Coverage growth (edges over time, sampled):")
                out.append("")
                out.append("```text")
                out.append(_sparkline(chart, "cov"))
                out.append(f"min {chart[0].get('cov', 0)} -> max {target.get('max_cov', 0)} edges")
                out.append(_sparkline(chart, "exec_per_sec"))
                out.append("exec/s over time")
                out.append("```")
                out.append("")

    # --------------------------------------------------------- Crashes
    out.append(f"## Crashes in this run ({len(ctx['crashes'])})")
    out.append("")
    if not ctx["crashes"]:
        out.append("No crashes recorded in this run.")
        out.append("")
    for crash in ctx["crashes"]:
        badge = " _(new in this run)_" if crash.get("is_new") else ""
        out.append(f"### `{crash.get('exception_type') or crash.get('kind')}` — `crash-{crash.get('id')}`{badge}")
        out.append("")
        out.append(f"- **Target:** `{crash.get('target')}` (`{crash.get('entry', '')}`)")
        out.append(f"- **Kind:** `{crash.get('kind')}`")
        out.append(f"- **Summary:** {crash.get('summary', '')}")
        out.append(f"- **Signature:** `{crash.get('signature', '')}`")
        repro_info = crash.get("repro") or {}
        if crash.get("minimized"):
            out.append(
                f"- **Input:** {crash.get('input_size', 0)} bytes "
                f"(minimized from {crash.get('original_input_size', '?')} bytes "
                f"in {crash.get('minimization_attempts', 0)} attempts)"
            )
        else:
            out.append(f"- **Input:** {crash.get('input_size', 0)} bytes")
        out.append(f"- **First seen:** {crash.get('first_seen', '')}")
        out.append(f"- **Seen in runs:** {crash.get('repro_count', len(crash.get('runs', [])))}")
        if repro_info:
            out.append(
                f"- **Reproduction:** exit {repro_info.get('exit_code')} in "
                f"{repro_info.get('duration_seconds', '?')}s on `{repro_info.get('backend', '?')}`"
            )
        out.append(f"- **Reproduce:** `{crash.get('command', '')}`")
        out.append("")
        stack = crash.get("stack") or ""
        if stack:
            out.append("```text")
            out.append(stack)
            out.append("```")
            out.append("")
        preview = crash.get("preview") or {}
        if preview:
            out.append("Input preview:")
            out.append("")
            out.append("```text")
            out.append(preview.get("repr", ""))
            out.append(f"hex:   {preview.get('hex', '')}")
            out.append(f"ascii: {preview.get('ascii', '')}")
            out.append("```")
            out.append("")

    if ctx.get("unreproduced"):
        out.append(f"## Unreproduced artifacts ({len(ctx['unreproduced'])})")
        out.append("")
        rows = [
            [u.get("target", ""), u.get("raw_name", ""), u.get("reason", "")]
            for u in ctx["unreproduced"]
        ]
        out.append(_table(["Target", "Artifact", "Reason"], rows))
        out.append("")

    # --------------------------------------------------------- Trophies
    out.append("## Trophies")
    out.append("")
    out.append(f"### New in this run ({len(ctx['new_crashes'])})")
    out.append("")
    if ctx["new_crashes"]:
        for crash in ctx["new_crashes"]:
            out.append(
                f"- `crash-{crash.get('id')}` — `{crash.get('exception_type')}` "
                f"in `{crash.get('target')}`: {crash.get('summary', '')}"
            )
    else:
        out.append("Nothing new found in this run.")
    out.append("")
    out.append(f"### Fixed after regression ({len(ctx['fixed_crashes'])})")
    out.append("")
    if ctx["fixed_crashes"]:
        for crash in ctx["fixed_crashes"]:
            out.append(
                f"- `crash-{crash.get('id')}` — `{crash.get('exception_type')}` "
                f"in `{crash.get('target')}` (fixed in run `{crash.get('fixed_at')}`)"
            )
    else:
        out.append("No crashes were confirmed fixed in this run.")
    out.append("")
    out.append(f"### Regressed ({len(ctx['regressed_crashes'])})")
    out.append("")
    if ctx["regressed_crashes"]:
        for crash in ctx["regressed_crashes"]:
            out.append(
                f"- `crash-{crash.get('id')}` — `{crash.get('exception_type')}` "
                f"in `{crash.get('target')}`: previously fixed, back again"
            )
    else:
        out.append("No regressions in this run.")
    out.append("")

    # --------------------------------------------------------- Known
    out.append("## Known crashes across all runs")
    out.append("")
    if ctx["known"]:
        rows = [
            [
                f"`{k['id']}`",
                k["target"],
                k["kind"],
                k["summary"],
                k["status"] + (" (regressed)" if k.get("regressed_at") and k["status"] == "open" else ""),
                k["first_seen"],
                k["last_seen"],
                k["runs"],
            ]
            for k in ctx["known"]
        ]
        out.append(
            _table(
                ["ID", "Target", "Kind", "Crash", "Status", "First seen", "Last seen", "Runs"],
                rows,
            )
        )
    else:
        out.append("No crashes are known for this project yet.")
    out.append("")
    return "\n".join(out)
