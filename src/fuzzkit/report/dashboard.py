"""Self-contained interactive dashboard with project run history.

The dashboard is a single static HTML file with embedded JSON and inline
CSS/JS: no network requests, no external assets.  All dynamic values are
written with DOM text APIs so crash output from untrusted targets cannot
inject markup.
"""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment
from markupsafe import Markup

from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.report.builder import build_report_context, preview_bytes
from fuzzkit.triage.dedupe import CrashIndex
from fuzzkit.util import utcnow

DEFAULT_MAX_RUNS = 30
DEFAULT_FILENAME = "dashboard.html"

_WORKER_KEYS = (
    "worker_id",
    "seed",
    "exit_code",
    "execs",
    "cov",
    "ft",
    "exec_per_sec",
    "corpus_entries",
    "duration_seconds",
    "error",
)
_STATS_KEYS = (
    "seconds",
    "total_execs",
    "exec_per_sec",
    "corpus_entries",
    "new_corpus_entries",
    "corpus_bytes",
    "raw_crashes",
)


def _preview_for_path(path: Path | None, limit: int = 96) -> dict | None:
    """Preview at most *limit* bytes without reading a potentially huge input."""
    if path is None:
        return None
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(limit)
    except OSError:
        return None
    preview = preview_bytes(head, limit)
    preview["size"] = size
    preview["truncated"] = size > limit
    if size > limit:
        preview["repr"] += "..."
    return preview


def _run_entry(ctx: dict) -> dict:
    """Strip a report context down to JSON-serializable dashboard fields."""
    meta = ctx.get("meta") or {}
    targets: list[dict] = []
    for target in ctx.get("targets") or []:
        stats = target.get("stats") or {}
        chart = [
            {
                "t": point.get("t", 0),
                "execs": point.get("execs", 0),
                "cov": point.get("cov", 0),
                "ft": point.get("ft", 0),
            }
            for point in (target.get("chart") or [])
        ]
        workers = [
            {key: worker.get(key) for key in _WORKER_KEYS}
            for worker in (target.get("workers") or [])
        ]
        targets.append(
            {
                "name": target.get("name", ""),
                "entry": target.get("entry", ""),
                "harness": target.get("harness", ""),
                "timeout_seconds": target.get("timeout_seconds"),
                "max_cov": target.get("max_cov", 0),
                "max_ft": target.get("max_ft", 0),
                "has_chart": bool(target.get("has_chart")),
                "chart": chart,
                "stats": {key: stats.get(key, 0) for key in _STATS_KEYS},
                "workers": workers,
                "ci": target.get("ci"),
            }
        )
    crashes = [
        {key: value for key, value in crash.items() if not key.startswith("_")}
        for crash in (ctx.get("crashes") or [])
    ]
    return {
        "run_id": ctx.get("run_id", ""),
        "kind": ctx.get("kind", "fuzz"),
        "status": ctx.get("status", "unknown"),
        "started_at": ctx.get("started_at", ""),
        "finished_at": ctx.get("finished_at", ""),
        "duration_seconds": ctx.get("duration_seconds", 0),
        "duration": ctx.get("duration", ""),
        "backend": meta.get("backend", ""),
        "image": meta.get("image", ""),
        "seed": meta.get("seed"),
        "error": meta.get("error", ""),
        "targets": targets,
        "crashes": crashes,
        "new_ids": ctx.get("new_ids") or [],
        "fixed_ids": ctx.get("fixed_ids") or [],
        "regressed_ids": ctx.get("regressed_ids") or [],
        "fixed_crashes": [
            {"id": c.get("id", ""), "target": c.get("target", ""), "exception_type": c.get("exception_type", "")}
            for c in (ctx.get("fixed_crashes") or [])
        ],
        "regressed_crashes": [
            {"id": c.get("id", ""), "target": c.get("target", ""), "exception_type": c.get("exception_type", "")}
            for c in (ctx.get("regressed_crashes") or [])
        ],
        "ci_targets": ctx.get("ci_targets") or [],
        "unreproduced": ctx.get("unreproduced") or [],
        "totals": ctx.get("totals") or {},
        "total_execs": ctx.get("total_execs", 0),
    }


def collect_dashboard_data(
    workspace: Workspace, *, max_runs: int = DEFAULT_MAX_RUNS
) -> dict:
    """Collect run history and the global crash index for the dashboard."""
    if max_runs < 1:
        raise FuzzkitError("--runs must be at least 1")
    all_run_ids = workspace.list_run_ids()
    selected = all_run_ids[-max_runs:]
    runs: list[dict] = []
    skipped = 0
    for run_id in reversed(selected):
        try:
            ctx = build_report_context(workspace, run_id)
        except (FuzzkitError, OSError, ValueError, TypeError, KeyError, AttributeError):
            skipped += 1
            continue
        runs.append(_run_entry(ctx))

    index = CrashIndex(workspace)
    known: list[dict] = []
    for record in index.all():
        item = record.to_dict()
        preview = _preview_for_path(index.input_path(record.id))
        if preview is not None:
            item["preview"] = preview
        item["repro_count"] = len(record.runs)
        known.append(item)

    counts = {"open": 0, "fixed": 0, "regressed": 0}
    for record in index.all():
        if record.status == "fixed":
            counts["fixed"] += 1
        elif record.regressed_at:
            counts["regressed"] += 1
        else:
            counts["open"] += 1

    fuzz_runs = sum(1 for run in runs if run["kind"] != "ci")
    return {
        "generated_at": utcnow(),
        "project": workspace.root.name or str(workspace.root),
        "runs": runs,
        "known": known,
        "known_counts": counts,
        "totals": {
            "runs": len(runs),
            "fuzz_runs": fuzz_runs,
            "ci_runs": len(runs) - fuzz_runs,
            "available_runs": len(all_run_ids),
            "truncated": len(all_run_ids) > len(selected),
            "skipped_runs": skipped,
            "crashes_known": len(known),
        },
        "max_runs": max_runs,
    }


_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Fuzzkit dashboard — {{ project }}</title>
<style>
  :root {
    --bg: #f4f6fb; --panel: #ffffff; --panel-2: #f8fafc; --text: #0f172a; --muted: #64748b;
    --line: #e2e8f0; --accent: #4f46e5; --accent-soft: #eef2ff; --accent-2: #7c3aed;
    --ok: #047857; --ok-bg: #ecfdf5; --bad: #b91c1c; --bad-bg: #fef2f2;
    --warn: #b45309; --warn-bg: #fffbeb; --neutral-bg: #f1f5f9; --neutral: #475569;
    --code-bg: #0f172a; --code-text: #e2e8f0; --shadow: 0 1px 2px rgba(15,23,42,.05);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b1120; --panel: #111827; --panel-2: #0f172a; --text: #e5e7eb; --muted: #94a3b8;
      --line: #1f2937; --accent: #818cf8; --accent-soft: #1e1b4b; --accent-2: #a78bfa;
      --ok: #34d399; --ok-bg: #064e3b; --bad: #f87171; --bad-bg: #7f1d1d;
      --warn: #fbbf24; --warn-bg: #78350f; --neutral-bg: #1f2937; --neutral: #cbd5e1;
      --code-bg: #020617; --code-text: #e2e8f0; --shadow: 0 1px 2px rgba(0,0,0,.4);
    }
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; }
  body { background: var(--bg); color: var(--text);
    font: 14.5px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; }
  button, input { font: inherit; }
  button { color: inherit; }
  .hero { background: linear-gradient(135deg, #312e81, #4f46e5 55%, #7c3aed);
    color: #fff; padding: 24px 28px 22px; }
  .hero-inner { max-width: 1500px; margin: 0 auto; display: flex; flex-wrap: wrap; gap: 14px 24px;
    align-items: center; justify-content: space-between; }
  .hero h1 { margin: 0 0 4px; font-size: 23px; letter-spacing: -.02em; }
  .hero .sub { color: #e0e7ff; font-size: 13px; display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: center; }
  .pill { display: inline-block; padding: 1px 9px; border-radius: 999px; font-size: 12px; font-weight: 600;
    background: rgba(255,255,255,.16); color: #fff; white-space: nowrap; }
  .hero-stats { display: flex; flex-wrap: wrap; gap: 10px; }
  .hero-stat { background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.18);
    border-radius: 12px; padding: 8px 14px; min-width: 96px; }
  .hero-stat .n { font-size: 20px; font-weight: 700; line-height: 1.2; }
  .hero-stat .l { font-size: 11.5px; color: #e0e7ff; text-transform: uppercase; letter-spacing: .05em; }
  .layout { max-width: 1500px; margin: 0 auto; padding: 20px 22px 56px;
    display: grid; grid-template-columns: 290px minmax(0, 1fr); gap: 20px; align-items: start; }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; padding: 14px 12px 40px; } }
  .sidebar { position: sticky; top: 14px; max-height: calc(100vh - 28px); overflow: auto;
    background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 12px; box-shadow: var(--shadow); }
  @media (max-width: 900px) { .sidebar { position: static; max-height: 320px; } }
  .sidebar h2 { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted);
    margin: 4px 6px 8px; }
  .run-item { display: block; width: 100%; text-align: left; background: transparent; border: 1px solid transparent;
    border-radius: 10px; padding: 9px 10px; cursor: pointer; margin-bottom: 4px; }
  .run-item:hover { background: var(--panel-2); }
  .run-item[aria-current="true"] { background: var(--accent-soft); border-color: var(--accent); }
  .run-item .top { display: flex; justify-content: space-between; gap: 6px; align-items: center; }
  .run-item .id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; font-weight: 600; }
  .run-item .meta { color: var(--muted); font-size: 12px; margin-top: 3px; display: flex; flex-wrap: wrap; gap: 4px 8px; }
  .main { min-width: 0; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
    padding: 18px 20px; margin-bottom: 14px; box-shadow: var(--shadow); }
  .run-head { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; justify-content: space-between; margin-bottom: 14px; }
  .run-head h2 { margin: 0; font-size: 19px; letter-spacing: -.01em; }
  .run-head .id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: var(--muted); }
  h3 { font-size: 17px; margin: 26px 0 10px; letter-spacing: -.01em; }
  h4 { font-size: 14px; margin: 0 0 8px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 14px; }
  .stat { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
  .stat .label { color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: .05em; }
  .stat .value { font-size: 21px; font-weight: 700; margin-top: 2px; letter-spacing: -.02em; overflow-wrap: anywhere; }
  .stat .hint { color: var(--muted); font-size: 12px; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; white-space: nowrap; }
  .badge.ok { background: var(--ok-bg); color: var(--ok); }
  .badge.bad { background: var(--bad-bg); color: var(--bad); }
  .badge.warn { background: var(--warn-bg); color: var(--warn); }
  .badge.neutral { background: var(--neutral-bg); color: var(--neutral); }
  .muted { color: var(--muted); }
  .small { font-size: 12.5px; }
  .mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  code { background: var(--neutral-bg); color: var(--text); padding: 1px 5px; border-radius: 5px; font-size: 12.5px; }
  pre { background: var(--code-bg); color: var(--code-text); border-radius: 10px; padding: 12px 14px;
    overflow: auto; max-height: 360px; font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 8px 0 0; }
  dl.kv { display: grid; grid-template-columns: 150px minmax(0, 1fr); gap: 4px 14px; margin: 8px 0 0; font-size: 13px; }
  dl.kv dt { color: var(--muted); }
  dl.kv dd { margin: 0; overflow-wrap: anywhere; }
  @media (max-width: 640px) { dl.kv { grid-template-columns: 1fr; } }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase;
    letter-spacing: .04em; padding: 7px 9px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  td { padding: 7px 9px; border-bottom: 1px solid var(--line); vertical-align: top; }
  tr:last-child td { border-bottom: 0; }
  details { margin-top: 10px; }
  summary { cursor: pointer; color: var(--accent); font-size: 12.5px; font-weight: 600; user-select: none; }
  summary:hover { text-decoration: underline; }
  .crash-card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
  .crash-head { display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: center; justify-content: space-between; }
  .crash-head .title { font-weight: 600; overflow-wrap: anywhere; }
  .summary { margin: 4px 0 8px; font-size: 13px; overflow-wrap: anywhere; }
  .target-card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
  .target-head { display: flex; flex-wrap: wrap; gap: 4px 12px; align-items: baseline; justify-content: space-between; margin-bottom: 10px; }
  .target-head h4 { margin: 0; }
  .spark { width: 100%; height: auto; margin-top: 8px; display: block; }
  .trophies { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .trophy { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
  .trophy ul { margin: 0; padding-left: 18px; font-size: 13px; }
  .trophy li { margin-bottom: 4px; overflow-wrap: anywhere; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px 10px; align-items: center; justify-content: space-between; margin-bottom: 10px; }
  .filters { display: flex; flex-wrap: wrap; gap: 6px; }
  .filter-btn { border: 1px solid var(--line); background: var(--panel); border-radius: 999px; padding: 4px 11px;
    font-size: 12.5px; cursor: pointer; }
  .filter-btn[aria-pressed="true"] { background: var(--accent); border-color: var(--accent); color: #fff; }
  .search { border: 1px solid var(--line); background: var(--panel); color: var(--text); border-radius: 9px;
    padding: 6px 10px; min-width: 220px; flex: 1 1 220px; max-width: 360px; }
  .search:focus, .filter-btn:focus-visible, .run-item:focus-visible, tr.clickable:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px; }
  tr.clickable { cursor: pointer; }
  tr.clickable:hover td { background: var(--panel-2); }
  tr.clickable[aria-selected="true"] td { background: var(--accent-soft); }
  .empty { text-align: center; padding: 34px 18px; color: var(--muted); }
  .empty code { font-size: 13px; }
  .banner { background: var(--warn-bg); color: var(--warn); border-radius: 10px; padding: 8px 12px; font-size: 12.5px; margin-bottom: 12px; }
  footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 24px; }
  .grid-2 { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr); gap: 14px; align-items: start; }
  @media (max-width: 1050px) { .grid-2 { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="hero">
  <div class="hero-inner">
    <div>
      <h1>Fuzzkit dashboard</h1>
      <div class="sub">
        <span>{{ project }}</span>
        <span class="pill">static · offline</span>
        <span>generated {{ generated_at }}</span>
      </div>
    </div>
    <div class="hero-stats" id="hero-stats"></div>
  </div>
</div>
<div class="layout">
  <aside class="sidebar" aria-label="Run history">
    <h2>Runs</h2>
    <div id="run-list"></div>
  </aside>
  <main class="main" id="main">
    <div id="run-detail" aria-live="polite"></div>
    <h3 id="known-heading">Known crashes across runs</h3>
    <div class="toolbar">
      <div class="filters" id="known-filters" role="group" aria-label="Filter known crashes by status"></div>
      <input class="search" id="known-search" type="search" placeholder="Filter by id, target, summary…" aria-label="Search known crashes">
    </div>
    <div class="card table-wrap" id="known-table"></div>
    <div id="known-detail"></div>
    <footer>Generated by fuzzkit · self-contained single file · data embedded at generation time</footer>
  </main>
</div>
<script id="fuzzkit-data" type="application/json">{{ data_json }}</script>
<script>
(function () {
  "use strict";
  var DATA = JSON.parse(document.getElementById("fuzzkit-data").textContent);
  var state = {
    runId: DATA.runs.length ? DATA.runs[0].run_id : null,
    knownStatus: "all",
    query: "",
    knownId: null
  };

  function fmt(n) {
    var num = Number(n || 0);
    return isFinite(num) ? num.toLocaleString("en-US") : String(n);
  }
  function fmtDuration(seconds) {
    var s = Number(seconds || 0);
    if (!isFinite(s)) { return String(seconds || "—"); }
    if (s >= 3600) { return (s / 3600).toFixed(1) + "h"; }
    if (s >= 60) { return (s / 60).toFixed(1) + "m"; }
    return (s < 10 ? s.toFixed(1) : String(Math.round(s))) + "s";
  }
  function el(tag, attrs) {
    var node = document.createElement(tag);
    var key;
    if (attrs) {
      for (key in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, key)) { continue; }
        if (attrs[key] === null || attrs[key] === undefined || attrs[key] === false) { continue; }
        if (key === "class") { node.className = attrs[key]; }
        else if (key === "text") { node.textContent = String(attrs[key]); }
        else if (key.indexOf("on") === 0 && typeof attrs[key] === "function") { node.addEventListener(key.slice(2), attrs[key]); }
        else { node.setAttribute(key, attrs[key] === true ? "" : String(attrs[key])); }
      }
    }
    for (var i = 2; i < arguments.length; i++) {
      append(node, arguments[i]);
    }
    return node;
  }
  function append(parent, child) {
    if (child === null || child === undefined || child === false) { return; }
    if (Array.isArray(child)) {
      for (var i = 0; i < child.length; i++) { append(parent, child[i]); }
      return;
    }
    if (typeof child === "string" || typeof child === "number") {
      parent.appendChild(document.createTextNode(String(child)));
      return;
    }
    parent.appendChild(child);
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }
  function badge(text, cls) { return el("span", { class: "badge " + cls, text: text }); }
  function statusBadge(status) {
    var s = String(status || "unknown");
    var cls = (s === "completed" || s === "passed") ? "ok" : ((s === "failed" || s === "interrupted") ? "bad" : (s === "skipped" ? "neutral" : "warn"));
    return badge(s, cls);
  }
  function crashStatusBadge(record) {
    if (record.status === "fixed") { return badge("fixed", "ok"); }
    if (record.regressed_at) { return badge("regressed", "warn"); }
    return badge("open", "bad");
  }
  function statCard(label, value, hint) {
    return el("div", { class: "stat" },
      el("div", { class: "label", text: label }),
      el("div", { class: "value", text: String(value) }),
      hint ? el("div", { class: "hint", text: hint }) : null);
  }
  function kv(pairs) {
    var dl = el("dl", { class: "kv" });
    pairs.forEach(function (pair) {
      if (pair[1] === null || pair[1] === undefined || pair[1] === "") { return; }
      dl.appendChild(el("dt", { text: pair[0] }));
      var dd = el("dd");
      append(dd, pair[1]);
      dl.appendChild(dd);
    });
    return dl;
  }
  function codeNode(text) { return el("code", { text: String(text) }); }

  /* ---- coverage chart (inline SVG built with DOM APIs) ---- */
  function sparkline(points) {
    if (!Array.isArray(points) || points.length < 2) {
      return el("div", { class: "muted small", text: "No timeline data recorded for this target." });
    }
    var ns = "http://www.w3.org/2000/svg";
    var W = 640, H = 150, padL = 46, padR = 12, padT = 12, padB = 24;
    var covs = points.map(function (p) { return Number(p.cov || 0); });
    var fts = points.map(function (p) { return Number(p.ft || 0); });
    var lo = Math.min.apply(null, covs);
    var hi = Math.max(Math.max.apply(null, covs), Math.max.apply(null, fts));
    if (hi <= lo) { hi = lo + 1; }
    function x(i) { return padL + (W - padL - padR) * i / (points.length - 1); }
    function y(v) { return padT + (H - padT - padB) * (1 - (v - lo) / (hi - lo)); }
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("class", "spark");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Coverage growth over time, final edges " + covs[covs.length - 1] + ", final features " + fts[fts.length - 1]);
    function add(tag, attrs) {
      var node = document.createElementNS(ns, tag);
      for (var k in attrs) { if (Object.prototype.hasOwnProperty.call(attrs, k)) { node.setAttribute(k, attrs[k]); } }
      svg.appendChild(node);
      return node;
    }
    add("line", { x1: padL, y1: padT, x2: padL, y2: H - padB, stroke: "#94a3b8", "stroke-opacity": "0.4" });
    add("line", { x1: padL, y1: H - padB, x2: W - padR, y2: H - padB, stroke: "#94a3b8", "stroke-opacity": "0.4" });
    var area = "M " + x(0).toFixed(1) + " " + (H - padB).toFixed(1);
    var line = [];
    for (var i = 0; i < points.length; i++) {
      area += " L " + x(i).toFixed(1) + " " + y(covs[i]).toFixed(1);
      line.push(x(i).toFixed(1) + "," + y(covs[i]).toFixed(1));
    }
    area += " L " + x(points.length - 1).toFixed(1) + " " + (H - padB).toFixed(1) + " Z";
    add("path", { d: area, fill: "rgba(99,102,241,0.16)" });
    add("polyline", { points: line.join(" "), fill: "none", stroke: "#6366f1", "stroke-width": "2.2", "stroke-linejoin": "round", "stroke-linecap": "round" });
    var ftLine = [];
    for (var j = 0; j < points.length; j++) { ftLine.push(x(j).toFixed(1) + "," + y(fts[j]).toFixed(1)); }
    add("polyline", { points: ftLine.join(" "), fill: "none", stroke: "#a78bfa", "stroke-width": "1.4", "stroke-dasharray": "4 4", opacity: "0.85" });
    add("circle", { cx: x(points.length - 1).toFixed(1), cy: y(covs[points.length - 1]).toFixed(1), r: "3.5", fill: "#6366f1" });
    function label(text, lx, ly, anchor, fill) {
      var t = add("text", { x: lx, y: ly, "text-anchor": anchor || "start", "font-size": "10.5", fill: fill || "#94a3b8", "font-family": "ui-monospace, Menlo, monospace" });
      t.textContent = text;
    }
    label(fmt(hi), padL - 6, padT + 8, "end");
    label(fmt(lo), padL - 6, H - padB, "end");
    label("start", padL, H - 6, "start");
    label(points.length + " samples · cov (solid) / ft (dashed)", W - padR, H - 6, "end");
    return svg;
  }

  /* ---- run list ---- */
  function renderHero() {
    var box = document.getElementById("hero-stats");
    clear(box);
    var t = DATA.totals || {};
    var counts = DATA.known_counts || {};
    [
      [fmt(t.runs), t.truncated ? "runs (last " + t.runs + ")" : "runs"],
      [fmt(t.fuzz_runs), "fuzz runs"],
      [fmt(t.ci_runs), "ci runs"],
      [fmt(counts.open || 0), "open crashes"],
      [fmt(counts.fixed || 0), "fixed"],
      [fmt(counts.regressed || 0), "regressed"]
    ].forEach(function (pair) {
      box.appendChild(el("div", { class: "hero-stat" },
        el("div", { class: "n", text: pair[0] }),
        el("div", { class: "l", text: pair[1] })));
    });
  }

  function renderRunList() {
    var box = document.getElementById("run-list");
    clear(box);
    if (!DATA.runs.length) {
      box.appendChild(el("div", { class: "muted small", text: "No runs yet." }));
      return;
    }
    DATA.runs.forEach(function (run) {
      var active = run.run_id === state.runId;
      var crashCount = run.crashes.length;
      var btn = el("button", {
        type: "button",
        class: "run-item",
        "aria-current": active ? "true" : "false",
        onclick: function () { state.runId = run.run_id; renderRunList(); renderRunDetail(); }
      },
        el("div", { class: "top" },
          el("span", { class: "id", text: run.run_id }),
          badge(run.kind, run.kind === "ci" ? "neutral" : "neutral")),
        el("div", { class: "meta" },
          statusBadge(run.status),
          el("span", { text: run.started_at || "—" }),
          el("span", { text: fmtDuration(run.duration_seconds) }),
          el("span", { text: crashCount ? crashCount + " crash" + (crashCount === 1 ? "" : "es") : "no crashes" }),
          run.regressed_ids.length ? el("span", { class: "badge warn", text: run.regressed_ids.length + " regressed" }) : null));
      box.appendChild(btn);
    });
  }

  /* ---- run detail ---- */
  function renderRunDetail() {
    var box = document.getElementById("run-detail");
    clear(box);
    var run = null;
    for (var i = 0; i < DATA.runs.length; i++) { if (DATA.runs[i].run_id === state.runId) { run = DATA.runs[i]; break; } }
    if (!run) {
      box.appendChild(el("div", { class: "card empty" },
        el("h2", { text: "No runs recorded yet" }),
        el("p", { text: "Run " }),
        el("code", { text: "fuzzkit run" }),
        el("p", { text: " to fuzz your project, then regenerate this dashboard." })));
      return;
    }
    var title = el("div", {},
      el("h2", { text: run.kind === "ci" ? "CI regression run" : "Fuzz run" }),
      el("div", { class: "id", text: run.run_id }));
    box.appendChild(el("div", { class: "run-head" },
      title,
      el("div", { class: "sub small muted" },
        statusBadge(run.status), " ",
        el("span", { text: run.started_at || "—" }),
        run.duration ? el("span", { text: " · " + run.duration }) : null)));

    var cards = el("div", { class: "cards" });
    if (run.kind === "ci") {
      var ciTotal = run.totals || {};
      cards.appendChild(statCard("Inputs replayed", fmt(ciTotal.inputs), null));
      cards.appendChild(statCard("Crashes", fmt(run.crashes.length), run.regressed_ids.length + " regressed"));
      cards.appendChild(statCard("Fixed", fmt(run.fixed_crashes.length), null));
      cards.appendChild(statCard("Regressed", fmt(run.regressed_crashes.length), null));
    } else {
      var totals = run.totals || {};
      cards.appendChild(statCard("Executions", fmt(run.total_execs), fmt(totals.exec_per_sec) + " exec/s total"));
      cards.appendChild(statCard("Unique crashes", fmt(run.crashes.length), run.new_ids.length + " new in this run"));
      cards.appendChild(statCard("Corpus", fmt(totals.corpus_entries), "+" + fmt(totals.new_corpus_entries) + " new entries"));
      cards.appendChild(statCard("Fixed / regressed", fmt(run.fixed_crashes.length) + " / " + fmt(run.regressed_crashes.length), run.seed !== null && run.seed !== undefined ? "seed " + run.seed : null));
    }
    box.appendChild(cards);

    if (run.error) {
      box.appendChild(el("div", { class: "banner", text: "Run error: " + run.error }));
    }
    box.appendChild(el("div", { class: "card" }, kv([
      ["Backend", run.backend ? [run.backend, run.image ? " " : "", run.image ? codeNode(run.image) : null] : "—"],
      ["Started", run.started_at || "—"],
      ["Finished", run.finished_at || "—"],
      ["Duration", run.duration || "—"],
      ["Targets", run.targets.length ? String(run.targets.length) : "—"]
    ])));

    if (run.kind === "ci") {
      renderCiTable(box, run);
    } else {
      renderTargets(box, run);
    }
    renderRunCrashes(box, run);
    renderUnreproduced(box, run);
    renderTrophies(box, run);
  }

  function renderCiTable(box, run) {
    if (!run.ci_targets.length) { return; }
    box.appendChild(el("h3", { text: "Regression results" }));
    var tbody = el("tbody");
    run.ci_targets.forEach(function (t) {
      tbody.appendChild(el("tr", {},
        el("td", {}, codeNode(t.target || "")),
        el("td", {}, statusBadge(t.status || "unknown")),
        el("td", { text: fmt(t.inputs) }),
        el("td", { class: "mono small", text: (t.known_crash_ids || []).join(", ") || "—" }),
        el("td", { class: "mono small", text: (t.crash_ids || []).join(", ") || "—" }),
        el("td", { class: "mono small", text: (t.fixed_ids || []).join(", ") || "—" }),
        el("td", { class: "mono small", text: (t.regressed_ids || []).join(", ") || "—" }),
        el("td", { text: fmtDuration(t.duration_seconds) }),
        el("td", { class: "small", text: t.message || "" })));
    });
    box.appendChild(el("div", { class: "card table-wrap" },
      el("table", {},
        el("thead", {}, el("tr", {},
          el("th", { text: "Target" }), el("th", { text: "Status" }), el("th", { text: "Inputs" }),
          el("th", { text: "Known inputs" }), el("th", { text: "Crashes" }), el("th", { text: "Fixed" }),
          el("th", { text: "Regressed" }), el("th", { text: "Time" }), el("th", { text: "Message" }))),
        tbody)));
  }

  function renderTargets(box, run) {
    if (!run.targets.length) {
      box.appendChild(el("h3", { text: "Targets" }));
      box.appendChild(el("div", { class: "card muted", text: "No targets were recorded for this run." }));
      return;
    }
    box.appendChild(el("h3", { text: "Targets" }));
    run.targets.forEach(function (target) {
      var st = target.stats || {};
      var card = el("div", { class: "target-card" });
      card.appendChild(el("div", { class: "target-head" },
        el("h4", {}, codeNode(target.name)),
        el("span", { class: "muted small" },
          (target.entry || "") + " · harness " + (target.harness || "—") +
          (target.timeout_seconds !== null && target.timeout_seconds !== undefined ? " · timeout " + target.timeout_seconds + "s" : ""))));
      card.appendChild(el("div", { class: "cards" },
        statCard("Executions", fmt(st.total_execs), null),
        statCard("Coverage", fmt(target.max_cov), fmt(target.max_ft) + " features"),
        statCard("Corpus", fmt(st.corpus_entries), "+" + fmt(st.new_corpus_entries) + " new"),
        statCard("Exec/s", fmt(st.exec_per_sec), null)));
      if (target.workers && target.workers.length) {
        var tbody = el("tbody");
        target.workers.forEach(function (w) {
          tbody.appendChild(el("tr", {},
            el("td", { text: w.worker_id }),
            el("td", { class: "mono", text: w.seed }),
            el("td", {}, w.error ? badge("error", "bad") : el("span", { text: String(w.exit_code) })),
            el("td", { text: fmt(w.execs) }),
            el("td", { text: fmt(w.cov) }),
            el("td", { text: fmt(w.ft) }),
            el("td", { text: fmt(w.exec_per_sec) }),
            el("td", { text: fmt(w.corpus_entries) }),
            el("td", { text: fmtDuration(w.duration_seconds) })));
        });
        var details = el("details", {},
          el("summary", { text: "Workers (" + target.workers.length + ")" }),
          el("div", { class: "table-wrap" },
            el("table", {},
              el("thead", {}, el("tr", {},
                el("th", { text: "Worker" }), el("th", { text: "Seed" }), el("th", { text: "Exit" }),
                el("th", { text: "Execs" }), el("th", { text: "Cov" }), el("th", { text: "Ft" }),
                el("th", { text: "Exec/s" }), el("th", { text: "Corpus" }), el("th", { text: "Time" }))),
              tbody)));
        card.appendChild(details);
      }
      if (target.has_chart) {
        card.appendChild(el("div", { class: "muted small", style: "margin-top:12px", text: "Coverage growth (edges and features over time)" }));
        card.appendChild(sparkline(target.chart));
      }
      box.appendChild(card);
    });
  }

  function renderRunCrashes(box, run) {
    box.appendChild(el("h3", { text: "Crashes in this run (" + run.crashes.length + ")" }));
    if (!run.crashes.length) {
      box.appendChild(el("div", { class: "card muted", text: "No crashes recorded in this run." }));
      return;
    }
    run.crashes.forEach(function (crash) {
      var card = el("div", { class: "crash-card" });
      var tags = el("div", {},
        crash.is_new ? badge("new", "bad") : badge("known", "neutral"), " ",
        badge(crash.kind || "crash", "neutral"));
      card.appendChild(el("div", { class: "crash-head" },
        el("span", { class: "title" }, codeNode(crash.exception_type || crash.kind || "crash"), " ", el("span", { class: "muted", text: "— crash-" + (crash.id || "") })),
        tags));
      card.appendChild(el("div", { class: "summary", text: crash.summary || "" }));
      card.appendChild(kv([
        ["Target", [codeNode(crash.target || ""), crash.entry ? " · " + crash.entry : ""]],
        ["Kind", crash.kind || "—"],
        ["Signature", el("span", { class: "mono small", text: crash.signature || "" })],
        ["Input", crash.input_size !== undefined ? (fmt(crash.input_size) + " bytes" + (crash.minimized ? " (minimized from " + fmt(crash.original_input_size) + " bytes in " + fmt(crash.minimization_attempts) + " attempts)" : "")) : "—"],
        ["First seen", crash.first_seen || "—"],
        ["Reproduce", codeNode(crash.command || ("fuzzkit repro " + (crash.id || "")))]
      ]));
      if (crash.stack) {
        card.appendChild(el("details", {},
          el("summary", { text: "Stack trace" }),
          el("pre", { text: crash.stack })));
      }
      if (crash.preview) {
        card.appendChild(el("details", {},
          el("summary", { text: "Minimal input preview (" + fmt(crash.preview.size) + " bytes)" }),
          el("pre", { text: "repr:  " + crash.preview.repr + "\\nhex:   " + crash.preview.hex + "\\nascii: " + crash.preview.ascii })));
      }
      box.appendChild(card);
    });
  }

  function renderUnreproduced(box, run) {
    if (!run.unreproduced.length) { return; }
    box.appendChild(el("h3", { text: "Unreproduced artifacts (" + run.unreproduced.length + ")" }));
    var tbody = el("tbody");
    run.unreproduced.forEach(function (u) {
      tbody.appendChild(el("tr", {},
        el("td", {}, codeNode(u.target || "")),
        el("td", { class: "mono small", text: u.raw_name || "" }),
        el("td", { class: "small", text: u.reason || "" })));
    });
    box.appendChild(el("div", { class: "card table-wrap" },
      el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Target" }), el("th", { text: "Artifact" }), el("th", { text: "Reason" }))),
        tbody)));
  }

  function renderTrophies(box, run) {
    function trophy(title, items, emptyText) {
      var card = el("div", { class: "trophy" }, el("h4", { text: title + " (" + items.length + ")" }));
      if (!items.length) { card.appendChild(el("span", { class: "muted small", text: emptyText })); return card; }
      var ul = el("ul");
      items.forEach(function (c) {
        ul.appendChild(el("li", {}, codeNode("crash-" + c.id), " — " + (c.exception_type || c.kind || "crash") + " in ", codeNode(c.target || "")));
      });
      card.appendChild(ul);
      return card;
    }
    var newItems = run.crashes.filter(function (c) { return c.is_new; });
    box.appendChild(el("h3", { text: "Trophies" }));
    box.appendChild(el("div", { class: "trophies" },
      trophy("New in this run", newItems, "Nothing new found in this run."),
      trophy("Fixed after regression", run.fixed_crashes, "No crashes were confirmed fixed in this run."),
      trophy("Regressed", run.regressed_crashes, "No regressions in this run.")));
  }

  /* ---- known crashes table + filter + detail ---- */
  function knownStatus(record) {
    if (record.status === "fixed") { return "fixed"; }
    if (record.regressed_at) { return "regressed"; }
    return "open";
  }
  function renderKnownFilters() {
    var box = document.getElementById("known-filters");
    clear(box);
    var counts = DATA.known_counts || {};
    var defs = [["all", "All", DATA.known.length], ["open", "Open", counts.open || 0], ["fixed", "Fixed", counts.fixed || 0], ["regressed", "Regressed", counts.regressed || 0]];
    defs.forEach(function (def) {
      var active = state.knownStatus === def[0];
      box.appendChild(el("button", {
        type: "button",
        class: "filter-btn",
        "aria-pressed": active ? "true" : "false",
        text: def[1] + " (" + def[2] + ")",
        onclick: function () { state.knownStatus = def[0]; renderKnownFilters(); renderKnownTable(); }
      }));
    });
  }
  function filteredKnown() {
    var q = state.query.trim().toLowerCase();
    return DATA.known.filter(function (record) {
      if (state.knownStatus !== "all" && knownStatus(record) !== state.knownStatus) { return false; }
      if (!q) { return true; }
      var hay = [record.id, record.target, record.kind, record.summary, record.exception_type, record.signature].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }
  function renderKnownTable() {
    var box = document.getElementById("known-table");
    clear(box);
    var rows = filteredKnown();
    if (!DATA.known.length) {
      box.appendChild(el("div", { class: "empty" }, "No crashes are known for this project yet."));
      return;
    }
    if (!rows.length) {
      box.appendChild(el("div", { class: "empty", text: "No known crashes match the current filter." }));
      return;
    }
    var tbody = el("tbody");
    rows.forEach(function (record) {
      var row = el("tr", {
        class: "clickable",
        tabindex: "0",
        "aria-selected": state.knownId === record.id ? "true" : "false",
        onclick: function () { state.knownId = record.id; renderKnownTable(); renderKnownDetail(); },
        onkeydown: function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            state.knownId = record.id;
            renderKnownTable();
            renderKnownDetail();
          }
        }
      },
        el("td", {}, codeNode(record.id)),
        el("td", {}, codeNode(record.target)),
        el("td", { text: record.kind || "—" }),
        el("td", { class: "small", text: record.summary || record.exception_type || "" }),
        el("td", {}, crashStatusBadge(record)),
        el("td", { class: "small", text: record.first_seen || "—" }),
        el("td", { class: "small", text: record.last_seen || "—" }),
        el("td", { text: fmt(record.repro_count) }));
      tbody.appendChild(row);
    });
    box.appendChild(el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { text: "ID" }), el("th", { text: "Target" }), el("th", { text: "Kind" }),
        el("th", { text: "Crash" }), el("th", { text: "Status" }), el("th", { text: "First seen" }),
        el("th", { text: "Last seen" }), el("th", { text: "Runs" }))),
      tbody));
  }
  function renderKnownDetail() {
    var box = document.getElementById("known-detail");
    clear(box);
    if (!state.knownId) { return; }
    var record = null;
    for (var i = 0; i < DATA.known.length; i++) { if (DATA.known[i].id === state.knownId) { record = DATA.known[i]; break; } }
    if (!record) { return; }
    var card = el("div", { class: "card" });
    card.appendChild(el("div", { class: "crash-head" },
      el("span", { class: "title" }, codeNode("crash-" + record.id), " ", el("span", { class: "muted", text: "— " + (record.exception_type || record.kind || "crash") })),
      crashStatusBadge(record)));
    card.appendChild(el("div", { class: "summary", text: record.summary || "" }));
    card.appendChild(kv([
      ["Target", [codeNode(record.target || ""), record.entry ? " · " + record.entry : ""]],
      ["Kind", record.kind || "—"],
      ["Signature", el("span", { class: "mono small", text: record.signature || "" })],
      ["Runs seen", fmt(record.repro_count)],
      ["First seen", record.first_seen || "—"],
      ["Last seen", record.last_seen || "—"],
      ["Fixed at", record.fixed_at || "—"],
      ["Regressed at", record.regressed_at || "—"],
      ["Input", record.input_size !== undefined ? (fmt(record.input_size) + " bytes" + (record.minimized ? " (minimized from " + fmt(record.original_input_size) + " bytes)" : "")) : "—"],
      ["Reproduce", codeNode("fuzzkit repro " + record.id)]
    ]));
    if (record.stack) {
      card.appendChild(el("details", { open: true }, el("summary", { text: "Stack trace" }), el("pre", { text: record.stack })));
    }
    if (record.preview) {
      card.appendChild(el("details", {},
        el("summary", { text: "Saved input preview (" + fmt(record.preview.size) + " bytes)" }),
        el("pre", { text: "repr:  " + record.preview.repr + "\\nhex:   " + record.preview.hex + "\\nascii: " + record.preview.ascii })));
    }
    box.appendChild(card);
  }

  document.getElementById("known-search").addEventListener("input", function (ev) {
    state.query = ev.target.value || "";
    renderKnownTable();
  });

  renderHero();
  renderRunList();
  renderRunDetail();
  renderKnownFilters();
  renderKnownTable();
})();
</script>
</body>
</html>
"""

_ENV = Environment(autoescape=True)


def render_dashboard_html(data: dict) -> str:
    """Render dashboard *data* as one self-contained HTML page."""
    data_json = (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    template = _ENV.from_string(_TEMPLATE)
    return template.render(
        project=data.get("project", "project"),
        generated_at=data.get("generated_at", ""),
        data_json=Markup(data_json),
    )


def write_dashboard(
    workspace: Workspace,
    output: Path | None = None,
    *,
    max_runs: int = DEFAULT_MAX_RUNS,
) -> Path:
    """Collect dashboard data and write it to *output* (or the default path)."""
    data = collect_dashboard_data(workspace, max_runs=max_runs)
    target = Path(output) if output else workspace.fuzzkit_dir / DEFAULT_FILENAME
    if target.exists() and target.is_dir():
        target = target / DEFAULT_FILENAME
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_dashboard_html(data), encoding="utf-8")
    return target


__all__ = [
    "DEFAULT_FILENAME",
    "DEFAULT_MAX_RUNS",
    "collect_dashboard_data",
    "render_dashboard_html",
    "write_dashboard",
]
