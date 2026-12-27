"""Self-contained HTML report renderer (Jinja2, inline CSS, inline SVG)."""

from __future__ import annotations

from jinja2 import Environment
from markupsafe import Markup

from fuzzkit.util import human_duration


def sparkline_svg(points: list[dict], key: str = "cov", width: int = 640, height: int = 128, gid: str = "g") -> Markup:
    if len(points) < 2:
        return Markup("")
    values = [float(p.get(key) or 0) for p in points]
    n = len(values)
    pad_l, pad_r, pad_t, pad_b = 56, 16, 14, 22
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    lo, hi = min(values), max(values)
    if hi == lo:
        hi = lo + 1

    def x(i: int) -> float:
        return pad_l + plot_w * i / (n - 1)

    def y(v: float) -> float:
        return pad_t + plot_h * (1 - (v - lo) / (hi - lo))

    coords = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(values))
    area = (
        f"M {x(0):.1f} {pad_t + plot_h:.1f} "
        + " ".join(f"L {x(i):.1f} {y(v):.1f}" for i, v in enumerate(values))
        + f" L {x(n - 1):.1f} {pad_t + plot_h:.1f} Z"
    )
    last_x, last_y = x(n - 1), y(values[-1])
    return Markup(
        f'<svg class="spark" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="{key} over time" preserveAspectRatio="xMidYMid meet">'
        f'<defs><linearGradient id="grad-{gid}" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0%" stop-color="#6366f1" stop-opacity="0.35"/>'
        f'<stop offset="100%" stop-color="#6366f1" stop-opacity="0.02"/>'
        f"</linearGradient></defs>"
        f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#e2e8f0"/>'
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{pad_l + plot_w}" y2="{pad_t + plot_h}" stroke="#e2e8f0"/>'
        f'<text x="{pad_l - 8}" y="{pad_t + 8}" text-anchor="end" class="axis">{int(hi):,}</text>'
        f'<text x="{pad_l - 8}" y="{pad_t + plot_h}" text-anchor="end" class="axis">{int(lo):,}</text>'
        f'<path d="{area}" fill="url(#grad-{gid})"/>'
        f'<polyline points="{coords}" fill="none" stroke="#4f46e5" stroke-width="2.2" '
        f'stroke-linejoin="round" stroke-linecap="round"/>'
        f'<circle cx="{last_x:.1f}" cy="{last_y:.1f}" r="3.5" fill="#4f46e5"/>'
        f'<text x="{pad_l}" y="{height - 5}" class="axis">start</text>'
        f'<text x="{pad_l + plot_w}" y="{height - 5}" text-anchor="end" class="axis">'
        f"{len(points)} samples</text>"
        f"</svg>"
    )


_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fuzzkit report — {{ ctx.run_id }}</title>
<style>
  :root {
    --bg: #f6f7fb; --card: #ffffff; --text: #0f172a; --muted: #64748b;
    --line: #e2e8f0; --accent: #4f46e5; --accent-soft: #eef2ff;
    --ok: #047857; --ok-bg: #ecfdf5; --bad: #b91c1c; --bad-bg: #fef2f2;
    --warn: #b45309; --warn-bg: #fffbeb; --code-bg: #0f172a; --code-text: #e2e8f0;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; }
  .wrap { max-width: 1060px; margin: 0 auto; padding: 32px 22px 64px; }
  header.hero { background: linear-gradient(135deg, #312e81, #4f46e5 55%, #7c3aed);
    color: #fff; border-radius: 18px; padding: 28px 30px; box-shadow: 0 12px 30px rgba(49,46,129,.25); }
  header.hero h1 { margin: 0 0 6px; font-size: 26px; letter-spacing: -0.02em; }
  header.hero .sub { display: flex; flex-wrap: wrap; gap: 9px; align-items: center; color: #e0e7ff; font-size: 13.5px; }
  .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12.5px;
    font-weight: 600; background: rgba(255,255,255,.16); color: #fff; }
  .pill.ok { background: #a7f3d0; color: #064e3b; }
  .pill.bad { background: #fecaca; color: #7f1d1d; }
  .pill.warn { background: #fde68a; color: #78350f; }
  h2 { font-size: 19px; margin: 34px 0 14px; letter-spacing: -0.01em; }
  h3 { font-size: 16px; margin: 0 0 4px; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 14px;
    padding: 20px 22px; margin-bottom: 16px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; }
  .stat { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 16px 18px; }
  .stat .label { color: var(--muted); font-size: 12.5px; text-transform: uppercase; letter-spacing: .05em; }
  .stat .value { font-size: 24px; font-weight: 700; margin-top: 4px; letter-spacing: -0.02em; }
  .stat .hint { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
  th { text-align: left; color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase;
    letter-spacing: .04em; padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
  td { padding: 8px 10px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }
  tr:last-child td { border-bottom: 0; }
  .table-wrap { overflow-x: auto; }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
  code { background: #f1f5f9; padding: 1px 6px; border-radius: 6px; }
  pre { background: var(--code-bg); color: var(--code-text); border-radius: 10px; padding: 14px 16px;
    overflow-x: auto; font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 12px 0 0; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .badge.ok { background: var(--ok-bg); color: var(--ok); }
  .badge.bad { background: var(--bad-bg); color: var(--bad); }
  .badge.warn { background: var(--warn-bg); color: var(--warn); }
  .badge.neutral { background: #f1f5f9; color: #475569; }
  .muted { color: var(--muted); }
  .small { font-size: 12.5px; }
  .kv { display: grid; grid-template-columns: 150px 1fr; gap: 5px 14px; font-size: 13.5px; }
  .kv dt { color: var(--muted); }
  .kv dd { margin: 0; word-break: break-word; }
  .trophies { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; }
  .trophy h4 { margin: 0 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
  .trophy ul { margin: 0; padding-left: 18px; font-size: 13.5px; }
  .trophy li { margin-bottom: 5px; }
  .spark { width: 100%; height: auto; margin-top: 10px; }
  .spark .axis { font-size: 10.5px; fill: #94a3b8; font-family: ui-monospace, Menlo, monospace; }
  footer { margin-top: 40px; color: var(--muted); font-size: 12.5px; text-align: center; }
  a { color: var(--accent); }
  @media (max-width: 640px) { .kv { grid-template-columns: 1fr; } .wrap { padding: 18px 12px 40px; } }
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <h1>Fuzzkit report</h1>
    <div class="sub">
      <span>run <code style="background:rgba(255,255,255,.16);color:#fff">{{ ctx.run_id }}</code></span>
      <span class="pill {{ 'ok' if ctx.status == 'completed' or ctx.status == 'passed' else ('bad' if ctx.status in ['failed', 'interrupted'] else '') }}">{{ ctx.status }}</span>
      <span class="pill">{{ ctx.kind }}</span>
      <span>{{ ctx.duration }}</span>
      <span>{{ ctx.started_at }}</span>
    </div>
  </header>

  <div class="cards" style="margin-top:18px">
    {% if ctx.kind == 'ci' %}
      <div class="stat"><div class="label">Inputs replayed</div><div class="value">{{ ctx.totals.get('inputs', 0) }}</div></div>
      <div class="stat"><div class="label">Crashes</div><div class="value">{{ ctx.totals.get('crashes', 0) }}</div></div>
      <div class="stat"><div class="label">Fixed</div><div class="value">{{ ctx.fixed_crashes|length }}</div></div>
      <div class="stat"><div class="label">Regressed</div><div class="value">{{ ctx.regressed_crashes|length }}</div></div>
    {% else %}
      <div class="stat"><div class="label">Executions</div><div class="value">{{ "{:,}".format(ctx.total_execs) }}</div><div class="hint">{{ "{:,}".format(ctx.totals.get('exec_per_sec', 0)|int) }} exec/s total</div></div>
      <div class="stat"><div class="label">Unique crashes</div><div class="value">{{ ctx.crashes|length }}</div><div class="hint">{{ ctx.new_crashes|length }} new in this run</div></div>
      <div class="stat"><div class="label">Corpus</div><div class="value">{{ ctx.totals.get('corpus_entries', 0) }}</div><div class="hint">+{{ ctx.totals.get('new_corpus_entries', 0) }} new entries</div></div>
      <div class="stat"><div class="label">Fixed / regressed</div><div class="value">{{ ctx.fixed_crashes|length }} / {{ ctx.regressed_crashes|length }}</div><div class="hint">seed {{ ctx.meta.get('seed', '—') }}</div></div>
    {% endif %}
  </div>

  <div class="card" style="margin-top:16px">
    <dl class="kv">
      <dt>Backend</dt><dd>{{ ctx.meta.get('backend') or '—' }}{% if ctx.meta.get('image') %} <code>{{ ctx.meta.get('image') }}</code>{% endif %}</dd>
      <dt>Started / finished</dt><dd>{{ ctx.started_at }} → {{ ctx.finished_at }}</dd>
      {% if ctx.meta.get('error') %}<dt>Error</dt><dd style="color:var(--bad)">{{ ctx.meta.get('error') }}</dd>{% endif %}
    </dl>
  </div>

  {% if ctx.kind == 'ci' and ctx.ci_targets %}
  <h2>Regression results</h2>
  <div class="card table-wrap">
    <table>
      <thead><tr><th>Target</th><th>Status</th><th>Inputs</th><th>Known crash inputs</th><th>Crashes</th><th>Time</th><th>Message</th></tr></thead>
      <tbody>
      {% for t in ctx.ci_targets %}
        <tr>
          <td><code>{{ t.get('target') }}</code></td>
          <td><span class="badge {{ 'ok' if t.get('status') == 'passed' else ('bad' if t.get('status') == 'failed' else 'neutral') }}">{{ t.get('status') }}</span></td>
          <td>{{ t.get('inputs', 0) }}</td>
          <td class="mono">{{ (t.get('known_crash_ids') or [])|join(', ') or '—' }}</td>
          <td class="mono">{{ (t.get('crash_ids') or [])|join(', ') or '—' }}</td>
          <td>{{ t.get('duration_seconds', 0) }}s</td>
          <td class="small">{{ t.get('message', '') }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}

  {% for target in ctx.targets %}
    <h2>Target <code>{{ target.name }}</code></h2>
    <div class="card">
      <div class="muted small" style="margin-bottom:10px">{{ target.entry }} · harness <code>{{ target.harness }}</code>{% if target.timeout_seconds is not none %} · per-input timeout {{ target.timeout_seconds }}s{% endif %}</div>
      {% if target.stats %}
      <div class="cards" style="margin-bottom:14px">
        <div class="stat"><div class="label">Executions</div><div class="value">{{ "{:,}".format(target.stats.get('total_execs', 0)|int) }}</div></div>
        <div class="stat"><div class="label">Coverage</div><div class="value">{{ target.max_cov }}</div><div class="hint">{{ target.max_ft }} features</div></div>
        <div class="stat"><div class="label">Corpus</div><div class="value">{{ target.stats.get('corpus_entries', 0) }}</div><div class="hint">+{{ target.stats.get('new_corpus_entries', 0) }} new</div></div>
        <div class="stat"><div class="label">Exec/s</div><div class="value">{{ "{:,}".format(target.stats.get('exec_per_sec', 0)|int) }}</div></div>
      </div>
      {% endif %}
      {% if target.workers %}
      <div class="table-wrap">
      <table>
        <thead><tr><th>Worker</th><th>Seed</th><th>Exit</th><th>Execs</th><th>Cov</th><th>Ft</th><th>Exec/s</th><th>Corpus</th><th>Time</th></tr></thead>
        <tbody>
        {% for w in target.workers %}
          <tr>
            <td>{{ w.get('worker_id') }}</td><td class="mono">{{ w.get('seed') }}</td>
            <td>{% if w.get('error') %}<span class="badge bad">error</span>{% else %}{{ w.get('exit_code') }}{% endif %}</td>
            <td>{{ "{:,}".format(w.get('execs', 0)|int) }}</td><td>{{ w.get('cov', 0) }}</td><td>{{ w.get('ft', 0) }}</td>
            <td>{{ "{:,}".format(w.get('exec_per_sec', 0)|int) }}</td><td>{{ w.get('corpus_entries', 0) }}</td><td>{{ w.get('duration_seconds', 0) }}s</td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      </div>
      {% endif %}
      {% if sparklines.get(target.name) %}
        <div class="muted small" style="margin-top:16px">Coverage growth (edges over time)</div>
        {{ sparklines[target.name] }}
      {% endif %}
    </div>
  {% endfor %}

  <h2>Crashes in this run <span class="muted" style="font-weight:400">({{ ctx.crashes|length }})</span></h2>
  {% if not ctx.crashes %}
    <div class="card muted">No crashes recorded in this run.</div>
  {% endif %}
  {% for crash in ctx.crashes %}
    <div class="card">
      <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between">
        <h3><code>{{ crash.exception_type or crash.kind }}</code> <span class="muted" style="font-weight:400">— crash-{{ crash.id }}</span></h3>
        <div>{% if crash.is_new %}<span class="badge bad">new</span>{% else %}<span class="badge neutral">known</span>{% endif %}</div>
      </div>
      <div class="small" style="margin:6px 0 12px">{{ crash.summary }}</div>
      <dl class="kv small">
        <dt>Target</dt><dd><code>{{ crash.target }}</code> · {{ crash.entry }}</dd>
        <dt>Kind</dt><dd>{{ crash.kind }}</dd>
        <dt>Signature</dt><dd class="mono">{{ crash.signature }}</dd>
        <dt>Input</dt><dd>{{ crash.input_size }} bytes{% if crash.minimized %} (minimized from {{ crash.original_input_size }} bytes in {{ crash.minimization_attempts }} attempts){% endif %}</dd>
        <dt>First seen</dt><dd>{{ crash.first_seen }}</dd>
        <dt>Reproduce</dt><dd><code>{{ crash.command }}</code></dd>
      </dl>
      {% if crash.stack %}<pre>{{ crash.stack }}</pre>{% endif %}
      {% if crash.preview %}
      <pre>repr:  {{ crash.preview.repr }}
hex:   {{ crash.preview.hex }}
ascii: {{ crash.preview.ascii }}</pre>
      {% endif %}
    </div>
  {% endfor %}

  {% if ctx.unreproduced %}
  <h2>Unreproduced artifacts <span class="muted" style="font-weight:400">({{ ctx.unreproduced|length }})</span></h2>
  <div class="card table-wrap">
    <table><thead><tr><th>Target</th><th>Artifact</th><th>Reason</th></tr></thead>
    <tbody>{% for u in ctx.unreproduced %}<tr><td><code>{{ u.get('target') }}</code></td><td class="mono">{{ u.get('raw_name') }}</td><td class="small">{{ u.get('reason') }}</td></tr>{% endfor %}</tbody></table>
  </div>
  {% endif %}

  <h2>Trophies</h2>
  <div class="trophies">
    <div class="card trophy">
      <h4>New in this run ({{ ctx.new_crashes|length }})</h4>
      {% if ctx.new_crashes %}
      <ul>{% for c in ctx.new_crashes %}<li><code>crash-{{ c.id }}</code> — {{ c.exception_type }} in <code>{{ c.target }}</code></li>{% endfor %}</ul>
      {% else %}<span class="muted small">Nothing new found in this run.</span>{% endif %}
    </div>
    <div class="card trophy">
      <h4>Fixed after regression ({{ ctx.fixed_crashes|length }})</h4>
      {% if ctx.fixed_crashes %}
      <ul>{% for c in ctx.fixed_crashes %}<li><code>crash-{{ c.id }}</code> — {{ c.exception_type }} in <code>{{ c.target }}</code></li>{% endfor %}</ul>
      {% else %}<span class="muted small">No crashes were confirmed fixed in this run.</span>{% endif %}
    </div>
    <div class="card trophy">
      <h4>Regressed ({{ ctx.regressed_crashes|length }})</h4>
      {% if ctx.regressed_crashes %}
      <ul>{% for c in ctx.regressed_crashes %}<li><code>crash-{{ c.id }}</code> — {{ c.exception_type }} in <code>{{ c.target }}</code></li>{% endfor %}</ul>
      {% else %}<span class="muted small">No regressions in this run.</span>{% endif %}
    </div>
  </div>

  <h2>Known crashes across all runs</h2>
  {% if ctx.known %}
  <div class="card table-wrap">
    <table>
      <thead><tr><th>ID</th><th>Target</th><th>Kind</th><th>Crash</th><th>Status</th><th>First seen</th><th>Last seen</th><th>Runs</th></tr></thead>
      <tbody>
      {% for k in ctx.known %}
        <tr>
          <td><code>{{ k.id }}</code></td><td><code>{{ k.target }}</code></td><td>{{ k.kind }}</td><td class="small">{{ k.summary }}</td>
          <td><span class="badge {{ 'ok' if k.status == 'fixed' else ('warn' if k.regressed_at else 'bad') }}">{{ 'fixed' if k.status == 'fixed' else ('regressed' if k.regressed_at else 'open') }}</span></td>
          <td class="small">{{ k.first_seen }}</td><td class="small">{{ k.last_seen }}</td><td>{{ k.runs }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}
  <div class="card muted">No crashes are known for this project yet.</div>
  {% endif %}

  <footer>Generated {{ ctx.generated_at }} by fuzzkit · {{ ctx.run_id }}</footer>
</div>
</body>
</html>
"""

_ENV = Environment(autoescape=True)


def render_html(ctx: dict) -> str:
    sparklines = {}
    for index, target in enumerate(ctx.get("targets", [])):
        if target.get("has_chart"):
            sparklines[target["name"]] = sparkline_svg(
                target["chart"], "cov", gid=f"cov{index}"
            )
    template = _ENV.from_string(_TEMPLATE)
    return template.render(ctx=ctx, sparklines=sparklines, human_duration=human_duration)
