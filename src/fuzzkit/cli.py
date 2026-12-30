"""Fuzzkit command line interface (Typer + Rich)."""

from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from fuzzkit import __version__
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace

app = typer.Typer(
    name="fuzzkit",
    help="Turnkey coverage-guided fuzzing for Python projects: init, run, triage, CI.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"fuzzkit {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the fuzzkit version and exit.",
    ),
) -> None:
    """Fuzzkit — fuzzing under one roof."""


def _log(line: str) -> None:
    """Print a raw log line without Rich markup interpretation."""
    console.print(Text(line), soft_wrap=True, highlight=False)


def _fail(exc: Exception) -> None:
    console.print(Text(f"error: {exc}", style="bold red"))
    raise typer.Exit(code=2)


def _project_dir(path: Optional[Path]) -> Path:
    root = Path(path) if path else Path.cwd()
    if not root.exists():
        raise FuzzkitError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise FuzzkitError(f"Not a directory: {root}")
    return root.resolve()


def _project_option() -> Optional[Path]:
    return typer.Option(
        None,
        "--project",
        "-p",
        help="Project directory (default: current directory).",
        show_default=False,
    )


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


@app.command()
def init(
    path: Optional[Path] = typer.Argument(
        None, help="Project directory (default: current directory)."
    ),
    max_targets: int = typer.Option(
        8, "--max-targets", "-n", help="Maximum number of targets to generate."
    ),
    force: bool = typer.Option(
        False, "--force", "-f", help="Overwrite an existing fuzzkit.yaml and harnesses."
    ),
    no_seeds: bool = typer.Option(
        False, "--no-seeds", help="Do not extract a starter corpus from tests/fixtures."
    ),
):
    """Scan a project, pick fuzzing targets, generate harnesses and fuzzkit.yaml."""
    from fuzzkit.scaffold import init_project

    try:
        root = _project_dir(path)
        result = init_project(root, max_targets=max_targets, force=force, with_seeds=not no_seeds)
    except FuzzkitError as exc:
        _fail(exc)
        return
    except KeyboardInterrupt:
        raise typer.Exit(code=130)

    console.print(
        Panel.fit(
            Text.from_markup(
                f"Initialized [bold]fuzzkit[/bold] in [cyan]{root}[/cyan]\n"
                f"Targets: [bold]{len(result.candidates)}[/bold] · "
                f"config: [cyan]fuzzkit.yaml[/cyan] · "
                f"harnesses: [cyan].fuzzkit/targets/[/cyan]"
            ),
            border_style="green",
        )
    )

    table = Table(title="Selected targets", show_lines=False, header_style="bold")
    table.add_column("#", justify="right", style="dim", no_wrap=True)
    table.add_column("Target", style="bold cyan", no_wrap=True)
    table.add_column("Entry", style="green", overflow="fold", no_wrap=False)
    table.add_column("Score", justify="right", no_wrap=True)
    table.add_column("Seeds", justify="right", no_wrap=True)
    table.add_column("Why", overflow="fold")
    for index, candidate in enumerate(result.candidates, start=1):
        table.add_row(
            str(index),
            candidate.name,
            Text(candidate.entry),
            str(candidate.score),
            str(result.seed_counts.get(candidate.name, 0)),
            "; ".join(candidate.reasons[:4]) or "—",
        )
    console.print(table)

    if result.excluded:
        reasons: dict[str, int] = {}
        for item in result.excluded:
            key = item.reason.split(" (", 1)[0]
            reasons[key] = reasons.get(key, 0) + 1
        top = sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        console.print(
            Text(
                f"Skipped {len(result.excluded)} other function(s): "
                + ", ".join(f"{name} ×{count}" for name, count in top),
                style="dim",
            ),
            soft_wrap=True,
        )

    console.print()
    console.print(Text("Next steps:", style="bold"))
    console.print(
        Text("  1. Review fuzzkit.yaml and .fuzzkit/targets/*.py (harnesses are plain Python).", style="dim")
    )
    if Path.cwd().resolve() == root:
        console.print(Text("  2. fuzzkit run --time 30s --workers 2", style="dim"))
    else:
        console.print(Text(f"  2. cd {root}", style="dim"))
        console.print(Text("     fuzzkit run --time 30s --workers 2", style="dim"))
    console.print(Text("  3. fuzzkit report", style="dim"))


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


@app.command()
def run(
    time: Optional[str] = typer.Option(
        None, "--time", "-t", help="Total fuzzing time, e.g. 30s, 10m, 1h (default: limits.time)."
    ),
    workers: Optional[int] = typer.Option(
        None, "--workers", "-w", help="Parallel fuzzing workers per target (default: limits.workers)."
    ),
    target: Optional[List[str]] = typer.Option(
        None, "--target", help="Limit to a target name (repeatable)."
    ),
    seed: Optional[int] = typer.Option(None, "--seed", help="Random seed for reproducibility."),
    backend: str = typer.Option(
        "auto", "--backend", help="Execution backend: auto, docker or local."
    ),
    no_minimize: bool = typer.Option(
        False, "--no-minimize", help="Skip delta-debugging crash input minimization."
    ),
    project: Optional[Path] = _project_option(),
):
    """Fuzz the configured targets in sandboxed workers and triage crashes."""
    from fuzzkit.runner.factory import BACKENDS
    from fuzzkit.runner.orchestrator import run_fuzz
    from fuzzkit.util import parse_duration

    if backend not in BACKENDS:
        _fail(FuzzkitError(f"Unknown backend {backend!r}; choose from {', '.join(BACKENDS)}"))
        return
    try:
        root = _project_dir(project)
        seconds = None
        if time is not None:
            seconds = parse_duration(time, field="--time")
            if seconds < 1:
                raise FuzzkitError("--time must be at least 1 second")
        if workers is not None and workers < 1:
            raise FuzzkitError("--workers must be >= 1")
        outcome = run_fuzz(
            root,
            time_seconds=seconds,
            workers=workers,
            target_names=list(target) if target else None,
            seed=seed,
            backend_name=backend,
            minimize=not no_minimize,
            log=_log,
        )
    except FuzzkitError as exc:
        _fail(exc)
        return
    except KeyboardInterrupt:
        console.print(Text("interrupted", style="bold yellow"))
        raise typer.Exit(code=130)

    console.print()
    totals = outcome.stats.get("totals", {})
    summary = Table(title=f"Run {outcome.run_id}", header_style="bold")
    summary.add_column("Target", style="bold cyan")
    summary.add_column("Execs", justify="right")
    summary.add_column("Exec/s", justify="right")
    summary.add_column("Coverage", justify="right")
    summary.add_column("Corpus", justify="right")
    summary.add_column("Raw crashes", justify="right")
    for target_meta in outcome.meta.get("targets", []):
        name = target_meta["name"]
        st = outcome.stats.get("targets", {}).get(name, {})
        summary.add_row(
            name,
            f"{int(st.get('total_execs', 0)):,}",
            f"{int(st.get('exec_per_sec', 0)):,}",
            f"{st.get('max_cov', 0)} edges / {st.get('max_ft', 0)} ft",
            f"{st.get('corpus_entries', 0)} (+{st.get('new_corpus_entries', 0)})",
            str(st.get("raw_crashes", 0)),
        )
    console.print(summary)
    console.print(
        Text(
            f"Total: {int(totals.get('execs', 0)):,} executions · "
            f"{len(outcome.crashes)} unique crash(es) · "
            f"backend: {outcome.meta.get('backend')} · "
            f"duration: {outcome.meta.get('duration_seconds', 0)}s",
            style="bold",
        )
    )

    if outcome.crashes:
        crash_table = Table(title="Unique crashes", header_style="bold red")
        crash_table.add_column("Crash id", style="bold")
        crash_table.add_column("Target")
        crash_table.add_column("Input", justify="right")
        crash_table.add_column("Summary", overflow="fold")
        for crash in outcome.crashes:
            size = f"{crash.input_size} B"
            if crash.minimized and crash.original_input_size:
                size += f" (was {crash.original_input_size} B)"
            crash_table.add_row(f"crash-{crash.id}", crash.target, size, crash.summary or crash.exception_type)
        console.print(crash_table)
        console.print(Text("Reproduce a crash with: fuzzkit repro <crash-id>", style="dim"))
    else:
        console.print(Text("No crashes found in this run.", style="green"))

    console.print(
        Text(
            f"Artifacts: .fuzzkit/runs/{outcome.run_id}/ · "
            f"next: fuzzkit report --run {outcome.run_id}",
            style="dim",
        )
    )
    if outcome.crashes:
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------


@app.command()
def report(
    run_id: Optional[str] = typer.Option(None, "--run", "-r", help="Run id (default: latest run)."),
    fmt: str = typer.Option("all", "--format", "-f", help="Report format: md, html, sarif or all."),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Directory to write reports into (default: run directory)."
    ),
    path_prefix: Optional[str] = typer.Option(
        None,
        "--path-prefix",
        help="Prefix SARIF artifact URIs with this repository-relative directory when the project lives in a subdirectory.",
        show_default=False,
    ),
    project: Optional[Path] = _project_option(),
):
    """Render Markdown, HTML and SARIF reports for a run."""
    from fuzzkit.report import FORMATS, write_reports

    fmt = fmt.lower()
    if fmt in ("markdown",):
        fmt = "md"
    formats: tuple[str, ...]
    if fmt == "all":
        formats = FORMATS
    elif fmt in FORMATS:
        formats = (fmt,)
    else:
        _fail(FuzzkitError(f"Unknown report format {fmt!r}; choose md, html, sarif or all"))
        return

    try:
        root = _project_dir(project)
        workspace = Workspace(root)
        selected_run = run_id or workspace.default_run_id()
        written = write_reports(
            workspace,
            selected_run,
            formats=formats,
            output_dir=output,
            path_prefix=path_prefix,
        )
    except FuzzkitError as exc:
        _fail(exc)
        return

    console.print(
        Text(f"Report for run {selected_run} written:", style="bold green"), soft_wrap=True
    )
    for kind, path in written.items():
        console.print(Text(f"  {kind}: {path}", style="cyan"), soft_wrap=True)


# ---------------------------------------------------------------------------
# dashboard
# ---------------------------------------------------------------------------


@app.command()
def dashboard(
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Output HTML file or directory (default: .fuzzkit/dashboard.html).",
    ),
    runs: int = typer.Option(
        30, "--runs", help="Include at most this many of the most recent runs."
    ),
    project: Optional[Path] = _project_option(),
):
    """Build a self-contained HTML dashboard across run history."""
    from fuzzkit.report.dashboard import write_dashboard

    try:
        root = _project_dir(project)
        workspace = Workspace(root)
        path = write_dashboard(workspace, output, max_runs=runs)
    except (FuzzkitError, OSError) as exc:
        _fail(exc)
        return

    console.print(Text(f"Dashboard written: {path}", style="bold green"), soft_wrap=True)


# ---------------------------------------------------------------------------
# repro
# ---------------------------------------------------------------------------


@app.command()
def repro(
    crash_id: str = typer.Argument(..., help="Crash id, with or without the 'crash-' prefix."),
    backend: str = typer.Option(
        "auto", "--backend", help="Execution backend: auto, docker or local."
    ),
    project: Optional[Path] = _project_option(),
):
    """Replay a recorded crash input once and verify that it still crashes."""
    from fuzzkit.report.builder import preview_bytes
    from fuzzkit.runner.factory import BACKENDS
    from fuzzkit.runner.orchestrator import reproduce_crash

    if backend not in BACKENDS:
        _fail(FuzzkitError(f"Unknown backend {backend!r}; choose from {', '.join(BACKENDS)}"))
        return
    crash_id = crash_id.removeprefix("crash-")
    try:
        root = _project_dir(project)
        outcome = reproduce_crash(root, crash_id, backend_name=backend, log=_log)
    except FuzzkitError as exc:
        _fail(exc)
        return
    except KeyboardInterrupt:
        raise typer.Exit(code=130)

    norm = outcome.normalized
    record = outcome.record
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("key", style="dim")
    table.add_column("value")
    table.add_row("Crash", f"crash-{outcome.crash_id}")
    if record is not None:
        table.add_row("Target", f"{record.target} ({record.entry})")
        table.add_row("Kind", record.kind)
    table.add_row("Reproduced", "yes" if outcome.reproduced else "no")
    table.add_row("Exit code", str(outcome.exec_result.exit_code) + (" (timed out)" if outcome.exec_result.timed_out else ""))
    table.add_row("Exception", norm.exception_type or "—")
    table.add_row("Message", norm.message or "—")
    table.add_row("Signature", norm.signature)
    table.add_row("Input size", f"{outcome.input_size} bytes")
    table.add_row("Backend", f"{outcome.backend}" + (f" ({outcome.image})" if outcome.image else ""))
    console.print(table)
    if norm.stack:
        console.print(Panel(Text(norm.stack), title="Stack trace", border_style="red" if outcome.reproduced else "yellow"))
    if outcome.crash_dir is not None:
        input_path = outcome.crash_dir / "input"
        if input_path.is_file():
            preview = preview_bytes(input_path.read_bytes())
            console.print(
                Panel(
                    Text(
                        f"repr:  {preview['repr']}\nhex:   {preview['hex']}\nascii: {preview['ascii']}"
                    ),
                    title="Minimal input",
                    border_style="dim",
                )
            )
    if outcome.reproduced:
        console.print(Text("Crash reproduced.", style="bold red"))
        raise typer.Exit(code=0)
    console.print(Text("Crash did NOT reproduce (it may be fixed).", style="bold green"))
    raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# ci
# ---------------------------------------------------------------------------


@app.command()
def ci(
    backend: str = typer.Option(
        "auto", "--backend", help="Execution backend: auto, docker or local."
    ),
    target: Optional[List[str]] = typer.Option(
        None, "--target", help="Limit to a target name (repeatable)."
    ),
    report: bool = typer.Option(
        False, "--report", help="Also write Markdown/HTML/SARIF reports for the CI run."
    ),
    path_prefix: Optional[str] = typer.Option(
        None,
        "--path-prefix",
        help="Prefix SARIF artifact URIs with this repository-relative directory when the project lives in a subdirectory.",
        show_default=False,
    ),
    project: Optional[Path] = _project_option(),
):
    """Replay the saved corpus and known crash inputs; fail on any regression."""
    from fuzzkit.ci import run_ci
    from fuzzkit.report import write_reports
    from fuzzkit.runner.factory import BACKENDS

    if backend not in BACKENDS:
        _fail(FuzzkitError(f"Unknown backend {backend!r}; choose from {', '.join(BACKENDS)}"))
        return
    try:
        root = _project_dir(project)
        outcome = run_ci(
            root,
            target_names=list(target) if target else None,
            backend_name=backend,
            log=_log,
        )
    except FuzzkitError as exc:
        _fail(exc)
        return
    except KeyboardInterrupt:
        raise typer.Exit(code=130)

    console.print()
    table = Table(title=f"CI run {outcome.run_id}", header_style="bold")
    table.add_column("Target", style="bold cyan")
    table.add_column("Status")
    table.add_column("Inputs", justify="right")
    table.add_column("Known crashes", justify="right")
    table.add_column("New/current crashes", justify="right")
    table.add_column("Time", justify="right")
    table.add_column("Details", overflow="fold")
    for result in outcome.targets:
        style = {"passed": "bold green", "failed": "bold red", "skipped": "yellow"}.get(
            result.status, ""
        )
        details = result.message
        if result.fixed_ids:
            details = ("fixed: " + ", ".join(result.fixed_ids) + ("; " + details if details else "")).strip("; ")
        if result.regressed_ids:
            details = "REGRESSED: " + ", ".join(result.regressed_ids)
        table.add_row(
            result.target,
            Text(result.status.upper(), style=style),
            str(result.inputs),
            str(len(result.known_crash_ids)),
            str(len(result.crash_ids)),
            f"{result.duration_seconds:.1f}s",
            details or "—",
        )
    console.print(table)

    if report:
        try:
            written = write_reports(
                Workspace(root), outcome.run_id, path_prefix=path_prefix
            )
            for kind, path in written.items():
                console.print(Text(f"Report ({kind}): {path}", style="dim"), soft_wrap=True)
        except FuzzkitError as exc:
            console.print(Text(f"warning: could not write report: {exc}", style="yellow"))

    if outcome.passed:
        console.print(
            Text(
                f"CI passed: no regressions in {len(outcome.targets)} target(s)."
                + (f" Fixed: {', '.join(outcome.fixed_ids)}." if outcome.fixed_ids else ""),
                style="bold green",
            )
        )
        raise typer.Exit(code=0)

    failing = ", ".join(t.target for t in outcome.failed_targets)
    console.print(Text(f"CI failed: regression detected in target(s): {failing}", style="bold red"))
    for crash_id in outcome.crash_ids:
        console.print(Text(f"  crash-{crash_id}: run `fuzzkit repro {crash_id}` to inspect", style="red"))
    for crash_id in outcome.regressed_ids:
        console.print(Text(f"  crash-{crash_id}: previously fixed crash has REGRESSED", style="bold red"))
    console.print(
        Text(f"Artifacts: .fuzzkit/runs/{outcome.run_id}/", style="dim"),
        soft_wrap=True,
    )
    raise typer.Exit(code=1)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
