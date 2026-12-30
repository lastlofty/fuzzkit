from pathlib import Path

from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.report.builder import build_report_context
from fuzzkit.report.html import render_html
from fuzzkit.report.markdown import render_markdown
from fuzzkit.report.sarif import normalize_path_prefix, render_sarif

FORMATS = ("md", "html", "sarif")


def write_reports(
    workspace: Workspace,
    run_id: str,
    *,
    formats: tuple[str, ...] = FORMATS,
    output_dir: Path | None = None,
    path_prefix: str | None = None,
) -> dict[str, Path]:
    for fmt in formats:
        if fmt not in FORMATS:
            raise FuzzkitError(f"Unknown report format {fmt!r}; choose from {', '.join(FORMATS)}")
    prefix = normalize_path_prefix(path_prefix)
    ctx = build_report_context(workspace, run_id)
    target_dir = Path(output_dir) if output_dir else workspace.run_dir(run_id)
    target_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    if "md" in formats:
        path = target_dir / "report.md"
        path.write_text(render_markdown(ctx), encoding="utf-8")
        written["md"] = path
    if "html" in formats:
        path = target_dir / "report.html"
        path.write_text(render_html(ctx), encoding="utf-8")
        written["html"] = path
    if "sarif" in formats:
        path = target_dir / "report.sarif"
        path.write_text(render_sarif(ctx, path_prefix=prefix), encoding="utf-8")
        written["sarif"] = path
    return written


__all__ = [
    "FORMATS",
    "build_report_context",
    "render_html",
    "render_markdown",
    "normalize_path_prefix",
    "render_sarif",
    "write_reports",
]
