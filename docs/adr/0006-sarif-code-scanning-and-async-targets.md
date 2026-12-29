# ADR 0006: SARIF export, GitHub integrations and async targets

- Status: accepted
- Date: 2026-12-29

## Context

The MVP produced Markdown and HTML reports, and `fuzzkit run`/`ci` stored
crash metadata and a stable crash id. Security teams consume Python fuzzing
findings through GitHub Code Scanning, which needs SARIF 2.1.0, and pull
requests benefit from a short, automatically updated report comment.  At the
same time, modern Python APIs are increasingly `async def`; the analyzer
previously excluded them, leaving a large class of parsers and protocol
handlers unfuzzed.

## Decision

1. **SARIF renderer** (`report/sarif.py`): `render_sarif(ctx)` is a pure
   function over the existing report context, so `fuzzkit report --format
   sarif` and `fuzzkit ci --report` share the same code path.
   - One SARIF rule per crash (`fuzzkit/<target>/<crash-id>`), with
     `defaultConfiguration.level = "error"` and tags `security`, `fuzzing`,
     and the crash kind.
   - One result per unique crash in the run.  `partialFingerprints` carries
     `fuzzkitCrashId/v1 = <crash-id>` so Code Scanning keeps alert identity
     across runs and commits.
   - The primary location is the top user frame from the normalized stack
     (relative repository path, 1-based line) with `logicalLocations` naming
     the function.  Unsafe URIs (absolute paths, `..`, URI schemes) are
     skipped.  Frame-less crashes (timeout/OOM) point at
     `.fuzzkit/runs/<run-id>/crash-<id>/input`.
   - A passing CI run emits zero results; fixed ids are still listed in
     `runs[0].properties.fixedCrashIds`, which lets Code Scanning close
     alerts and keeps run metadata inspectable.  The generated document uses
     the standard SARIF schema URL and `automationDetails.id = "fuzzkit/"`.
2. **`FORMATS` becomes `("md", "html", "sarif")`** and `--format all` writes
   `report.md`, `report.html` and `report.sarif`.  Existing per-format
   selection (`--format md`, `--format html`) is unchanged.
3. **Composite action** (`action.yml`):
   - `report: true` now uploads all three files as the `fuzzkit-reports`
     artifact.
   - `code-scanning: true` (default `false`) uploads the latest
     `report.sarif` via `github/codeql-action/upload-sarif@v3` with category
     `fuzzkit`.  It requires `security-events: write` (and GHAS on private
     repositories), so it is opt-in.
   - `comment: true` (default `true`) upserts a pull-request comment on
     `pull_request` events with the Markdown report, truncated to 60,000
     characters.  Comments carry the `<!-- fuzzkit-ci -->` marker, are
     deduplicated by listing existing comments, and the step is
     `continue-on-error: true` so missing `pull-requests: write` permissions
     produce a warning instead of failing the build.
   - Report files are copied to `$RUNNER_TEMP` by a small step that reads
     `.fuzzkit/latest_run` and exports `markdown`/`sarif` step outputs; this
     avoids path globbing in composite action inputs.
4. **Async targets**: `discover()` accepts `ast.AsyncFunctionDef` (sync and
   async methods, `@staticmethod`, `@classmethod`).  `Candidate.is_async`
   records it and `generate_harness()` imports `asyncio` and wraps the call
   as `asyncio.run(...)`; expected validation exceptions remain caught around
   the wrapped call.  `async` generators are still excluded as generators.
5. Tests cover SARIF shape (rules, indices, locations, fallback location,
   fingerprints, empty results for fixed CI runs), CLI format selection,
   async discovery and generated harnesses.

## Consequences

- SARIF is a first-class report artifact without introducing a second crash
  model; crash ids remain the join key between reports, index, SARIF and PR
  comments.
- GitHub integrations stay opt-in or permission-tolerant, so the same action
  works on repositories that only want `fuzzkit ci` to fail on regressions.
- Async APIs can be fuzzed by `fuzzkit init` without manual harness edits.
  Each input runs a fresh event loop via `asyncio.run`, which is simple and
  correct but adds per-execution overhead compared with a persistent loop.
  This is acceptable for the MVP and can be optimized later if it becomes a
  bottleneck.
- Web framework handlers and HTTP API fuzzing remain out of scope for this
  change.
