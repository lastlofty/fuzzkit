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
     `fuzzkitCrashId/v1 = <crash-id>` for other SARIF consumers and joins.
     GitHub Code Scanning does not use this custom key for alert identity:
     it matches alerts primarily by `primaryLocationLineHash`, computed from
     the repository file, so the fingerprint must not be described as
     preserving Code Scanning alert identity across runs or commits.
   - The primary location is the crashing user frame from the normalized
     stack (relative repository path, 1-based line) with `logicalLocations`
     naming the function.  Python tracebacks are stored outermost -> innermost,
     so exceptions select the last (innermost) user frame, falling back to the
     last non-harness frame; sanitizer and signal stacks are crash-frame-first,
     so they keep the first user frame.  Unsafe URIs (absolute paths, `.`/`..`
     path segments, URI schemes) are skipped.  Frame-less crashes (timeout/OOM)
     prefer the target harness file at line 1;
     `.fuzzkit/runs/<run-id>/crash-<id>/input` is used only when no harness
     path is available (run
     directories are gitignored and absent in CI, so the harness path is the
     stable repository path).  Rule names are truncated to GitHub's 255-char
     limit while rule ids stay full.
   - `render_sarif(ctx, path_prefix=...)` and `write_reports(...,
     path_prefix=...)` accept a validated repository-relative prefix (for
     example the Action's `working-directory`) applied to every relative
     location URI before percent-encoding, so projects in a subdirectory emit
     repository-root-relative paths.  The CLI exposes this as `--path-prefix`
     on `report` and `ci`.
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
     avoids path globbing in composite action inputs.  Report collection,
     artifact upload and SARIF upload run with `if: always()` so they still
     execute after `fuzzkit ci` exits 1 on regressions.
   - Atheris is installed for both `local` and `auto` backends (auto can fall
     back to local).
   - The cache stores `.fuzzkit/corpus` and `.fuzzkit/crashes`, which holds
     `index.json` alongside canonical crash inputs at
     `.fuzzkit/crashes/<id>/input`.  The primary cache key includes the stable
     config/harness hash plus `github.run_id`-`github.run_attempt`, because
     `actions/cache` entries are immutable; updated corpus/crash inputs are
     therefore saved on each run while `restore-keys` keep the stable
     `fuzzkit-<os>-<cache-key>-` and `fuzzkit-<os>-` prefixes.
   - When `working-directory` is not `.`/empty, the action passes it to
     `fuzzkit ci` as `--path-prefix` so SARIF artifact URIs are
     repository-root-relative for Code Scanning.
4. **Async targets**: `discover()` accepts `ast.AsyncFunctionDef` (sync and
   async methods, `@staticmethod`, `@classmethod`).  `Candidate.is_async`
   records it and `generate_harness()` imports `asyncio` and wraps the call
   as `asyncio.run(...)`; expected validation exceptions remain caught around
   the wrapped call.  `async` generators are still excluded as generators.
5. Tests cover SARIF shape (rules, indices, innermost exception vs first
   sanitizer/signal locations, unsafe URI rejection, fallback location,
   fingerprint/rule-name limits, path prefixes, empty results for fixed CI
   runs), CLI format selection and `--path-prefix`, `run` exit code 1 on
   crashes, CI report rendering without bogus fuzz zero-stats, action cache
   key/atheris/path-prefix wiring, async discovery and generated harnesses.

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
