# ADR 0003: Incremental delta debugging for crash inputs

- Status: accepted
- Date: 2026-12-27

## Context

The MVP requirement is that every crash has a minimal input that still
reproduces through `fuzzkit repro`.  libFuzzer's own `-minimize_crash=1` runs
a fresh fuzz/minimization loop per artifact and is awkward to bound and verify
from the orchestrator.  The sandbox only exposes `reproduce(target, input)`,
which replays a single input once.

## Decision

Implement delta debugging (`triage/minimize.py`) on top of `backend.reproduce`:

1. Normalize the original run output to get a target signature.  Kinds that
   cannot be safely or meaningfully minimized (`timeout`, `oom`, `leak`) keep
   their input as-is.  Artifacts of 1 byte are already minimal and skipped.
2. Try removing chunks of the input, halving the chunk size when no removal
   succeeds and reducing the chunk count when one does (classic ddmin).  Every
   candidate is replayed through the sandbox and normalized; a candidate counts
   as reproducing only if the replay is not a timeout and yields the **same
   signature** (or is a non-zero/timeout/oom/leak crash when the original kind
   was a generic crash).  Input size strictly decreases at each accepted step,
   so the loop terminates.
3. Budgets: `DEFAULT_MAX_ATTEMPTS = 48` replays and `DEFAULT_MAX_SECONDS`
   (12s) per artifact by default, both configurable in `triage_raw_crashes`.
   When the budget is exhausted the best confirmed input found so far is kept.
   The minimizing input is always re-verified before being stored, so a crash
   directory never contains an input that does not reproduce.
4. Triage orders artifacts **smallest first** (per target and kind hint).  Once
   a signature is staged, later artifacts with the same normalized signature
   merge their `worker_ids` into the staged record without being minimized;
   if a later artifact is smaller than the stored one it replaces the stored
   input.  Identical artifacts (same SHA-256) are grouped before any
   reproduction is spent on them.
5. `CrashRecord` keeps both original and minimized sizes (`input_size`,
   `original_input_size`), `minimized` and `minimization_attempts`, and the
   per-run `crash-<id>/meta.json` records the repro command and output tail.

## Consequences

- Minimization is backend-agnostic and runs against the same sandbox image as
  the fuzzer.
- Duplicate crashes found by a second worker cost one reproduction, not a
  second minimization.
- Triage time is bounded even for large inputs; the result is 1-minimal with
  respect to the attempt/time budget rather than globally minimal.
- Tiny libFuzzer artifacts (e.g. a 7-byte packet) are still minimized; without
  a size threshold Fuzzkit reduces them to their 1-minimal form.
