# ADR 0002: Crash normalization, stable IDs and index merging

- Status: accepted
- Date: 2026-12-27

## Context

libFuzzer stops on the first crash and writes one artifact file per crash
event.  Different workers find the same bug with different inputs; stack
traces contain absolute paths, harness frames, ASCII-art source excerpts and
pids that differ between runs and machines.  CI needs a stable notion of
"the same crash" across runs so it can tell new bugs from fixed ones and
regressions from still-open bugs.

## Decision

1. **Normalization** (`triage/normalize.py`) turns raw combined output plus a
   kind hint (`crash`, `timeout`, `oom`, `leak`, `slow`) into a
   `NormalizedCrash`: kind, exception type, message, user frames and signature.
   - Harness frames (`/fuzz/harness.py`, paths containing `.fuzzkit/targets`
     or `TestOneInput`) and libFuzzer/sanitizer wrapper frames are dropped
     from the user stack.
   - Paths are made project-relative; known container prefixes
     (`/src/project/`, `/opt/project/`) and the host project root are stripped.
   - Python tracebacks, sanitizer reports (ASan, UBSan, SEGV, OOM) and
     timeout/wall-clock detection are recognized.  Frame-less kinds (`oom`,
     `timeout`, `leak`, `slow`) use constant signatures.
   - Exception signature format:
     `exception:<Type> @ <file>:<function>:<line> | ...` with up to three
     user frames in report order.  Sanitizer signatures follow the same idea
     with `asan:` / `ubsan:` / `signal:` prefixes.
2. **Stable crash id**: `crash_id_for(target, signature)` is the first 8 hex
   characters of SHA-256 over `target + "\x00" + signature`.  The id is
   independent of the input bytes, the run and the worker.  The short id is
   used in filenames (`crash-<id>`), reports and the `fuzzkit repro <id>`
   command; the `crash-` prefix is optional on the command line.
3. **Index**: `.fuzzkit/crashes/index.json` (git-ignored local state) stores
   one `CrashRecord` per id with first/last seen timestamps, runs, worker ids,
   minimized input metadata, stack, repro metadata, status (`open` / `fixed`),
   `fixed_at` and `regressed_at`.  The index can be rebuilt from
   `runs/*/crash-*/meta.json` when missing or empty.
4. **Merging** (`CrashIndex.upsert`): the first record keeps `first_seen`;
   worker ids are unioned; runs are appended; the latest reproduction updates
   stack/input metadata.  If a crash had status `fixed` and is seen again it
   becomes `open`, gets `regressed_at` set to the discovering run and loses
   `fixed_at`.  Within one run, artifacts that normalize to the same signature
   are merged into one record before being written.
5. Pass/fail bookkeeping for CI lives in `ci.py`: a passing regression run
   marks all open crashes of that target `fixed` with `fixed_at = run_id`; a
   failing run reopens only crashes it actually reproduces.

## Consequences

- The same bug found by different workers or different inputs collapses into
  one crash id and one `crash-<id>/` directory.
- Crash ids remain stable when code above the crashing frame moves, but change
  if the crashing frame (line/function) changes; that is an accepted trade-off
  that avoids requiring a full symbolication database.
- Reports and CI can diff crash ids across runs without storing per-run state
  in git.
