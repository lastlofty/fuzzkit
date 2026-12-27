# ADR 0005: Worker restart loop and pluggable backends

- Status: accepted
- Date: 2026-12-27

## Context

libFuzzer stops as soon as it finds the first crash.  A single `fuzz` process
per worker therefore finds at most one bug unless it is restarted, which would
make the acceptance criterion "find all three seeded bugs in one run" depend on
luck.  At the same time the orchestrator must work with the Docker sandbox in
production and with a local Python process (or an in-memory fake in tests).

## Decision

1. Define a small backend interface in `runner/stream.py`: `prepare`, `close`,
   `fuzz(WorkerSpec, on_line)`, `reproduce(...)`, `regress(...)`, plus a
   `name` and `image_ref`.  `runner/factory.py` selects `docker`, `local` or
   `auto` (Docker when the daemon is reachable, otherwise local).
2. The orchestrator (`runner/orchestrator.py`) runs `--workers N` worker
   threads per target.  Each worker gets an independent corpus copy and
   output directory under `.fuzzkit/.work/<run-id>/<target>/worker-<i>/`;
   worker `i` starts with `seed + i`, and target wall time is
   `max(1, total_seconds // number_of_targets)`.
3. **Restart loop** (`_run_worker`): when an attempt exits non-zero or produces
   artifacts before the deadline, the worker archives the attempt's artifact
   files as `worker-<id>-a<attempt>-<name>` in the run's raw log directory and
   starts a fresh fuzz attempt for the remaining time (at least 1s) with a
   shifted seed (`seed + attempt * 7919`).  Up to 16 attempts are made.  If an
   attempt produces the exact same artifact content hash twice in a row the
   worker stops to avoid an endless crash/restart loop on a tiny deterministic
   input.  Exit codes without any artifact are recorded as worker errors (log
   tail included) instead of aborting the whole run.
4. **Streaming**: `WorkerLogParser` parses libFuzzer progress lines for execs,
   coverage edges, features, corpus size and exec/s; coverage/feature/corpus
   values are kept monotonic across restarted attempts.  When libFuzzer
   reports `exec/s: 0`, exec/s is derived from total execs over attempt
   duration.  Per-worker raw logs and a merged timeline feed `stats.json` and
   the HTML/Markdown charts.
5. **Corpus merging**: after all workers finish, corpus entries are copied by
   content hash (SHA-1) into `.fuzzkit/corpus/<target>/` and the run's
   `corpus/<target>/` snapshot, so duplicate seeds/inputs collapse and the next
   run starts from the accumulated corpus.  Cancellation (`KeyboardInterrupt`)
   stops running containers and finalizes the run with `status: interrupted`.
6. Tests inject `FakeBackend` by monkeypatching
   `orchestrator.create_backend` / `ci.create_backend`; real Docker behaviour is
   covered separately by `tests/test_integration.py` (`-m docker`).

## Consequences

- One fuzzing run reliably finds multiple bugs even though each libFuzzer
  process stops at its first crash.
- Restarts spend the remaining wall-clock budget and add container startup
  overhead; seeding each restart with the shared corpus avoids re-exploring
  from scratch.
- Adding another execution backend requires only implementing the small
  `Backend` interface.
