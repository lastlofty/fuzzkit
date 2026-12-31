"""Run orchestration: parallel workers, corpus merging, artifacts, triage."""

from __future__ import annotations

import copy
import hashlib
import secrets
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from fuzzkit import __version__
from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace, ensure_component
from fuzzkit.runner.factory import create_backend
from fuzzkit.runner.stream import (
    Backend,
    ExecResult,
    OutputBuffer,
    WorkerLogParser,
    WorkerSpec,
)
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord
from fuzzkit.triage.normalize import NormalizedCrash, is_reproduced, normalize_output
from fuzzkit.triage.triage import (
    RawCrash,
    is_artifact_name,
    kind_hint_from_name,
    triage_raw_crashes,
)
from fuzzkit.util import (
    human_duration,
    prepare_writable_dir,
    random_token,
    sha256_hex,
    utcnow,
    write_json,
)

Log = Callable[[str], None]

MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_CORPUS_FILE_BYTES = 4 * 1024 * 1024
MAX_OUT_FILES_PER_ATTEMPT = 256
SEED_MODULUS = 2**31 - 2  # libFuzzer treats -seed=0 as "pick a random seed"


def _normalize_seed(value: int) -> int:
    """Map any integer seed into the strictly positive libFuzzer range."""
    return (int(value) - 1) % SEED_MODULUS + 1


def _derive_seed(seed: int, offset: int = 0) -> int:
    return (seed - 1 + offset) % SEED_MODULUS + 1


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"{stamp}-{random_token(4)}"


@dataclass
class RunOutcome:
    run_id: str
    run_dir: Path
    meta: dict
    stats: dict
    crashes: list[CrashRecord] = field(default_factory=list)
    unreproduced: list[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Corpus helpers
# ---------------------------------------------------------------------------


def _content_name(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def _iter_corpus_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        p
        for p in directory.iterdir()
        if p.is_file() and not p.is_symlink() and not p.name.startswith(".")
    )


def _remove_out_entry(path: Path) -> None:
    """Remove a stray artifact-directory entry without following symlinks."""
    try:
        if path.is_symlink() or not path.is_dir():
            path.unlink()
        else:
            shutil.rmtree(path)
    except OSError:
        pass


def _copy_corpus(source: Path, destination: Path) -> int:
    """Copy corpus files by content hash; return number of new entries."""
    added = 0
    for path in _iter_corpus_files(source):
        try:
            if path.stat().st_size > MAX_CORPUS_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > MAX_CORPUS_FILE_BYTES:
            continue
        name = _content_name(data)
        target = destination / name
        if not target.exists():
            prepare_writable_dir(destination)
            target.write_bytes(data)
            added += 1
    return added


def _seed_corpus_from_files(destination: Path, files: list[Path], log: Log) -> int:
    added = 0
    prepare_writable_dir(destination)
    for path in files:
        if not path.is_file():
            log(f"  ! seed file not found: {path}")
            continue
        try:
            if path.stat().st_size > MAX_CORPUS_FILE_BYTES:
                log(f"  ! seed file is too large (skipped): {path}")
                continue
            data = path.read_bytes()
        except OSError as exc:
            log(f"  ! cannot read seed {path}: {exc}")
            continue
        if len(data) > MAX_CORPUS_FILE_BYTES:
            continue
        target = destination / _content_name(data)
        if not target.exists():
            target.write_bytes(data)
            added += 1
    return added


def _prepare_worker_corpus(
    corpus_dir: Path, accumulated: Path, seed_files: list[Path], log: Log
) -> None:
    if corpus_dir.exists():
        shutil.rmtree(corpus_dir)
    prepare_writable_dir(corpus_dir)
    if accumulated.is_dir():
        _copy_corpus(accumulated, corpus_dir)
    # Always merge configured seeds as well: seeds added after the persistent
    # corpus was created must still seed new worker corpora.
    if seed_files:
        _seed_corpus_from_files(corpus_dir, seed_files, log)


# ---------------------------------------------------------------------------
# Worker execution
# ---------------------------------------------------------------------------


MAX_WORKER_ATTEMPTS = 16


def _run_worker(
    backend: Backend,
    spec: WorkerSpec,
    run_dir: Path,
    deadline: float,
) -> tuple[dict, list[RawCrash]]:
    """Fuzz one worker until *deadline*, restarting it after crashes.

    libFuzzer's process exits as soon as it finds a crash, which would leave
    most of the time budget unused.  The worker is therefore restarted with
    the remaining time; artifacts are archived after every attempt.
    """
    parser = WorkerLogParser()
    lines = OutputBuffer()
    raw_crashes: list[RawCrash] = []
    started = time.monotonic()
    archive_dir = run_dir / "raw" / spec.target.name
    archive_dir.mkdir(parents=True, exist_ok=True)
    spec.out_dir.mkdir(parents=True, exist_ok=True)
    error: str | None = None
    attempts = 0
    stale_attempts = 0
    seen_artifact_hashes: set[str] = set()
    exit_code = -1
    timed_out = False
    last_seed = spec.seed

    def on_line(line: str) -> None:
        clipped = lines.append(line)
        parser.feed(clipped, time.monotonic() - started)

    while attempts < MAX_WORKER_ATTEMPTS:
        remaining = deadline - time.monotonic()
        # Always allow the first attempt: thread startup can shave off a few
        # milliseconds and a 1-second target budget is legitimate.
        if attempts > 0 and remaining < 1.0:
            break
        attempt_spec = replace(
            spec,
            seconds=max(1, int(remaining)),
            seed=_derive_seed(spec.seed, attempts * 7919),
        )
        last_seed = attempt_spec.seed
        parser.start_attempt()
        try:
            result = backend.fuzz(attempt_spec, on_line)
        except Exception as exc:
            parser.finish_attempt()
            error = str(exc)
            exit_code = -1
            break
        parser.finish_attempt()
        attempts += 1
        exit_code = result.exit_code
        timed_out = timed_out or result.timed_out

        new_artifact = False
        artifact_hashes: set[str] = set()
        try:
            entries = sorted(spec.out_dir.iterdir())
        except OSError:
            entries = []
        # Keep crash artifacts even if non-artifact junk sorts before them:
        # remove non-artifacts first, then apply the cap to real artifacts.
        artifacts = [path for path in entries if is_artifact_name(path.name)]
        for leftover in (path for path in entries if not is_artifact_name(path.name)):
            _remove_out_entry(leftover)
        # Never leave extra files/directories behind for the next attempt:
        # they would be archived and reported as if the next attempt produced
        # them (and can otherwise grow the directory without bound).
        for leftover in artifacts[MAX_OUT_FILES_PER_ATTEMPT:]:
            _remove_out_entry(leftover)
        files = artifacts[:MAX_OUT_FILES_PER_ATTEMPT]
        for path in files:
            if not path.is_file() or path.is_symlink():
                _remove_out_entry(path)
                continue
            data: bytes | None = None
            if is_artifact_name(path.name):
                try:
                    if path.stat().st_size <= MAX_ARTIFACT_BYTES:
                        data = path.read_bytes()
                except OSError:
                    data = None
            if data is None:
                # Not a libFuzzer artifact (or too large): never report it as
                # a crash and do not archive potentially huge junk files.
                _remove_out_entry(path)
                continue
            hint = kind_hint_from_name(path.name)
            if hint != "slow":
                raw_crashes.append(
                    RawCrash(
                        target=spec.target.name,
                        kind_hint=hint,
                        data=data,
                        worker_id=spec.worker_id,
                        raw_name=path.name,
                    )
                )
                artifact_hashes.add(sha256_hex(data))
                new_artifact = True
            dest = archive_dir / f"worker-{spec.worker_id}-a{attempts}-{path.name}"
            try:
                shutil.move(str(path), str(dest))
            except OSError:
                _remove_out_entry(path)
        if result.timed_out:
            break
        if new_artifact:
            # The fuzzer exited because it found a crash; keep going with the
            # remaining time budget to look for more.  Track all hashes seen
            # so alternating duplicate crashes still stop the loop.
            if artifact_hashes <= seen_artifact_hashes:
                stale_attempts += 1
            else:
                stale_attempts = 0
            seen_artifact_hashes |= artifact_hashes
            if stale_attempts >= 2:
                break
            continue
        if result.exit_code != 0:
            tail = " | ".join(
                line for line in result.output.splitlines() if line.strip()
            )
            tail = tail[-400:]
            error = (
                f"worker exited with code {result.exit_code} without an artifact"
                + (f": {tail}" if tail else "")
            )
            break
        # exit code 0: libFuzzer used up its time budget for this attempt
        break

    duration = time.monotonic() - started
    payload = {
        "worker_id": spec.worker_id,
        "seed": last_seed,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_seconds": round(duration, 2),
        "attempts": attempts,
        "error": error,
        "artifacts": len(raw_crashes),
        "lines": lines.lines,
        **parser.as_dict(duration=duration),
    }
    return payload, raw_crashes


# ---------------------------------------------------------------------------
# fuzzkit run
# ---------------------------------------------------------------------------


def run_fuzz(
    project_dir: Path,
    *,
    time_seconds: int | None = None,
    workers: int | None = None,
    target_names: list[str] | None = None,
    seed: int | None = None,
    backend_name: str = "auto",
    minimize: bool = True,
    log: Log | None = None,
) -> RunOutcome:
    log = log or (lambda _msg: None)
    workspace = Workspace(project_dir)
    base_config = FuzzkitConfig.load(workspace.config_path)
    selected = base_config.select_targets(target_names)

    for target in selected:
        harness_path = workspace.resolve(target.harness)
        if not harness_path.is_file():
            raise FuzzkitError(
                f"Harness file for target {target.name!r} not found: {target.harness}. "
                "Run `fuzzkit init` or fix the path in fuzzkit.yaml."
            )

    if time_seconds is not None and (
        isinstance(time_seconds, bool)
        or not isinstance(time_seconds, int)
        or time_seconds <= 0
    ):
        raise FuzzkitError(f"time_seconds must be a positive integer, got {time_seconds!r}")
    if workers is not None and (
        isinstance(workers, bool) or not isinstance(workers, int) or workers < 1
    ):
        raise FuzzkitError(f"workers must be >= 1, got {workers!r}")
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise FuzzkitError(f"seed must be an integer, got {seed!r}")
    total_seconds = time_seconds if time_seconds is not None else base_config.limits.time_seconds
    worker_count = workers if workers is not None else base_config.limits.workers
    if worker_count < 1:
        raise FuzzkitError("workers must be >= 1")
    base_seed = seed
    if base_seed is None:
        base_seed = base_config.limits.seed
    if base_seed is None:
        base_seed = secrets.randbelow(2**31 - 1)

    effective = copy.deepcopy(base_config)
    effective.limits.time = f"{total_seconds}s"
    effective.limits.workers = worker_count
    effective.limits.seed = base_seed
    effective.validate()
    per_target_seconds = max(1, total_seconds // len(selected))

    run_id = new_run_id()
    run_dir = workspace.run_dir(run_id)
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "config.yaml").write_text(effective.to_yaml(), encoding="utf-8")
    work_root = workspace.fuzzkit_dir / ".work" / run_id

    started_at = utcnow()
    started_mono = time.monotonic()
    meta: dict = {
        "run_id": run_id,
        "kind": "fuzz",
        "status": "running",
        "started_at": started_at,
        "finished_at": None,
        "duration_seconds": None,
        "fuzzkit_version": __version__,
        "backend": None,
        "image": None,
        "seed": base_seed,
        "python": effective.python,
        "requested_seconds": total_seconds,
        "seconds_per_target": per_target_seconds,
        "workers": worker_count,
        "targets": [
            {
                "name": t.name,
                "entry": t.entry,
                "harness": t.harness,
                "timeout_seconds": t.timeout_seconds,
            }
            for t in selected
        ],
        "crashes": [],
        "unreproduced": [],
        "config_snapshot": "config.yaml",
    }
    write_json(run_dir / "meta.json", meta)

    backend: Backend | None = None
    stats_targets: dict[str, dict] = {}
    raw_crashes: list[RawCrash] = []
    outcome_crashes: list[CrashRecord] = []
    unreproduced: list[dict] = []
    executor: ThreadPoolExecutor | None = None
    normalized_base_seed = _normalize_seed(base_seed)

    try:
        backend = create_backend(workspace.root, effective, backend_name, log=log)
        backend.prepare(log)
        meta["backend"] = backend.name
        meta["image"] = backend.image_ref
        write_json(run_dir / "meta.json", meta)

        for target in selected:
            log(
                f"[{target.name}] fuzzing {human_duration(per_target_seconds)} "
                f"with {worker_count} worker(s), timeout {target.timeout_seconds}s"
            )
            accumulated = workspace.target_corpus_dir(target.name)
            seed_files = [workspace.resolve(s) for s in target.seeds]
            specs: list[WorkerSpec] = []
            for worker_id in range(worker_count):
                worker_dir = prepare_writable_dir(work_root / target.name / f"worker-{worker_id}")
                corpus_dir = prepare_writable_dir(worker_dir / "corpus")
                out_dir = prepare_writable_dir(worker_dir / "out")
                _prepare_worker_corpus(corpus_dir, accumulated, seed_files, log)
                specs.append(
                    WorkerSpec(
                        target=target,
                        worker_id=worker_id,
                        seconds=per_target_seconds,
                        seed=_derive_seed(normalized_base_seed, worker_id),
                        corpus_dir=corpus_dir,
                        out_dir=out_dir,
                        project_dir=workspace.root,
                        harness_path=workspace.resolve(target.harness),
                        memory_bytes=effective.limits.memory_bytes,
                        cpus=effective.limits.cpus,
                    )
                )

            executor = ThreadPoolExecutor(max_workers=worker_count)
            deadline = time.monotonic() + per_target_seconds
            futures = [
                executor.submit(_run_worker, backend, spec, run_dir, deadline)
                for spec in specs
            ]
            try:
                pairs = [future.result() for future in futures]
            except BaseException:
                # Ctrl-C (or any failure while waiting): stop the workers so
                # their blocking waits return, then join the threads before
                # the outer finally removes the work directory.
                backend.stop()
                executor.shutdown(wait=True, cancel_futures=True)
                executor = None
                raise
            executor.shutdown(wait=True)
            executor = None

            raw_dir = run_dir / "raw" / target.name
            raw_dir.mkdir(parents=True, exist_ok=True)
            worker_stats: list[dict] = []
            for spec, (res, worker_crashes) in zip(specs, pairs):
                log_path = raw_dir / f"worker-{spec.worker_id}.log"
                log_path.write_text("\n".join(res.pop("lines")) + "\n", encoding="utf-8")
                if res.get("error"):
                    log(f"  ! worker {spec.worker_id} failed: {res['error']}")
                raw_crashes.extend(worker_crashes)
                res["log"] = f"raw/{target.name}/worker-{spec.worker_id}.log"
                worker_stats.append(res)

            # Merge isolated worker corpora into the run corpus and the
            # persistent corpus used by CI.
            prepare_writable_dir(accumulated)
            run_corpus = prepare_writable_dir(run_dir / "corpus" / target.name)
            before = {p.name for p in _iter_corpus_files(accumulated)}
            new_entries = 0
            for spec in specs:
                for path in _iter_corpus_files(spec.corpus_dir):
                    try:
                        if path.stat().st_size > MAX_CORPUS_FILE_BYTES:
                            continue
                        data = path.read_bytes()
                    except OSError:
                        continue
                    if len(data) > MAX_CORPUS_FILE_BYTES:
                        continue
                    name = _content_name(data)
                    for dest in (run_corpus, accumulated):
                        dest_file = dest / name
                        if not dest_file.exists():
                            dest_file.write_bytes(data)
                    if name not in before:
                        before.add(name)
                        new_entries += 1

            files = _iter_corpus_files(run_corpus)
            total_execs = sum(int(w.get("execs", 0)) for w in worker_stats)
            stats_targets[target.name] = {
                "seconds": per_target_seconds,
                "workers": worker_stats,
                "total_execs": total_execs,
                "exec_per_sec": sum(int(w.get("exec_per_sec", 0)) for w in worker_stats),
                "max_cov": max((int(w.get("cov", 0)) for w in worker_stats), default=0),
                "max_ft": max((int(w.get("ft", 0)) for w in worker_stats), default=0),
                "corpus_entries": len(files),
                "corpus_bytes": sum(p.stat().st_size for p in files),
                "new_corpus_entries": new_entries,
                "raw_crashes": sum(1 for r in raw_crashes if r.target == target.name),
            }
            log(
                f"[{target.name}] done: {total_execs:,} execs, "
                f"cov {stats_targets[target.name]['max_cov']}, "
                f"corpus +{new_entries} (total {len(files)}), "
                f"raw crashes {stats_targets[target.name]['raw_crashes']}"
            )

            failed_workers = [w for w in worker_stats if w.get("error")]
            if failed_workers and len(failed_workers) == len(worker_stats):
                # Do not report a completely broken run as successful: raise so
                # the CLI exits non-zero and CI surfaces the real error. Worker
                # details stay in stats.json for debugging.
                raise FuzzkitError(
                    f"All workers for target {target.name!r} failed: "
                    f"{failed_workers[0]['error']}"
                )

        if raw_crashes:
            log(f"Triaging {len(raw_crashes)} raw crash artifact(s)...")
        triage = triage_raw_crashes(
            workspace=workspace,
            config=effective,
            run_id=run_id,
            run_dir=run_dir,
            raw_crashes=raw_crashes,
            backend=backend,
            log=log,
            minimize=minimize,
        )
        outcome_crashes = triage.crashes
        unreproduced = triage.unreproduced
        for crash in outcome_crashes:
            log(f"  crash-{crash.id}: {crash.summary} (target {crash.target})")
        meta["status"] = "completed"
    except KeyboardInterrupt:
        meta["status"] = "interrupted"
        meta["error"] = "Interrupted by user"
        raise
    except FuzzkitError as exc:
        meta["status"] = "failed"
        meta["error"] = str(exc)
        raise
    except Exception as exc:
        meta["status"] = "failed"
        meta["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        if executor is not None:
            if backend is not None:
                backend.stop()
            executor.shutdown(wait=True, cancel_futures=True)
            executor = None
        try:
            if backend is not None:
                backend.close()
        finally:
            shutil.rmtree(work_root, ignore_errors=True)

        meta["finished_at"] = utcnow()
        meta["duration_seconds"] = round(time.monotonic() - started_mono, 2)
        meta["crashes"] = [
            {"id": c.id, "target": c.target, "summary": c.summary, "kind": c.kind}
            for c in outcome_crashes
        ]
        meta["unreproduced"] = unreproduced
        total_execs = sum(int(t.get("total_execs", 0)) for t in stats_targets.values())
        stats = {
            "run_id": run_id,
            "generated_at": meta["finished_at"],
            "targets": stats_targets,
            "totals": {
                "execs": total_execs,
                "exec_per_sec": sum(
                    int(t.get("exec_per_sec", 0)) for t in stats_targets.values()
                ),
                "crashes_raw": len(raw_crashes),
                "crashes_unique": len(outcome_crashes),
                "corpus_entries": sum(
                    int(t.get("corpus_entries", 0)) for t in stats_targets.values()
                ),
                "new_corpus_entries": sum(
                    int(t.get("new_corpus_entries", 0)) for t in stats_targets.values()
                ),
            },
        }
        write_json(run_dir / "stats.json", stats)
        write_json(run_dir / "meta.json", meta)
        if meta["status"] in {"completed", "interrupted"}:
            workspace.set_latest_run(run_id)

    return RunOutcome(
        run_id=run_id,
        run_dir=run_dir,
        meta=meta,
        stats=stats,
        crashes=outcome_crashes,
        unreproduced=unreproduced,
    )


# ---------------------------------------------------------------------------
# fuzzkit repro
# ---------------------------------------------------------------------------


@dataclass
class ReproOutcome:
    crash_id: str
    reproduced: bool
    normalized: NormalizedCrash
    exec_result: ExecResult
    record: CrashRecord | None
    crash_dir: Path | None
    input_size: int
    backend: str
    image: str | None


def reproduce_crash(
    project_dir: Path,
    crash_id: str,
    *,
    backend_name: str = "auto",
    log: Log | None = None,
) -> ReproOutcome:
    log = log or (lambda _msg: None)
    crash_id = ensure_component(crash_id, "crash id")
    workspace = Workspace(project_dir)
    index = CrashIndex(workspace)
    if not index.crashes:
        index.rebuild_from_runs()
    record = index.get(crash_id)
    crash_dir: Path | None = None
    input_path: Path | None = None
    if record is not None:
        crash_dir = index.crash_dir(crash_id)
        input_path = index.input_path(crash_id)
    if input_path is None or not input_path.is_file():
        # Search runs directly when the index is stale/missing or the indexed
        # artifact directory has been moved/deleted.
        if crash_dir is None:
            for run_id in reversed(workspace.list_run_ids()):
                candidate = workspace.run_dir(run_id) / f"crash-{crash_id}"
                if candidate.is_dir():
                    crash_dir = candidate
                    if record is None:
                        import json

                        try:
                            data = json.loads(
                                (candidate / "meta.json").read_text(encoding="utf-8")
                            )
                            record = CrashRecord.from_dict({**data, "id": crash_id})
                        except (OSError, ValueError, KeyError, TypeError):
                            record = None
                    break
        input_candidates = [
            crash_dir / "input" if crash_dir is not None else None,
            workspace.crashes_dir / crash_id / "input",
        ]
        for input_candidate in input_candidates:
            if input_candidate is not None and input_candidate.is_file():
                input_path = input_candidate
                break
    if input_path is None or not input_path.is_file():
        raise FuzzkitError(
            f"Unknown crash id {crash_id!r}. Run `fuzzkit run` first or check `.fuzzkit/crashes/index.json`."
        )
    data = input_path.read_bytes()

    current = FuzzkitConfig.load(workspace.config_path)
    config = current
    target_name = record.target if record is not None else ""
    if record is not None and record.run_id:
        snapshot_path = workspace.run_dir(record.run_id) / "config.yaml"
        if snapshot_path.is_file():
            try:
                snapshot = FuzzkitConfig.load(snapshot_path)
                snapshot.get_target(target_name)
                config = snapshot
            except FuzzkitError:
                config = current
    if not target_name:
        raise FuzzkitError(f"Crash {crash_id!r} has no target metadata")
    target = config.get_target(target_name)
    harness_path = workspace.resolve(target.harness)
    if not harness_path.is_file():
        raise FuzzkitError(f"Harness file not found for target {target.name!r}: {target.harness}")

    backend = create_backend(workspace.root, config, backend_name, log=log)
    try:
        backend.prepare(log)
        result = backend.reproduce(target, harness_path, data, timeout_seconds=target.timeout_seconds)
    finally:
        backend.close()
    normalized = normalize_output(
        result.output,
        kind_hint=record.kind if record is not None else None,
        timed_out=result.timed_out,
        project_root=workspace.root,
        timeout_seconds=target.timeout_seconds,
        confirmed=result.exit_code < 0,
    )
    reproduced = is_reproduced(
        normalized,
        output=result.output,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
    )
    return ReproOutcome(
        crash_id=crash_id,
        reproduced=reproduced,
        normalized=normalized,
        exec_result=result,
        record=record,
        crash_dir=crash_dir,
        input_size=len(data),
        backend=backend.name,
        image=backend.image_ref,
    )
