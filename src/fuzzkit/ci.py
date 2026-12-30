"""``fuzzkit ci``: replay the saved corpus and crash inputs as a fast regression."""

from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from fuzzkit import __version__
from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.runner.factory import create_backend
from fuzzkit.runner.orchestrator import (
    MAX_ARTIFACT_BYTES,
    MAX_CORPUS_FILE_BYTES,
    MAX_OUT_FILES_PER_ATTEMPT,
    _content_name,
    _copy_corpus,
    _iter_corpus_files,
    new_run_id,
)
from fuzzkit.triage.dedupe import CrashIndex
from fuzzkit.triage.normalize import is_reproduced, normalize_output
from fuzzkit.triage.triage import (
    RawCrash,
    is_artifact_name,
    kind_hint_from_name,
    triage_raw_crashes,
)
from fuzzkit.util import human_duration, prepare_writable_dir, utcnow, write_json

Log = Callable[[str], None]


def _read_limited(path: Path | None, max_bytes: int) -> bytes | None:
    """Read a regular, non-symlink file up to *max_bytes*; otherwise ``None``."""
    if path is None or path.is_symlink() or not path.is_file():
        return None
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > max_bytes:
        return None
    return data


@dataclass
class CiTargetResult:
    target: str
    status: str  # passed | failed | skipped
    inputs: int = 0
    known_crash_ids: list[str] = field(default_factory=list)
    crash_ids: list[str] = field(default_factory=list)
    fixed_ids: list[str] = field(default_factory=list)
    regressed_ids: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    exit_code: int | None = None
    timed_out: bool = False
    message: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "status": self.status,
            "inputs": self.inputs,
            "known_crash_ids": self.known_crash_ids,
            "crash_ids": self.crash_ids,
            "fixed_ids": self.fixed_ids,
            "regressed_ids": self.regressed_ids,
            "duration_seconds": round(self.duration_seconds, 2),
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "message": self.message,
        }


@dataclass
class CiOutcome:
    passed: bool
    run_id: str
    run_dir: Path
    targets: list[CiTargetResult] = field(default_factory=list)
    crash_ids: list[str] = field(default_factory=list)
    fixed_ids: list[str] = field(default_factory=list)
    regressed_ids: list[str] = field(default_factory=list)

    @property
    def failed_targets(self) -> list[CiTargetResult]:
        return [t for t in self.targets if t.status == "failed"]


def _build_regression_corpus(
    workspace: Workspace,
    index: CrashIndex,
    target_name: str,
    seed_paths: list[Path],
    destination: Path,
    log: Log,
) -> tuple[int, list[str]]:
    prepare_writable_dir(destination)
    _copy_corpus(workspace.target_corpus_dir(target_name), destination)
    known_ids: list[str] = []
    for crash in index.for_target(target_name):
        if not crash.has_artifact:
            continue
        input_path = index.input_path(crash.id)
        data = _read_limited(input_path, MAX_ARTIFACT_BYTES)
        if data is None:
            if crash.status == "open":
                log(
                    f"  ! crash {crash.id} input is missing or too large; "
                    "it cannot be replayed"
                )
            continue
        path = destination / _content_name(data)
        if not path.exists():
            path.write_bytes(data)
        known_ids.append(crash.id)
    for seed in seed_paths:
        if seed.is_symlink() or not seed.is_file():
            continue
        data = _read_limited(seed, MAX_CORPUS_FILE_BYTES)
        if data is None:
            log(f"  ! seed file is too large or unreadable (skipped): {seed}")
            continue
        path = destination / _content_name(data)
        if not path.exists():
            path.write_bytes(data)
    inputs = len(_iter_corpus_files(destination))
    return inputs, sorted(set(known_ids))


def run_ci(
    project_dir: Path,
    *,
    target_names: list[str] | None = None,
    backend_name: str = "auto",
    log: Log | None = None,
) -> CiOutcome:
    log = log or (lambda _msg: None)
    workspace = Workspace(project_dir)
    config = FuzzkitConfig.load(workspace.config_path)
    selected = config.select_targets(target_names)
    for target in selected:
        if not workspace.resolve(target.harness).is_file():
            raise FuzzkitError(
                f"Harness file for target {target.name!r} not found: {target.harness}."
            )

    index = CrashIndex(workspace)
    if not index.crashes:
        index.rebuild_from_runs()

    run_id = new_run_id()
    run_dir = workspace.run_dir(run_id)
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "config.yaml").write_text(config.to_yaml(), encoding="utf-8")
    work_root = workspace.fuzzkit_dir / ".work" / run_id
    started_at = utcnow()
    started_mono = time.monotonic()

    meta: dict = {
        "run_id": run_id,
        "kind": "ci",
        "status": "running",
        "started_at": started_at,
        "finished_at": None,
        "duration_seconds": None,
        "fuzzkit_version": __version__,
        "backend": None,
        "image": None,
        "targets": [
            {"name": t.name, "entry": t.entry, "harness": t.harness}
            for t in selected
        ],
        "crashes": [],
        "fixed": [],
        "regressed": [],
        "config_snapshot": "config.yaml",
    }
    write_json(run_dir / "meta.json", meta)

    backend = create_backend(workspace.root, config, backend_name, log=log)
    results: list[CiTargetResult] = []
    all_crash_ids: list[str] = []
    all_fixed_ids: list[str] = []
    all_regressed_ids: list[str] = []

    try:
        backend.prepare(log)
        meta["backend"] = backend.name
        meta["image"] = backend.image_ref

        for target in selected:
            target_started = time.monotonic()
            harness_path = workspace.resolve(target.harness)
            corpus_dir = work_root / "regress" / target.name / "corpus"
            artifacts_dir = prepare_writable_dir(work_root / "regress" / target.name / "out")
            seed_paths = [workspace.resolve(s) for s in target.seeds]
            inputs, known_ids = _build_regression_corpus(
                workspace, index, target.name, seed_paths, corpus_dir, log
            )
            result = CiTargetResult(
                target=target.name, status="skipped", inputs=inputs, known_crash_ids=known_ids
            )
            if inputs == 0:
                result.message = "no saved corpus or crash inputs yet"
                results.append(result)
                log(f"[{target.name}] skipped (nothing to replay)")
                continue

            log(f"[{target.name}] replaying {inputs} input(s) from the saved corpus...")
            pre_status = {c.id: c.status for c in index.all()}
            max_seconds = int(max(60, min(900, 30 + inputs * 0.2 + target.timeout_seconds)))
            exec_result = backend.regress(
                target,
                harness_path,
                corpus_dir,
                timeout_seconds=target.timeout_seconds,
                max_seconds=max_seconds,
                artifacts_dir=artifacts_dir,
            )
            result.exit_code = exec_result.exit_code
            result.timed_out = exec_result.timed_out
            result.duration_seconds = time.monotonic() - target_started

            if exec_result.exit_code == 0 and not exec_result.timed_out:
                result.status = "passed"
                replayed = set(result.known_crash_ids)
                unreplayed = [
                    c.id
                    for c in index.for_target(target.name)
                    if c.status == "open" and c.id not in replayed
                ]
                if unreplayed:
                    log(
                        f"[{target.name}] warning: {len(unreplayed)} open crash(es) "
                        f"were not replayed (missing input): {', '.join(unreplayed)}"
                    )
                # Only crashes whose input was actually replayed may be marked
                # fixed; crashes with a missing artifact stay open.
                fixed = index.mark_fixed(target.name, run_id, only=replayed)
                result.fixed_ids = [c.id for c in fixed]
                all_fixed_ids.extend(result.fixed_ids)
                results.append(result)
                log(
                    f"[{target.name}] passed in {human_duration(result.duration_seconds)}"
                    + (f" ({len(result.fixed_ids)} crash(es) now fixed)" if result.fixed_ids else "")
                )
                continue

            # Regression: collect artifacts emitted by libFuzzer
            raw_crashes: list[RawCrash] = []
            try:
                artifact_paths = sorted(artifacts_dir.iterdir())[:MAX_OUT_FILES_PER_ATTEMPT]
            except OSError:
                artifact_paths = []
            for path in artifact_paths:
                if not is_artifact_name(path.name):
                    continue
                hint = kind_hint_from_name(path.name)
                if hint == "slow":
                    continue
                data = _read_limited(path, MAX_ARTIFACT_BYTES)
                if data is None:
                    continue
                raw_crashes.append(
                    RawCrash(
                        target=target.name,
                        kind_hint=hint,
                        data=data,
                        worker_id=0,
                        raw_name=path.name,
                    )
                )

            if not raw_crashes:
                # Fallback: replay known crash inputs one-by-one to find the culprit
                for crash in index.for_target(target.name):
                    if not crash.has_artifact:
                        continue
                    input_path = index.input_path(crash.id)
                    data = _read_limited(input_path, MAX_ARTIFACT_BYTES)
                    if data is None:
                        continue
                    single = backend.reproduce(
                        target, harness_path, data, timeout_seconds=target.timeout_seconds
                    )
                    single_norm = normalize_output(
                        single.output,
                        kind_hint=crash.kind,
                        timed_out=single.timed_out,
                        project_root=workspace.root,
                        timeout_seconds=target.timeout_seconds,
                        confirmed=single.exit_code < 0,
                    )
                    if not is_reproduced(
                        single_norm,
                        output=single.output,
                        exit_code=single.exit_code,
                        timed_out=single.timed_out,
                    ):
                        continue
                    raw_crashes.append(
                        RawCrash(
                            target=target.name,
                            kind_hint="crash",
                            data=data,
                            worker_id=0,
                            raw_name=f"repro-{crash.id}",
                        )
                    )

            crash_ids: list[str] = []
            if raw_crashes:
                triage = triage_raw_crashes(
                    workspace=workspace,
                    config=config,
                    run_id=run_id,
                    run_dir=run_dir,
                    raw_crashes=raw_crashes,
                    backend=backend,
                    log=log,
                    index=index,
                    minimize=False,
                )
                for crash in triage.crashes:
                    crash_ids.append(crash.id)
                    if pre_status.get(crash.id) == "fixed":
                        result.regressed_ids.append(crash.id)
                index.save()

            result.status = "failed"
            result.crash_ids = sorted(set(crash_ids))
            if not result.crash_ids:
                tail = "\n".join(exec_result.output.splitlines()[-5:])
                result.message = (
                    f"regression run failed (exit {exec_result.exit_code}"
                    f"{', timed out' if exec_result.timed_out else ''}): {tail}"
                )
            result.duration_seconds = time.monotonic() - target_started
            all_crash_ids.extend(result.crash_ids)
            all_regressed_ids.extend(result.regressed_ids)
            results.append(result)
            log(
                f"[{target.name}] FAILED: "
                + (
                    "crash " + ", ".join(result.crash_ids)
                    if result.crash_ids
                    else result.message
                )
            )

        passed = all(t.status in {"passed", "skipped"} for t in results)
        meta["status"] = "passed" if passed else "failed"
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
        try:
            backend.close()
        finally:
            shutil.rmtree(work_root, ignore_errors=True)
        meta["finished_at"] = utcnow()
        meta["duration_seconds"] = round(time.monotonic() - started_mono, 2)
        meta["crashes"] = [
            {"id": cid} for cid in sorted(set(all_crash_ids))
        ]
        meta["fixed"] = sorted(set(all_fixed_ids))
        meta["regressed"] = sorted(set(all_regressed_ids))
        meta["result_targets"] = [r.to_dict() for r in results]
        stats = {
            "run_id": run_id,
            "generated_at": meta["finished_at"],
            "kind": "ci",
            "targets": {r.target: r.to_dict() for r in results},
            "totals": {
                "inputs": sum(r.inputs for r in results),
                "crashes": len(set(all_crash_ids)),
                "fixed": len(set(all_fixed_ids)),
                "regressed": len(set(all_regressed_ids)),
            },
        }
        write_json(run_dir / "stats.json", stats)
        write_json(run_dir / "meta.json", meta)
        index.save()
        if meta["status"] in {"passed", "failed"}:
            workspace.set_latest_run(run_id)

    return CiOutcome(
        passed=all(t.status in {"passed", "skipped"} for t in results),
        run_id=run_id,
        run_dir=run_dir,
        targets=results,
        crash_ids=sorted(set(all_crash_ids)),
        fixed_ids=sorted(set(all_fixed_ids)),
        regressed_ids=sorted(set(all_regressed_ids)),
    )
