"""Turn raw artifacts from workers into verified, deduplicated crash records."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from fuzzkit.config import FuzzkitConfig
from fuzzkit.paths import Workspace
from fuzzkit.runner.stream import Backend
from fuzzkit.triage.dedupe import CrashIndex, CrashRecord, crash_id_for
from fuzzkit.triage.minimize import DEFAULT_MAX_ATTEMPTS, DEFAULT_MAX_SECONDS, minimize_input
from fuzzkit.triage.normalize import NormalizedCrash, normalize_output
from fuzzkit.util import sha256_hex, utcnow, write_json

ARTIFACT_KINDS = {
    "crash-": "crash",
    "timeout-": "timeout",
    "oom-": "oom",
    "leak-": "leak",
    "slow-unit-": "slow",
}


def kind_hint_from_name(filename: str) -> str:
    for prefix, kind in ARTIFACT_KINDS.items():
        if filename.startswith(prefix):
            return kind
    return "crash"


@dataclass
class RawCrash:
    target: str
    kind_hint: str
    data: bytes
    worker_id: int
    raw_name: str


@dataclass
class TriageOutcome:
    crashes: list[CrashRecord] = field(default_factory=list)
    unreproduced: list[dict] = field(default_factory=list)


def reproduce_raw(
    *,
    workspace: Workspace,
    config: FuzzkitConfig,
    backend: Backend,
    target_name: str,
    data: bytes,
    kind_hint: str,
    timeout_seconds: int | None = None,
) -> tuple[NormalizedCrash, bool, dict]:
    """Run *data* once and return ``(normalized, reproduced, repro_meta)``."""
    target = config.get_target(target_name)
    harness_path = workspace.resolve(target.harness)
    timeout = timeout_seconds or target.timeout_seconds
    result = backend.reproduce(target, harness_path, data, timeout_seconds=timeout)
    normalized = normalize_output(
        result.output,
        kind_hint=kind_hint,
        timed_out=result.timed_out,
        project_root=workspace.root,
        timeout_seconds=timeout,
    )
    reproduced = bool(
        result.exit_code != 0
        or result.timed_out
        or normalized.kind in {"timeout", "oom", "leak"}
    )
    if kind_hint == "timeout" and normalized.kind != "timeout" and not reproduced:
        reproduced = False
    meta = {
        "backend": backend.name,
        "image": backend.image_ref,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "duration_seconds": round(result.duration, 3),
        "output_tail": "\n".join(result.output.splitlines()[-25:]),
    }
    return normalized, reproduced, meta


def triage_raw_crashes(
    *,
    workspace: Workspace,
    config: FuzzkitConfig,
    run_id: str,
    run_dir: Path,
    raw_crashes: list[RawCrash],
    backend: Backend,
    log: Callable[[str], None] | None = None,
    index: CrashIndex | None = None,
    minimize: bool = True,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
) -> TriageOutcome:
    log = log or (lambda _msg: None)
    index = index or CrashIndex(workspace)
    outcome = TriageOutcome()
    now = utcnow()

    # Collapse identical artifacts before spending reproductions on them.
    grouped: dict[tuple[str, str, str], RawCrash] = {}
    workers_by_key: dict[tuple[str, str, str], list[int]] = {}
    for raw in raw_crashes:
        key = (raw.target, raw.kind_hint, sha256_hex(raw.data))
        if key not in grouped:
            grouped[key] = raw
            workers_by_key[key] = []
        if raw.worker_id not in workers_by_key[key]:
            workers_by_key[key].append(raw.worker_id)

    staged: dict[str, tuple[CrashRecord, bytes]] = {}

    # Try the smallest artifacts first: they are cheapest to reproduce and to
    # minimize, and often already belong to a crash discovered from another
    # artifact of the same run.
    ordered = sorted(
        grouped.items(),
        key=lambda item: (
            item[1].target,
            item[1].kind_hint,
            len(item[1].data),
            sha256_hex(item[1].data),
        ),
    )

    for key, raw in ordered:
        worker_ids = sorted(workers_by_key[key])
        label = f"{raw.target}/{raw.raw_name}"
        try:
            normalized, reproduced, repro_meta = reproduce_raw(
                workspace=workspace,
                config=config,
                backend=backend,
                target_name=raw.target,
                data=raw.data,
                kind_hint=raw.kind_hint,
            )
        except Exception as exc:  # noqa: BLE001 - keep triaging other artifacts
            log(f"  ! could not reproduce {label}: {exc}")
            outcome.unreproduced.append(
                {
                    "target": raw.target,
                    "raw_name": raw.raw_name,
                    "sha256": sha256_hex(raw.data),
                    "reason": f"reproduce failed: {exc}",
                }
            )
            continue

        if not reproduced:
            log(f"  ! not reproducible: {label} ({normalized.summary or 'no crash'})")
            outcome.unreproduced.append(
                {
                    "target": raw.target,
                    "raw_name": raw.raw_name,
                    "sha256": sha256_hex(raw.data),
                    "size": len(raw.data),
                    "reason": normalized.summary or "exit code 0",
                    "output_tail": repro_meta.get("output_tail", ""),
                }
            )
            continue

        crash_id = crash_id_for(raw.target, normalized.signature)
        if crash_id in staged:
            # Same crash, different input: merge workers, skip minimization.
            previous, previous_data = staged[crash_id]
            previous.worker_ids = sorted(set(previous.worker_ids) | set(worker_ids))
            if len(raw.data) < len(previous_data):
                previous.input_sha256 = sha256_hex(raw.data)
                previous.input_size = len(raw.data)
                previous.minimized = False
                previous.original_input_size = len(raw.data)
                staged[crash_id] = (previous, raw.data)
            continue

        stored_data = raw.data
        minimized = False
        attempts = 0
        minimized_meta = repro_meta
        if (
            minimize
            and normalized.kind not in {"timeout", "oom", "leak"}
            and len(raw.data) > 1
        ):
            target = config.get_target(raw.target)
            harness_path = workspace.resolve(target.harness)

            def _check(candidate: bytes) -> NormalizedCrash | None:
                res = backend.reproduce(
                    target, harness_path, candidate, timeout_seconds=target.timeout_seconds
                )
                if res.timed_out:
                    return None
                norm = normalize_output(
                    res.output,
                    kind_hint=raw.kind_hint,
                    timed_out=res.timed_out,
                    project_root=workspace.root,
                    timeout_seconds=target.timeout_seconds,
                )
                if res.exit_code == 0 and norm.kind not in {"timeout", "oom", "leak"}:
                    return None
                return norm

            result = minimize_input(
                raw.data,
                _check,
                original_signature=normalized.signature,
                max_attempts=max_attempts,
                max_seconds=max_seconds,
            )
            attempts = result.attempts
            if result.confirmed and result.minimized:
                stored_data = result.data
                minimized = True

        target_cfg = config.get_target(raw.target)
        record = CrashRecord(
            id=crash_id,
            target=raw.target,
            kind=normalized.kind,
            signature=normalized.signature,
            exception_type=normalized.exception_type,
            message=normalized.message,
            summary=normalized.summary,
            input_sha256=sha256_hex(stored_data),
            input_size=len(stored_data),
            original_input_size=len(raw.data),
            minimized=minimized,
            minimization_attempts=attempts,
            worker_ids=worker_ids,
            frames=[f.to_dict() for f in normalized.frames],
            stack=normalized.stack,
            first_seen=now,
            last_seen=now,
            status="open",
            runs=[run_id],
            run_id=run_id,
            entry=target_cfg.entry,
            harness=target_cfg.harness,
            backend=backend.name,
            image=backend.image_ref,
            repro={
                **minimized_meta,
                "reproduced_at": now,
                "minimized": minimized,
            },
        )
        if crash_id in staged:
            previous, previous_data = staged[crash_id]
            previous.worker_ids = sorted(set(previous.worker_ids) | set(record.worker_ids))
            if len(stored_data) < len(previous_data):
                previous.input_sha256 = record.input_sha256
                previous.input_size = record.input_size
                previous.minimized = record.minimized
                staged[crash_id] = (previous, stored_data)
            continue
        staged[crash_id] = (record, stored_data)

    for crash_id, (record, stored_data) in sorted(staged.items()):
        existing = index.get(crash_id)
        if existing is not None and existing.status == "fixed":
            record.regressed_at = run_id
        stored = index.upsert(record, seen_at=now)
        crash_dir = run_dir / f"crash-{crash_id}"
        crash_dir.mkdir(parents=True, exist_ok=True)
        (crash_dir / "input").write_bytes(stored_data)
        # Keep the record's own id/paths consistent with the stored input
        stored.input_sha256 = sha256_hex(stored_data)
        stored.input_size = len(stored_data)
        meta = stored.to_dict()
        meta["run_id"] = run_id
        meta["first_seen"] = stored.first_seen
        meta["last_seen"] = stored.last_seen
        write_json(crash_dir / "meta.json", meta)
        # Merge helper flags for this run
        record.regressed_at = stored.regressed_at
        if existing is not None and existing.status == "fixed":
            record.status = "open"
        outcome.crashes.append(stored)

    index.save()
    outcome.crashes.sort(key=lambda c: (c.first_seen, c.id))
    return outcome
