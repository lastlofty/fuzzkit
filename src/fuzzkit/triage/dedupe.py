"""Stable crash identifiers and the on-disk crash index."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzkit.paths import Workspace
from fuzzkit.util import read_json, utcnow, write_json


def crash_id_for(target: str, signature: str) -> str:
    """Deterministic 8-hex crash id from target + normalized signature."""
    from fuzzkit.util import short_hash

    return short_hash(f"{target}\x00{signature}", 8)


@dataclass
class CrashRecord:
    id: str
    target: str
    kind: str
    signature: str
    exception_type: str
    message: str
    input_sha256: str
    input_size: int
    run_id: str
    minimized: bool = False
    original_input_size: int | None = None
    minimization_attempts: int = 0
    worker_ids: list[int] = field(default_factory=list)
    frames: list[dict] = field(default_factory=list)
    stack: str = ""
    summary: str = ""
    first_seen: str = ""
    last_seen: str = ""
    status: str = "open"  # open | fixed
    runs: list[str] = field(default_factory=list)
    fixed_at: str | None = None
    regressed_at: str | None = None
    repro: dict[str, Any] = field(default_factory=dict)
    entry: str = ""
    harness: str = ""
    backend: str = ""
    image: str | None = None
    has_artifact: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "kind": self.kind,
            "signature": self.signature,
            "exception_type": self.exception_type,
            "message": self.message,
            "summary": self.summary,
            "input": "input",
            "input_sha256": self.input_sha256,
            "input_size": self.input_size,
            "original_input_size": self.original_input_size
            if self.original_input_size is not None
            else self.input_size,
            "minimized": self.minimized,
            "minimization_attempts": self.minimization_attempts,
            "worker_ids": sorted(set(self.worker_ids)),
            "frames": self.frames,
            "stack": self.stack,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "status": self.status,
            "runs": list(self.runs),
            "fixed_at": self.fixed_at,
            "regressed_at": self.regressed_at,
            "repro": self.repro,
            "entry": self.entry,
            "harness": self.harness,
            "backend": self.backend,
            "image": self.image,
            "has_artifact": self.has_artifact,
            "command": f"fuzzkit repro {self.id}",
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CrashRecord":
        return cls(
            id=data["id"],
            target=data["target"],
            kind=data.get("kind", "unknown"),
            signature=data.get("signature", ""),
            exception_type=data.get("exception_type", ""),
            message=data.get("message", ""),
            input_sha256=data.get("input_sha256", ""),
            input_size=int(data.get("input_size", 0)),
            run_id=data.get("run_id", (data.get("runs") or [""])[-1]),
            minimized=bool(data.get("minimized", False)),
            original_input_size=data.get("original_input_size"),
            minimization_attempts=int(data.get("minimization_attempts", 0)),
            worker_ids=list(data.get("worker_ids", [])),
            frames=list(data.get("frames", [])),
            stack=data.get("stack", ""),
            summary=data.get("summary", ""),
            first_seen=data.get("first_seen", ""),
            last_seen=data.get("last_seen", ""),
            status=data.get("status", "open"),
            runs=list(data.get("runs", [])),
            fixed_at=data.get("fixed_at"),
            regressed_at=data.get("regressed_at"),
            repro=dict(data.get("repro", {})),
            entry=data.get("entry", ""),
            harness=data.get("harness", ""),
            backend=data.get("backend", ""),
            image=data.get("image"),
            has_artifact=bool(data.get("has_artifact", True)),
        )


class CrashIndex:
    """``.fuzzkit/crashes/index.json`` — global registry across runs."""

    VERSION = 1

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self.path = workspace.index_path
        self.crashes: dict[str, CrashRecord] = {}
        self._load()

    def _load(self) -> None:
        data = read_json(self.path, default=None)
        if not data:
            return
        for cid, record in (data.get("crashes") or {}).items():
            try:
                self.crashes[cid] = CrashRecord.from_dict(record)
            except (KeyError, TypeError, ValueError):
                continue

    def save(self) -> None:
        payload = {
            "version": self.VERSION,
            "updated_at": utcnow(),
            "crashes": {cid: c.to_dict() for cid, c in sorted(self.crashes.items())},
        }
        write_json(self.path, payload)

    def get(self, crash_id: str) -> CrashRecord | None:
        return self.crashes.get(crash_id)

    def all(self) -> list[CrashRecord]:
        return sorted(
            self.crashes.values(),
            key=lambda c: (c.first_seen, c.id),
        )

    def for_target(self, target: str) -> list[CrashRecord]:
        return [c for c in self.all() if c.target == target]

    def planned_id(self, target: str, signature: str) -> str:
        return crash_id_for(target, signature)

    def upsert(self, record: CrashRecord, *, seen_at: str | None = None) -> CrashRecord:
        """Insert or merge *record* into the index and return the stored record."""
        now = seen_at or utcnow()
        existing = self.crashes.get(record.id)
        if existing is None:
            record.first_seen = record.first_seen or now
            record.last_seen = now
            if record.run_id and record.run_id not in record.runs:
                record.runs.append(record.run_id)
            self.crashes[record.id] = record
            return record
        # merge: keep the original first_seen, update location/repro data
        existing.last_seen = now
        existing.kind = record.kind
        existing.signature = record.signature
        existing.exception_type = record.exception_type
        existing.message = record.message
        existing.stack = record.stack
        existing.frames = record.frames
        existing.summary = record.summary
        existing.repro = record.repro
        existing.backend = record.backend
        existing.image = record.image
        existing.harness = record.harness
        existing.input_sha256 = record.input_sha256
        existing.input_size = record.input_size
        existing.original_input_size = record.original_input_size
        existing.minimized = record.minimized
        existing.minimization_attempts = record.minimization_attempts
        existing.worker_ids = sorted(set(existing.worker_ids) | set(record.worker_ids))
        if record.run_id:
            existing.run_id = record.run_id
            if record.run_id not in existing.runs:
                existing.runs.append(record.run_id)
        if existing.status == "fixed":
            existing.status = "open"
            existing.regressed_at = record.run_id or now
            existing.fixed_at = None
        existing.has_artifact = existing.has_artifact or record.has_artifact
        return existing

    def mark_fixed(self, target: str, run_id: str) -> list[CrashRecord]:
        """Mark open crashes of *target* as fixed by a passing regression run."""
        fixed: list[CrashRecord] = []
        for crash in self.crashes.values():
            if crash.target == target and crash.status == "open":
                crash.status = "fixed"
                crash.fixed_at = run_id
                fixed.append(crash)
        return fixed

    def rebuild_from_runs(self) -> None:
        """Reconstruct the index from ``runs/*/crash-*/meta.json`` (latest wins)."""
        for run_id in self.workspace.list_run_ids():
            run_dir = self.workspace.run_dir(run_id)
            for meta_path in sorted(run_dir.glob("crash-*/meta.json")):
                try:
                    data = read_json(meta_path)
                except (OSError, ValueError):
                    continue
                if not isinstance(data, dict) or "id" not in data:
                    continue
                try:
                    record = CrashRecord.from_dict(data)
                except (KeyError, TypeError, ValueError):
                    continue
                if not record.runs:
                    record.runs = [run_id]
                existing = self.crashes.get(record.id)
                if existing is None:
                    self.crashes[record.id] = record
                else:
                    # later runs overwrite artifact details, first_seen stays earliest
                    first = min(existing.first_seen or record.first_seen, record.first_seen or existing.first_seen)
                    merged_runs = sorted(set(existing.runs) | set(record.runs))
                    self.crashes[record.id] = record
                    record.first_seen = first
                    record.runs = merged_runs
        self.save()

    def crash_dir(self, crash_id: str, run_id: str | None = None) -> Path | None:
        record = self.crashes.get(crash_id)
        run = run_id or (record.run_id if record else None)
        if not run:
            return None
        candidate = self.workspace.run_dir(run) / f"crash-{crash_id}"
        if candidate.exists():
            return candidate
        # search all runs as a fallback
        for rid in reversed(self.workspace.list_run_ids()):
            path = self.workspace.run_dir(rid) / f"crash-{crash_id}"
            if path.exists():
                return path
        return None
