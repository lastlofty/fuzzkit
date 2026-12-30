"""Workspace layout for a fuzzkit-enabled project."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fuzzkit.errors import FuzzkitError


def _is_safe_component(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value not in {".", ".."}
        and not any(ch in value for ch in ("/", "\\", "\x00", ":"))
    )


def ensure_component(value: str, label: str) -> str:
    """Validate a single path component such as run id, target or crash id."""
    if not _is_safe_component(value):
        raise FuzzkitError(f"Unsafe {label}: {value!r} (path separators are not allowed)")
    return value


@dataclass(frozen=True)
class Workspace:
    """Paths inside a project that fuzzkit manages.

    Committed files live in ``fuzzkit.yaml``, ``.fuzzkit/targets`` and
    ``.fuzzkit/seeds``.  Runs, corpora, the crash index and build scratch are
    local state and are git-ignored by the ``.fuzzkit/.gitignore`` that
    ``fuzzkit init`` writes.
    """

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", Path(self.root).resolve())

    @property
    def fuzzkit_dir(self) -> Path:
        return self.root / ".fuzzkit"

    @property
    def config_path(self) -> Path:
        return self.root / "fuzzkit.yaml"

    @property
    def targets_dir(self) -> Path:
        return self.fuzzkit_dir / "targets"

    @property
    def seeds_dir(self) -> Path:
        return self.fuzzkit_dir / "seeds"

    @property
    def runs_dir(self) -> Path:
        return self.fuzzkit_dir / "runs"

    @property
    def corpus_dir(self) -> Path:
        return self.fuzzkit_dir / "corpus"

    @property
    def crashes_dir(self) -> Path:
        return self.fuzzkit_dir / "crashes"

    @property
    def index_path(self) -> Path:
        return self.crashes_dir / "index.json"

    @property
    def latest_run_file(self) -> Path:
        return self.fuzzkit_dir / "latest_run"

    @property
    def build_dir(self) -> Path:
        return self.fuzzkit_dir / ".build"

    def target_corpus_dir(self, target: str) -> Path:
        return self.corpus_dir / ensure_component(target, "target name")

    def target_seeds_dir(self, target: str) -> Path:
        return self.seeds_dir / ensure_component(target, "target name")

    def run_dir(self, run_id: str) -> Path:
        return self.runs_dir / ensure_component(run_id, "run id")

    def resolve(self, path: str | Path) -> Path:
        p = Path(path)
        return p if p.is_absolute() else (self.root / p)

    def relative(self, path: str | Path) -> str:
        """Path relative to the project root, POSIX style when possible."""
        p = Path(path)
        try:
            return p.resolve().relative_to(self.root).as_posix()
        except (ValueError, OSError):
            return p.as_posix()

    # ------------------------------------------------------------------ runs
    def list_run_ids(self) -> list[str]:
        if not self.runs_dir.exists():
            return []
        runs = [
            p.name
            for p in self.runs_dir.iterdir()
            if _is_safe_component(p.name)
            and p.is_dir()
            and (p / "meta.json").exists()
        ]
        return sorted(runs)

    def latest_run_id(self, *, kind: str | None = None) -> str | None:
        for run_id in reversed(self.list_run_ids()):
            if kind is None:
                return run_id
            meta = self.run_meta(run_id)
            if meta.get("kind", "fuzz") == kind:
                return run_id
        return None

    def run_meta(self, run_id: str) -> dict:
        import json

        meta_path = self.run_dir(run_id) / "meta.json"
        if not meta_path.exists():
            return {}
        with meta_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def set_latest_run(self, run_id: str) -> None:
        ensure_component(run_id, "run id")
        self.fuzzkit_dir.mkdir(parents=True, exist_ok=True)
        self.latest_run_file.write_text(run_id + "\n", encoding="utf-8")

    def default_run_id(self) -> str:
        run_id = None
        if self.latest_run_file.exists():
            run_id = self.latest_run_file.read_text(encoding="utf-8").strip() or None
        if run_id and _is_safe_component(run_id) and (self.run_dir(run_id) / "meta.json").exists():
            return run_id
        latest = self.latest_run_id()
        if not latest:
            raise FuzzkitError(
                "No runs found. Run `fuzzkit run` first (or pass --run <run-id>)."
            )
        return latest
