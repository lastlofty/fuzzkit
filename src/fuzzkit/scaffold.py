"""Project scaffolding for ``fuzzkit init``."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from fuzzkit.analyze.candidates import (
    Candidate,
    Excluded,
    assign_unique_names,
    discover,
)
from fuzzkit.analyze.harness import generate_harness
from fuzzkit.analyze.seeds import clear_seeds, write_seeds
from fuzzkit.config import FuzzkitConfig, LimitsConfig, SanitizersConfig, TargetConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace

DEFAULT_PYTHON = "3.12"
DEFAULT_MAX_TARGETS = 8

_FUZZKIT_GITIGNORE = """# Local fuzzkit state (harnesses in targets/ and seeds in seeds/ are meant to be committed)
runs/
crashes/
corpus/
.build/
.work/
latest_run
__pycache__/
"""


@dataclass
class InitResult:
    config: FuzzkitConfig
    candidates: list[Candidate] = field(default_factory=list)
    excluded: list[Excluded] = field(default_factory=list)
    harness_paths: dict[str, Path] = field(default_factory=dict)
    seed_counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def init_project(
    project_dir: Path,
    *,
    max_targets: int = DEFAULT_MAX_TARGETS,
    force: bool = False,
    with_seeds: bool = True,
) -> InitResult:
    root = Path(project_dir).resolve()
    if not root.is_dir():
        raise FuzzkitError(f"Project directory does not exist: {root}")
    if max_targets < 1:
        raise FuzzkitError("--max-targets must be >= 1")
    workspace = Workspace(root)
    if workspace.config_path.exists() and not force:
        raise FuzzkitError(
            "fuzzkit.yaml already exists. Edit it or re-run with --force to "
            "regenerate the configuration and harnesses."
        )

    candidates, excluded = discover(root, include_excluded=True)
    if not candidates:
        details = ""
        if excluded:
            reasons: dict[str, int] = {}
            for item in excluded:
                key = item.reason.split(" (", 1)[0]
                reasons[key] = reasons.get(key, 0) + 1
            top = sorted(reasons.items(), key=lambda kv: -kv[1])[:5]
            details = " Reasons: " + ", ".join(f"{k} ×{v}" for k, v in top)
        raise FuzzkitError(
            "No fuzzable functions found. Fuzzkit looks for public functions "
            "(synchronous or async) with annotated parameters (bytes, str, int, "
            "float, bool, list, dict, tuple, set, Optional) that do not touch files, network or "
            f"databases.{details}"
        )

    chosen = assign_unique_names(candidates, limit=max_targets)
    if not force:
        existing = [
            f".fuzzkit/targets/{c.name}.py"
            for c in chosen
            if (workspace.targets_dir / f"{c.name}.py").exists()
        ]
        if existing:
            raise FuzzkitError(
                "Existing harnesses would be overwritten: "
                + ", ".join(existing)
                + ". Re-run with --force to regenerate them."
            )
    workspace.targets_dir.mkdir(parents=True, exist_ok=True)
    workspace.fuzzkit_dir.mkdir(parents=True, exist_ok=True)

    harness_paths: dict[str, Path] = {}
    for candidate in chosen:
        harness_rel = f".fuzzkit/targets/{candidate.name}.py"
        harness_path = workspace.resolve(harness_rel)
        harness_path.write_text(generate_harness(candidate), encoding="utf-8")
        harness_paths[candidate.name] = harness_path

    seed_map: dict[str, list[str]] = {}
    if with_seeds:
        seed_map = write_seeds(workspace, chosen)
    elif force:
        clear_seeds(workspace)

    targets: list[TargetConfig] = []
    for candidate in chosen:
        targets.append(
            TargetConfig(
                name=candidate.name,
                entry=candidate.entry,
                harness=f".fuzzkit/targets/{candidate.name}.py",
                input="bytes",
                seeds=seed_map.get(candidate.name, []),
                timeout_seconds=30,
            )
        )

    config = FuzzkitConfig(
        version=1,
        python=DEFAULT_PYTHON,
        targets=targets,
        limits=LimitsConfig(),
        sanitizers=SanitizersConfig(),
    )
    config.validate()
    config.save(workspace.config_path)
    gitignore = workspace.fuzzkit_dir / ".gitignore"
    if not gitignore.exists() or force:
        gitignore.write_text(_FUZZKIT_GITIGNORE, encoding="utf-8")

    warnings: list[str] = []
    if excluded:
        warnings.append(f"{len(excluded)} function(s) were not selected (see table above).")

    return InitResult(
        config=config,
        candidates=chosen,
        excluded=excluded,
        harness_paths=harness_paths,
        seed_counts={k: len(v) for k, v in seed_map.items()},
        warnings=warnings,
    )
