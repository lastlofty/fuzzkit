"""Backend selection: Docker sandbox by default, local fallback."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.runner.docker import DockerBackend, docker_available
from fuzzkit.runner.local import LocalBackend
from fuzzkit.runner.stream import Backend

BACKENDS = ("auto", "docker", "local")


def create_backend(
    project_dir: Path,
    config: FuzzkitConfig,
    name: str = "auto",
    log: Callable[[str], None] | None = None,
) -> Backend:
    if name not in BACKENDS:
        raise FuzzkitError(f"Unknown backend {name!r}; choose one of {', '.join(BACKENDS)}")
    if name == "docker":
        return DockerBackend(project_dir, config)
    if name == "local":
        return LocalBackend(project_dir, config)
    # auto: prefer the isolated Docker sandbox
    if docker_available():
        return DockerBackend(project_dir, config)
    if log:
        log("Docker is not available; falling back to the local backend (no sandbox isolation).")
    return LocalBackend(project_dir, config)
