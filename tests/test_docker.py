"""Unit tests for Docker backend behavior that do not need a daemon."""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.runner.docker import DockerBackend
from fuzzkit.runner.stream import ExecResult


def _config() -> FuzzkitConfig:
    return FuzzkitConfig.from_dict(
        {
            "version": 1,
            "python": "3.12",
            "targets": [
                {
                    "name": "parse",
                    "entry": "pkg.mod:parse",
                    "harness": ".fuzzkit/targets/parse.py",
                }
            ],
            "limits": {"cpus": 1, "memory": "128m", "time": "5s", "workers": 1},
        }
    )


def test_prepare_uses_unique_build_contexts_for_concurrent_builds(
    tmp_path: Path, monkeypatch
):
    from docker.errors import ImageNotFound

    project = tmp_path / "project"
    project.mkdir()
    (project / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (project / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    entered = threading.Barrier(2)
    checked = threading.Barrier(2)
    seen: list[Path] = []
    lock = threading.Lock()

    class FakeImages:
        def get(self, tag):
            raise ImageNotFound("missing")

    class FakeAPI:
        def build(self, **kwargs):
            context = Path(kwargs["path"])
            with lock:
                seen.append(context)
            assert (context / "Dockerfile").is_file()
            assert (context / "project" / "mod.py").is_file()
            # Both builds must be inside this function with live contexts at
            # the same time. The second barrier keeps either build from
            # returning (and cleaning its context) before both have checked.
            entered.wait(timeout=5)
            assert all(p.exists() for p in seen)
            checked.wait(timeout=5)
            return iter([b'{"stream": "built\\n"}\n'])

    class FakeClient:
        images = FakeImages()
        api = FakeAPI()

    backends = [DockerBackend(project, _config()) for _ in range(2)]
    for backend in backends:
        monkeypatch.setattr(backend, "_ensure_client", lambda c=FakeClient(): c)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda b: b.prepare(), backends))
    assert len(seen) == 2 and seen[0] != seen[1]
    build_root = project / ".fuzzkit" / ".build"
    assert not any(p.exists() for p in seen)
    assert not any(build_root.iterdir())


def test_container_wait_error_is_not_misclassified_as_timeout(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    removed = {"value": False}

    class FakeContainer:
        status = "running"

        def logs(self, stream=True, follow=True):
            return iter(())

        def wait(self, timeout=None):
            raise RuntimeError("daemon unavailable")

        def reload(self):
            return None

        def kill(self):
            return None

        def remove(self, force=False):
            removed["value"] = True

    class FakeContainers:
        def create(self, *args, **kwargs):
            return FakeContainer()

    class FakeClient:
        containers = FakeContainers()

    backend = DockerBackend(project, _config())
    backend._ensure_client = lambda: FakeClient()  # type: ignore[method-assign]
    with pytest.raises(FuzzkitError, match="Docker container failed"):
        backend._run_container(
            command=["true"], volumes={}, on_line=None, wait_seconds=5
        )
    assert removed["value"] is True


def test_reproduce_input_dir_is_readable_under_restrictive_umask(
    tmp_path: Path, monkeypatch
):
    project = tmp_path / "project"
    project.mkdir()
    config = _config()
    backend = DockerBackend(project, config)
    captured: dict[str, int] = {}

    def fake_run_container(*, command, volumes, on_line, wait_seconds, memory_bytes=None, kind="run"):
        input_dir = next(Path(k) for k, v in volumes.items() if v.get("bind") == "/work/in")
        out_dir = next(Path(k) for k, v in volumes.items() if v.get("bind") == "/work/out")
        captured["input"] = input_dir.stat().st_mode & 0o777
        captured["out"] = out_dir.stat().st_mode & 0o777
        assert (input_dir / "input").read_bytes() == b"abc"
        return ExecResult(exit_code=0, output="", duration=0.01)

    monkeypatch.setattr(backend, "_run_container", fake_run_container)
    old_umask = os.umask(0o077)
    try:
        result = backend.reproduce(
            config.targets[0],
            project / ".fuzzkit" / "targets" / "parse.py",
            b"abc",
            timeout_seconds=5,
        )
    finally:
        os.umask(old_umask)
    assert result.exit_code == 0
    assert captured == {"input": 0o755, "out": 0o777}
