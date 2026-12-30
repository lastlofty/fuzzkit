"""Focused tests for the local subprocess backend lifecycle."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.runner.local import LocalBackend


def _backend(tmp_path: Path) -> LocalBackend:
    return LocalBackend(tmp_path, FuzzkitConfig())


def test_local_timeout_kills_process_group(tmp_path: Path):
    backend = _backend(tmp_path)
    started = time.monotonic()
    result = backend._run(
        [sys.executable, "-c", "import time; print('started', flush=True); time.sleep(30)"],
        wait_seconds=0.5,
        on_line=None,
    )
    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert result.exit_code != 0
    assert "started" in result.output
    assert elapsed < 5


def test_local_callback_exception_does_not_orphan_child(tmp_path: Path):
    backend = _backend(tmp_path)
    seen: list[int] = []

    def on_line(line: str) -> None:
        pid = int(line.strip())
        seen.append(pid)
        raise RuntimeError("callback failed")

    with pytest.raises(RuntimeError, match="callback failed"):
        backend._run(
            [
                sys.executable,
                "-c",
                "import os, time; print(os.getpid(), flush=True); time.sleep(30)",
            ],
            wait_seconds=30,
            on_line=on_line,
        )
    assert len(seen) == 1
    with pytest.raises(ProcessLookupError):
        os.kill(seen[0], 0)


def test_local_detached_grandchild_holding_stdout_does_not_hang(tmp_path: Path):
    backend = _backend(tmp_path)
    started = time.monotonic()
    result = backend._run(
        [
            sys.executable,
            "-c",
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "print('parent-done', flush=True)",
        ],
        wait_seconds=30,
        on_line=None,
    )
    elapsed = time.monotonic() - started
    assert result.exit_code == 0
    assert result.timed_out is False
    assert "parent-done" in result.output
    assert elapsed < 3


def test_local_stop_marks_closed_and_rejects_new_runs(tmp_path: Path):
    backend = _backend(tmp_path)
    backend.stop()
    with pytest.raises(FuzzkitError, match="stopped"):
        backend._run([sys.executable, "-c", "pass"], wait_seconds=1, on_line=None)
