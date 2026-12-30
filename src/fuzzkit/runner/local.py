"""Local subprocess backend (no container isolation; handy for dev and CI)."""

from __future__ import annotations

import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from fuzzkit.config import FuzzkitConfig, TargetConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.runner.stream import Backend, ExecResult, OutputBuffer, WorkerSpec


class LocalBackend(Backend):
    """Runs harnesses with a local Python that has ``atheris`` installed.

    This backend provides *no* sandbox: use Docker for untrusted code.  It is
    meant for fast CI regression checks and development.
    """

    name = "local"

    def __init__(self, project_dir: Path, config: FuzzkitConfig) -> None:
        super().__init__(project_dir, config)
        self.python = os.environ.get("FUZZKIT_PYTHON", sys.executable)
        self._prepared = False
        self._processes: set[subprocess.Popen] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ setup
    def prepare(self, log: Callable[[str], None] | None = None) -> None:
        if self._prepared:
            return
        log = log or (lambda _msg: None)
        try:
            probe = subprocess.run(
                [self.python, "-c", "import atheris; print(getattr(atheris, '__version__', 'ok'))"],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise FuzzkitError(f"Could not start Python ({self.python}): {exc}") from exc
        if probe.returncode != 0:
            raise FuzzkitError(
                "Local backend needs Atheris in "
                f"{self.python}.\nInstall it with `pip install atheris` (Python 3.12 is "
                "the best supported version) or use `--backend docker`.\n"
                f"Import error: {(probe.stderr or probe.stdout).strip().splitlines()[-1:]}"
            )
        version = (probe.stdout or "").strip().splitlines()[-1:]
        log(f"Local backend ready (python: {self.python}, atheris: {version[0] if version else '?'})")
        self._prepared = True

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        paths = [str(self.project_dir), str(self.project_dir / "src")]
        if env.get("PYTHONPATH"):
            paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(paths)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if self.config.sanitizers.asan:
            env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:symbolize=1")
        if self.config.sanitizers.ubsan:
            env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        return env

    # -------------------------------------------------------------- execution
    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> bool:
        """SIGKILL the child process group if it is still alive.

        Returns ``True`` when a signal was sent (or a fallback kill succeeded).
        """
        if proc.poll() is not None:
            return False
        try:
            # start_new_session=True makes the child's process-group id equal
            # to its pid, so killpg reaches grandchildren as well.
            os.killpg(proc.pid, signal.SIGKILL)
            return True
        except ProcessLookupError:
            return False
        except (PermissionError, OSError):
            try:
                proc.kill()
                return True
            except OSError:
                return False

    def _run(
        self,
        command: list[str],
        *,
        wait_seconds: float,
        on_line: Callable[[str], None] | None,
    ) -> ExecResult:
        started = time.monotonic()
        # Check the closed flag and register the child atomically so stop()
        # cannot miss a process that is starting concurrently.
        with self._lock:
            if self._closed:
                raise FuzzkitError("Local backend has been stopped")
            try:
                proc = subprocess.Popen(
                    command,
                    cwd=str(self.project_dir),
                    env=self._env(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
            except OSError as exc:
                raise FuzzkitError(f"Could not start local command: {exc}") from exc
            self._processes.add(proc)
        timed_out = threading.Event()

        def _kill() -> None:
            if self._kill_group(proc):
                timed_out.set()

        timer = threading.Timer(max(0.01, wait_seconds), _kill)
        timer.daemon = True
        timer.start()
        output = OutputBuffer()

        # Read stdout on a daemon thread and consume it through a queue so a
        # grandchild that inherits the pipe cannot block the calling thread
        # forever after the actual fuzz process exits or is killed.
        messages: "queue.Queue[object]" = queue.Queue()
        end = object()

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                for raw in proc.stdout:
                    messages.put(raw)
            except Exception:
                pass
            finally:
                messages.put(end)

        reader = threading.Thread(target=_reader, name="fuzzkit-local-reader", daemon=True)
        reader.start()
        exit_code: int | None = None
        try:
            while True:
                try:
                    item = messages.get(timeout=0.1)
                except queue.Empty:
                    if timed_out.is_set():
                        break
                    if proc.poll() is not None:
                        # The leader exited. Give the reader a short grace
                        # period to flush its final lines, then stop waiting:
                        # a leftover descendant may still hold stdout open.
                        try:
                            item = messages.get(timeout=0.25)
                        except queue.Empty:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except OSError:
                                pass
                            break
                    else:
                        continue
                if item is end:
                    break
                line = str(item).rstrip("\r\n")
                line = output.append(line)
                if on_line is not None:
                    on_line(line)
            if timed_out.is_set():
                try:
                    exit_code = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._kill_group(proc)
                    try:
                        exit_code = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        exit_code = -signal.SIGKILL
            else:
                try:
                    exit_code = proc.wait(timeout=max(5.0, wait_seconds))
                except subprocess.TimeoutExpired:
                    if self._kill_group(proc):
                        timed_out.set()
                    try:
                        exit_code = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        exit_code = -signal.SIGKILL
        finally:
            timer.cancel()
            # Any abnormal exit from the loop (callback exception, Ctrl-C)
            # must not leak a running child process.
            if exit_code is None or proc.poll() is None:
                self._kill_group(proc)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            with self._lock:
                self._processes.discard(proc)
        return ExecResult(
            exit_code=exit_code,
            output=output.text(),
            timed_out=timed_out.is_set(),
            duration=time.monotonic() - started,
        )

    def fuzz(self, spec: WorkerSpec, on_line: Callable[[str], None]) -> ExecResult:
        spec.corpus_dir.mkdir(parents=True, exist_ok=True)
        spec.out_dir.mkdir(parents=True, exist_ok=True)
        command = [
            self.python,
            str(spec.harness_path),
            f"-max_total_time={spec.seconds}",
            f"-seed={spec.seed}",
            f"-timeout={spec.target.timeout_seconds}",
            f"-rss_limit_mb={self.rss_limit_mb(spec.memory_bytes)}",
            f"-artifact_prefix={spec.out_dir}/",
            "-print_final_stats=1",
            str(spec.corpus_dir),
        ]
        wait_seconds = spec.seconds + max(30, spec.target.timeout_seconds + 15)
        return self._run(command, wait_seconds=wait_seconds, on_line=on_line)

    def reproduce(
        self, target: TargetConfig, harness_path: Path, data: bytes, timeout_seconds: int
    ) -> ExecResult:
        work = self.make_work_dir("repro-")
        try:
            input_file = work / "input"
            input_file.write_bytes(data)
            out_dir = work / "out"
            out_dir.mkdir(exist_ok=True)
            command = [
                self.python,
                str(harness_path),
                f"-timeout={timeout_seconds}",
                f"-rss_limit_mb={self.rss_limit_mb()}",
                f"-artifact_prefix={out_dir}/",
                str(input_file),
            ]
            return self._run(
                command, wait_seconds=timeout_seconds + 15, on_line=None
            )
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def regress(
        self,
        target: TargetConfig,
        harness_path: Path,
        corpus_dir: Path,
        timeout_seconds: int,
        max_seconds: int = 300,
        artifacts_dir: Path | None = None,
    ) -> ExecResult:
        if artifacts_dir is not None:
            out_dir = Path(artifacts_dir)
            cleanup = False
        else:
            out_dir = self.make_work_dir("regress-out-")
            cleanup = True
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            command = [
                self.python,
                str(harness_path),
                "-runs=0",
                f"-timeout={timeout_seconds}",
                f"-rss_limit_mb={self.rss_limit_mb()}",
                f"-artifact_prefix={out_dir}/",
                str(corpus_dir),
            ]
            return self._run(command, wait_seconds=max_seconds, on_line=None)
        finally:
            if cleanup:
                shutil.rmtree(out_dir, ignore_errors=True)

    def stop(self) -> None:
        with self._lock:
            self._closed = True
            procs = list(self._processes)
        for proc in procs:
            self._kill_group(proc)

    def close(self) -> None:
        self.stop()
