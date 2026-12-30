"""Docker-backed sandbox: one hardened, network-less container per worker."""

from __future__ import annotations

import os
import platform
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Iterator

from fuzzkit import __version__
from fuzzkit.config import FuzzkitConfig, TargetConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.runner.stream import Backend, ExecResult, OutputBuffer, WorkerSpec

ATHERIS_VERSION = "3.0.0"

_IGNORE_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".fuzzkit",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "node_modules",
    "dist",
    "build",
    ".eggs",
    "htmlcov",
}

_DEP_FILES = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "constraints.txt",
)


def docker_available() -> bool:
    """True when a Docker daemon is reachable."""
    try:
        import docker

        client = docker.from_env()
        try:
            client.ping()
        finally:
            client.close()
        return True
    except Exception:
        return False


def needs_clang(config: FuzzkitConfig) -> bool:
    """Atheris ships wheels only for x86_64 Linux; elsewhere build from source."""
    if config.sanitizers.asan or config.sanitizers.ubsan:
        return True
    machine = platform.machine().lower()
    return machine not in {"x86_64", "amd64"}


def render_dockerfile(config: FuzzkitConfig, *, clang: bool | None = None) -> str:
    """Generate the Dockerfile used to build the project sandbox image."""
    # Validate before interpolating values such as ``config.python`` into the
    # Dockerfile (e.g. reject newlines that could inject Dockerfile commands).
    config.validate()
    if clang is None:
        clang = needs_clang(config)
    lines: list[str] = []
    lines.append(f"FROM python:{config.python}-slim")
    lines.append("")
    lines.append("ENV PYTHONDONTWRITEBYTECODE=1 \\")
    lines.append("    PYTHONUNBUFFERED=1 \\")
    lines.append("    PIP_DISABLE_PIP_VERSION_CHECK=1 \\")
    lines.append("    PIP_NO_CACHE_DIR=1")
    lines.append("")
    if clang:
        lines.append(
            "RUN apt-get update && apt-get install -y --no-install-recommends "
            "clang libc6-dev $(apt-cache search --names-only '^libclang-rt-[0-9]+-dev$' "
            "| awk '{print $1}') && rm -rf /var/lib/apt/lists/*"
        )
        lines.append("")
        lines.append("ENV CC=clang CXX=clang++")
        lines.append("")
    lines.append(f'RUN pip install --no-cache-dir "atheris=={ATHERIS_VERSION}"')
    lines.append("")

    sanitize_flags: list[str] = []
    if config.sanitizers.asan:
        sanitize_flags.append("address")
    if config.sanitizers.ubsan:
        sanitize_flags.append("undefined")
    if sanitize_flags:
        flags = f"-fsanitize={','.join(sanitize_flags)} -fno-omit-frame-pointer -g -O1"
        lines.append("ENV CC=clang \\")
        lines.append("    CXX=clang++ \\")
        lines.append(f'    CFLAGS="{flags}" \\')
        lines.append(f'    CXXFLAGS="{flags}" \\')
        lines.append(f'    LDFLAGS="-fsanitize={",".join(sanitize_flags)}"')
        if config.sanitizers.asan:
            lines.append("ENV ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1")
        if config.sanitizers.ubsan:
            lines.append("ENV UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
        lines.append("")

    lines.append(
        "RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin fuzzer \\\n"
        " && mkdir -p /work/corpus /work/out /src \\\n"
        " && chown -R fuzzer:fuzzer /work"
    )
    lines.append("")
    lines.append("COPY project /opt/project")
    install_cmd = (
        "RUN cd /opt/project \\\n"
        " && if [ -f requirements.txt ]; then pip install -r requirements.txt; fi \\\n"
        " && if [ -f pyproject.toml ] || [ -f setup.py ] || [ -f setup.cfg ]; "
        "then pip install .; fi"
    )
    lines.append(install_cmd)
    lines.append("")
    lines.append(
        "RUN printf '%s\\n' \\\n"
        "      '#!/bin/sh' \\\n"
        "      'if [ -f /etc/fuzzkit/asan-runtime ]; then' \\\n"
        "      '  lib=\"$(cat /etc/fuzzkit/asan-runtime)\"' \\\n"
        "      '  if [ -f \"$lib\" ]; then' \\\n"
        "      '    export LD_PRELOAD=\"${LD_PRELOAD:+$LD_PRELOAD:}$lib\"' \\\n"
        "      '  fi' \\\n"
        "      'fi' \\\n"
        "      'exec \"$@\"' \\\n"
        "      > /usr/local/bin/fuzzkit-entrypoint \\\n"
        " && chmod +x /usr/local/bin/fuzzkit-entrypoint"
    )
    lines.append("")
    if config.sanitizers.asan:
        lines.append(
            "RUN clang -print-file-name=libclang_rt.asan-$(uname -m).so "
            "> /etc/fuzzkit/asan-runtime || true"
        )
        lines.append("")
    lines.append("ENV PYTHONPATH=/opt/project:/opt/project/src \\")
    lines.append("    HOME=/tmp \\")
    lines.append("    TMPDIR=/tmp")
    lines.append("")
    lines.append("USER fuzzer")
    lines.append("WORKDIR /work")
    lines.append('ENTRYPOINT ["/usr/local/bin/fuzzkit-entrypoint"]')
    lines.append("")
    return "\n".join(lines)


def image_tag_for(project_dir: Path, config: FuzzkitConfig, dockerfile: str) -> str:
    """Content-addressed image tag: rebuilds when deps or config change."""
    from fuzzkit.util import sha256_hex, slugify

    h = sha256_hex(
        "\n".join(
            [
                dockerfile,
                f"fuzzkit={__version__}",
                f"python={config.python}",
                f"clang={needs_clang(config)}",
                f"asan={config.sanitizers.asan}",
                f"ubsan={config.sanitizers.ubsan}",
            ]
        )
    )
    for name in _DEP_FILES:
        path = project_dir / name
        if path.is_file():
            try:
                h += sha256_hex(path.read_bytes())
            except OSError:
                pass
            h = sha256_hex(h)
    return f"fuzzkit/{slugify(project_dir.name)}:{h[:12]}"


def _iter_container_lines(container) -> Iterator[str]:
    """Yield decoded lines from a detached container's combined logs."""
    buffer = b""
    stream = container.logs(stream=True, follow=True)
    for chunk in stream:
        if not isinstance(chunk, (bytes, bytearray)):
            chunk = str(chunk).encode("utf-8", errors="replace")
        buffer += chunk
        while b"\n" in buffer:
            raw, buffer = buffer.split(b"\n", 1)
            yield raw.decode("utf-8", errors="replace").rstrip("\r")
    if buffer:
        yield buffer.decode("utf-8", errors="replace").rstrip("\r")


class DockerBackend(Backend):
    name = "docker"

    def __init__(self, project_dir: Path, config: FuzzkitConfig) -> None:
        super().__init__(project_dir, config)
        self.client = None
        self.dockerfile = render_dockerfile(config)
        self.image_tag = image_tag_for(self.project_dir, config, self.dockerfile)
        self._containers: set = set()
        self._lock = threading.Lock()
        self._prepared = False

    # ------------------------------------------------------------------ setup
    def _ensure_client(self):
        if self.client is None:
            try:
                import docker

                self.client = docker.from_env()
                self.client.ping()
            except Exception as exc:  # pragma: no cover - environment dependent
                raise FuzzkitError(
                    f"Docker is not available: {exc}. Start Docker or use --backend local."
                ) from exc
        return self.client

    def prepare(self, log: Callable[[str], None] | None = None) -> None:
        if self._prepared:
            return
        log = log or (lambda _msg: None)
        client = self._ensure_client()
        from docker.errors import ImageNotFound

        try:
            client.images.get(self.image_tag)
            log(f"Using cached sandbox image {self.image_tag}")
            self._prepared = True
            return
        except ImageNotFound:
            pass

        build_root = self.project_dir / ".fuzzkit" / ".build"
        build_root.mkdir(parents=True, exist_ok=True)
        # Each concurrent prepare needs its own build context: sharing one
        # deterministic directory lets parallel builds delete each other's files.
        context_dir = Path(
            tempfile.mkdtemp(prefix=f"{self.image_tag.rsplit(':', 1)[-1]}-", dir=str(build_root))
        )
        log(f"Preparing build context for {self.image_tag} ...")

        def _ignore(directory: str, names: list[str]) -> set[str]:
            ignored = set()
            for name in names:
                if name in _IGNORE_NAMES or name.endswith((".pyc", ".pyo", ".egg-info")):
                    ignored.add(name)
            return ignored

        try:
            (context_dir / "Dockerfile").write_text(self.dockerfile, encoding="utf-8")
            shutil.copytree(
                self.project_dir, context_dir / "project", ignore=_ignore, symlinks=True
            )
            log(
                f"Building sandbox image {self.image_tag} "
                "(first build installs dependencies)..."
            )
            try:
                # Use the low-level API: ``images.build(decode=True)`` is broken with
                # some docker-py/engine combinations (it tries to .decode() dicts).
                stream = client.api.build(
                    path=str(context_dir),
                    dockerfile="Dockerfile",
                    tag=self.image_tag,
                    rm=True,
                    forcerm=True,
                    pull=False,
                    decode=False,
                    labels={"fuzzkit.version": __version__},
                )
                self._consume_build_stream(stream, log)
            except FuzzkitError:
                raise
            except Exception as exc:  # pragma: no cover - depends on docker engine
                # Fall back to the docker CLI (BuildKit) when the SDK builder fails
                if not self._build_with_cli(context_dir, log):
                    raise FuzzkitError(f"Failed to build sandbox image: {exc}") from exc
        finally:
            shutil.rmtree(context_dir, ignore_errors=True)
        self._prepared = True

    @staticmethod
    def _consume_build_stream(stream, log: Callable[[str], None]) -> None:
        """Parse the newline-delimited JSON stream returned by ``api.build``."""
        import json

        buffer = b""
        errors: list[str] = []

        def handle(obj: dict) -> str:
            if obj.get("error"):
                message = str(obj["error"])
                errors.append(message)
                detail = obj.get("errorDetail") or {}
                raise FuzzkitError(f"Docker build error: {detail.get('message') or message}")
            if obj.get("stream"):
                return str(obj["stream"])
            if obj.get("status"):
                return " ".join(
                    str(part) for part in (obj.get("status"), obj.get("progress")) if part
                )
            return ""

        for chunk in stream:
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            buffer += chunk
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw.decode("utf-8", errors="replace"))
                except ValueError:
                    log(raw.decode("utf-8", errors="replace").rstrip())
                    continue
                text = handle(obj)
                for line in text.splitlines():
                    if line.strip():
                        log(line.rstrip())
        if buffer.strip():
            try:
                obj = json.loads(buffer.decode("utf-8", errors="replace"))
            except ValueError:
                return
            if isinstance(obj, dict):
                handle(obj)

    def _build_with_cli(self, context_dir: Path, log: Callable[[str], None]) -> bool:
        import subprocess

        docker = shutil.which("docker")
        if not docker:
            return False
        log("SDK build failed; retrying with `docker build` ...")
        try:
            proc = subprocess.run(
                [docker, "build", "-t", self.image_tag, "-f", "Dockerfile", "."],
                cwd=context_dir,
                capture_output=True,
                text=True,
                timeout=1800,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            log(f"docker build failed to start: {exc}")
            return False
        for line in (proc.stdout or "").splitlines():
            log(line)
        if proc.returncode != 0:
            for line in (proc.stderr or "").splitlines()[-15:]:
                log(line)
            return False
        return True

    @property
    def image_ref(self) -> str | None:
        return self.image_tag

    # -------------------------------------------------------------- execution
    def _base_env(self) -> dict[str, str]:
        env = {
            "PYTHONPATH": "/src/project:/src/project/src",
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
        }
        if self.config.sanitizers.asan:
            env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:symbolize=1"
        if self.config.sanitizers.ubsan:
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        return env

    def _run_container(
        self,
        *,
        command: list[str],
        volumes: dict[str, dict[str, str]],
        on_line: Callable[[str], None] | None,
        wait_seconds: float,
        memory_bytes: int | None = None,
        kind: str = "run",
    ) -> ExecResult:
        if self._closed:
            raise FuzzkitError("Docker backend has been stopped")
        client = self._ensure_client()
        mem = memory_bytes or self.config.limits.memory_bytes
        started = time.monotonic()
        timed_out = threading.Event()
        container = None
        output = OutputBuffer()
        try:
            # Create and register first, then start inside the try: if start()
            # fails the finally block still removes the created container.
            container = client.containers.create(
                self.image_tag,
                command=command,
                detach=True,
                volumes=volumes,
                working_dir="/work",
                environment=self._base_env(),
                network_disabled=True,
                mem_limit=mem,
                memswap_limit=mem,
                nano_cpus=max(1, int(self.config.limits.cpus * 1_000_000_000)),
                pids_limit=256,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                read_only=True,
                tmpfs={"/tmp": "rw,nosuid,size=128m"},
                user="10001:10001",
                ulimits=[
                    {
                        "Name": "fsize",
                        "Soft": 64 * 1024 * 1024,
                        "Hard": 64 * 1024 * 1024,
                    }
                ],
                log_config={
                    "Type": "json-file",
                    "Config": {"max-size": "10m", "max-file": "1"},
                },
                labels={"fuzzkit.version": __version__, "fuzzkit.kind": kind},
            )
            with self._lock:
                if self._closed:
                    raise FuzzkitError("Docker backend has been stopped")
                self._containers.add(container)
            container.start()
            # stop() may have run between registering the container and the
            # start() call above; in that case its kill could not stop the
            # container yet, so stop it ourselves.
            with self._lock:
                stopped = self._closed
            if stopped:
                try:
                    container.kill()
                except Exception:
                    pass
                raise FuzzkitError("Docker backend has been stopped")

            def _kill() -> None:
                try:
                    container.reload()
                    if container.status != "running":
                        return
                except Exception:
                    pass
                try:
                    container.kill()
                except Exception:
                    return
                timed_out.set()

            timer = threading.Timer(wait_seconds, _kill)
            timer.daemon = True
            timer.start()
            try:
                for line in _iter_container_lines(container):
                    line = output.append(line)
                    if on_line is not None:
                        on_line(line)
                try:
                    status = container.wait(timeout=max(5.0, wait_seconds))
                    exit_code = int(status.get("StatusCode", 1))
                except Exception:
                    if timed_out.is_set():
                        exit_code = 137
                    else:
                        # A daemon/API error is not a target timeout; surface it
                        # instead of silently producing a fake timeout artifact.
                        raise
            finally:
                timer.cancel()
            return ExecResult(
                exit_code=137 if timed_out.is_set() else exit_code,
                output=output.text(),
                timed_out=timed_out.is_set(),
                duration=time.monotonic() - started,
            )
        except FuzzkitError:
            raise
        except Exception as exc:
            raise FuzzkitError(f"Docker container failed ({kind}): {exc}") from exc
        finally:
            if container is not None:
                with self._lock:
                    self._containers.discard(container)
                try:
                    container.remove(force=True)
                except Exception:
                    pass

    def _project_mount(self) -> dict[str, dict[str, str]]:
        return {str(self.project_dir): {"bind": "/src/project", "mode": "ro"}}

    def _harness_mount(self, harness_path: Path) -> dict[str, dict[str, str]]:
        return {str(harness_path.resolve()): {"bind": "/fuzz/harness.py", "mode": "ro"}}

    def fuzz(self, spec: WorkerSpec, on_line: Callable[[str], None]) -> ExecResult:
        spec.corpus_dir.mkdir(parents=True, exist_ok=True)
        spec.out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(spec.corpus_dir, 0o777)
        os.chmod(spec.out_dir, 0o777)
        volumes = {
            **self._project_mount(),
            **self._harness_mount(spec.harness_path),
            str(spec.corpus_dir.resolve()): {"bind": "/work/corpus", "mode": "rw"},
            str(spec.out_dir.resolve()): {"bind": "/work/out", "mode": "rw"},
        }
        command = [
            "python",
            "/fuzz/harness.py",
            f"-max_total_time={spec.seconds}",
            f"-seed={spec.seed}",
            f"-timeout={spec.target.timeout_seconds}",
            f"-rss_limit_mb={self.rss_limit_mb(spec.memory_bytes)}",
            "-artifact_prefix=/work/out/",
            "-print_final_stats=1",
            "/work/corpus",
        ]
        wait_seconds = spec.seconds + max(30, spec.target.timeout_seconds + 15)
        return self._run_container(
            command=command,
            volumes=volumes,
            on_line=on_line,
            wait_seconds=wait_seconds,
            memory_bytes=spec.memory_bytes,
            kind="fuzz",
        )

    def reproduce(
        self, target: TargetConfig, harness_path: Path, data: bytes, timeout_seconds: int
    ) -> ExecResult:
        work = self.make_work_dir("repro-")
        try:
            input_dir = work / "in"
            out_dir = work / "out"
            input_dir.mkdir(mode=0o755)
            os.chmod(input_dir, 0o755)
            out_dir.mkdir(mode=0o777)
            os.chmod(out_dir, 0o777)
            input_file = input_dir / "input"
            input_file.write_bytes(data)
            os.chmod(input_file, 0o644)
            volumes = {
                **self._project_mount(),
                **self._harness_mount(harness_path),
                str(input_dir): {"bind": "/work/in", "mode": "ro"},
                str(out_dir): {"bind": "/work/out", "mode": "rw"},
            }
            command = [
                "python",
                "/fuzz/harness.py",
                f"-timeout={timeout_seconds}",
                f"-rss_limit_mb={self.rss_limit_mb()}",
                "-artifact_prefix=/work/out/",
                "/work/in/input",
            ]
            return self._run_container(
                command=command,
                volumes=volumes,
                on_line=None,
                wait_seconds=timeout_seconds + 20,
                kind="repro",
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
            os.chmod(out_dir, 0o777)
            volumes = {
                **self._project_mount(),
                **self._harness_mount(harness_path),
                str(Path(corpus_dir).resolve()): {"bind": "/work/in", "mode": "ro"},
                str(out_dir): {"bind": "/work/out", "mode": "rw"},
            }
            command = [
                "python",
                "/fuzz/harness.py",
                "-runs=0",
                f"-timeout={timeout_seconds}",
                f"-rss_limit_mb={self.rss_limit_mb()}",
                "-artifact_prefix=/work/out/",
                "/work/in",
            ]
            return self._run_container(
                command=command,
                volumes=volumes,
                on_line=None,
                wait_seconds=max_seconds,
                kind="regress",
            )
        finally:
            if cleanup:
                shutil.rmtree(out_dir, ignore_errors=True)

    # ---------------------------------------------------------------- cleanup
    def stop(self) -> None:
        # Set _closed under the same lock used to register containers so a
        # concurrent _run_container() either sees the closed flag or gets
        # its container included in the kill list.
        with self._lock:
            self._closed = True
            containers = list(self._containers)
        for container in containers:
            try:
                container.kill()
            except Exception:
                pass

    def close(self) -> None:
        self.stop()
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None
