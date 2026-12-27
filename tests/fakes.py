"""In-memory backend and helpers shared by tests."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from fuzzkit.config import FuzzkitConfig, LimitsConfig, TargetConfig
from fuzzkit.paths import Workspace
from fuzzkit.runner.stream import Backend, ExecResult, WorkerSpec

HARNESS_FRAME = '  File "/fuzz/harness.py", line 21, in TestOneInput'


def python_crash_output(
    user_file: str,
    line: int,
    function: str,
    exc_type: str = "ValueError",
    message: str = "boom",
    project_root: Path | None = None,
) -> str:
    """Build libFuzzer + Python traceback output as produced in the sandbox."""
    if project_root is not None and not user_file.startswith("/src/project"):
        try:
            rel = Path(user_file).resolve().relative_to(Path(project_root).resolve()).as_posix()
            user_file = f"/src/project/{rel}"
        except ValueError:
            pass
    return "\n".join(
        [
            "INFO: Running with entropic power schedule (0xFF, 100).",
            "INFO: Seed: 123456",
            "INFO: Loaded 1 modules (10 inline 8-bit counters): 10 [0x1, 0x2)",
            HARNESS_FRAME,
            "    parse_packet(arg0)",
            "Traceback (most recent call last):",
            HARNESS_FRAME,
            "    TestOneInput(data)",
            f'  File "{user_file}", line {line}, in {function}',
            "    something()",
            f"{exc_type}: {message}",
            "==12== ERROR: libFuzzer: fuzz target exited",
            "SUMMARY: libFuzzer: fuzz target exited",
        ]
    )


class FakeBackend(Backend):
    """Configurable backend that never starts a container or subprocess."""

    name = "fake"

    instances: list["FakeBackend"] = []

    def __init__(self, project_dir: Path, config) -> None:
        super().__init__(project_dir, config)
        self.fuzz_handler: Callable[[WorkerSpec, Callable[[str], None]], ExecResult] | None = None
        self.repro_handler: Callable[[object, bytes], ExecResult] | None = None
        self.regress_handler: Callable[[object, Path, Path | None], ExecResult] | None = None
        self.fuzz_calls: list[dict] = []
        self.repro_calls: list[bytes] = []
        self.regress_calls: list[dict] = []
        self.prepared = False
        self.closed = False
        FakeBackend.instances.append(self)

    @property
    def image_ref(self) -> str | None:
        return "fuzzkit/fake:test"

    def prepare(self, log=None) -> None:
        self.prepared = True

    def close(self) -> None:
        self.closed = True

    def fuzz(self, spec: WorkerSpec, on_line: Callable[[str], None]) -> ExecResult:
        self.fuzz_calls.append(
            {
                "target": spec.target.name,
                "worker_id": spec.worker_id,
                "seconds": spec.seconds,
                "seed": spec.seed,
                "corpus_dir": spec.corpus_dir,
                "out_dir": spec.out_dir,
            }
        )
        if self.fuzz_handler is None:
            return ExecResult(exit_code=0, output="Done 1 runs in 1 second(s)", duration=0.01)
        return self.fuzz_handler(spec, on_line)

    def reproduce(self, target, harness_path, data: bytes, timeout_seconds: int) -> ExecResult:
        self.repro_calls.append(data)
        if self.repro_handler is None:
            return ExecResult(exit_code=0, output="Executed input", duration=0.01)
        return self.repro_handler(target, data)

    def regress(
        self,
        target,
        harness_path,
        corpus_dir: Path,
        timeout_seconds: int,
        max_seconds: int = 300,
        artifacts_dir: Path | None = None,
    ) -> ExecResult:
        self.regress_calls.append(
            {
                "target": target.name,
                "corpus_dir": corpus_dir,
                "inputs": sorted(p.name for p in Path(corpus_dir).iterdir() if p.is_file()),
                "artifacts_dir": artifacts_dir,
            }
        )
        if self.regress_handler is None:
            return ExecResult(exit_code=0, output="Done 0 runs in 0 second(s)", duration=0.01)
        return self.regress_handler(target, corpus_dir, artifacts_dir)


def crashing_repro_handler(project_root: Path, *, crash_marker: bytes = b"\xff"):
    """Reproduce handler: crashes with a stable traceback whenever marker is present."""

    def handler(target, data: bytes) -> ExecResult:
        if crash_marker in data:
            output = python_crash_output(
                "src/mylib/codec.py",
                line=10,
                function="decode",
                exc_type="ValueError",
                message="boom",
                project_root=project_root,
            )
            return ExecResult(exit_code=77, output=output, duration=0.02)
        return ExecResult(exit_code=0, output="Executed input", duration=0.01)

    return handler


def write_fake_project(
    root: Path,
    *,
    targets: list[TargetConfig] | None = None,
    workers: int = 2,
    time: str = "5s",
    seed: int = 42,
) -> FuzzkitConfig:
    """Create a minimal configured project (config + harness stubs + seeds)."""
    if targets is None:
        targets = [
            TargetConfig(
                name="decode",
                entry="mylib.codec:decode",
                harness=".fuzzkit/targets/decode.py",
                input="bytes",
                seeds=[".fuzzkit/seeds/decode/valid.bin"],
                timeout_seconds=5,
            )
        ]
    workspace = Workspace(root)
    workspace.root.mkdir(parents=True, exist_ok=True)
    pkg = root / "mylib"
    pkg.mkdir(exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "codec.py").write_text(
        "def decode(data: bytes) -> bytes:\n"
        "    return data\n",
        encoding="utf-8",
    )
    for target in targets:
        harness = workspace.resolve(target.harness)
        harness.parent.mkdir(parents=True, exist_ok=True)
        harness.write_text("# test harness stub\n", encoding="utf-8")
        for seed_rel in target.seeds:
            seed_path = workspace.resolve(seed_rel)
            seed_path.parent.mkdir(parents=True, exist_ok=True)
            seed_path.write_bytes(b"OKseed")
    config = FuzzkitConfig(
        version=1,
        python="3.12",
        targets=targets,
        limits=LimitsConfig(cpus=1.0, memory="128m", time=time, workers=workers, seed=seed),
    )
    config.save(workspace.config_path)
    return config


def crashing_fuzz_handler(marker: bytes = b"xxxx\xffyyyy", corpus_payload: bytes = b"seeddata"):
    """Fuzz handler that emits a corpus entry, a crash artifact and progress lines."""

    def handler(spec: WorkerSpec, on_line: Callable[[str], None]) -> ExecResult:
        on_line("#1\tINITED cov: 2 ft: 2 corp: 1/1b lim: 4096 exec/s: 0 rss: 20Mb")
        on_line("#5\tNEW    cov: 8 ft: 6 corp: 2/30b lim: 4096 exec/s: 10 rss: 21Mb")
        on_line("Done 5 runs in 1 second(s)")
        (Path(spec.corpus_dir) / "seed-from-fuzzer").write_bytes(corpus_payload)
        (Path(spec.out_dir) / "crash-deadbeef").write_bytes(marker)
        return ExecResult(exit_code=77, output="SUMMARY: libFuzzer: fuzz target exited", duration=0.01)

    return handler
