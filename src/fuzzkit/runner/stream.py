"""Shared runner types and libFuzzer output parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from fuzzkit.config import TargetConfig

# e.g. "#1234\tNEW    cov: 123 ft: 456 corp: 78/12Kb lim: 4096 exec/s: 200 rss: 30Mb ..."
# Fields vary between tags/versions ("INITED" has no lim, "DONE" has no cov/ft),
# so parse the line head and pick the fields out of the remainder.
_PROGRESS_RE = re.compile(r"^#(?P<execs>\d+)\s+(?P<tag>[A-Za-z_]+)\s+(?P<rest>.*)$")
_FIELD_PATTERNS = {
    "cov": re.compile(r"\bcov:\s*(\d+)"),
    "ft": re.compile(r"\bft:\s*(\d+)"),
    "corp": re.compile(r"\bcorp:\s*(\d+)/(\d+)([a-zA-Z]*)"),
    "lim": re.compile(r"\blim:\s*(\d+)"),
    "eps": re.compile(r"\bexec/s:\s*(\d+)"),
    "rss": re.compile(r"\brss:\s*(\d+)([a-zA-Z]*)"),
}
_STAT_RE = re.compile(r"^stat::(?P<key>[a-z_]+):\s*(?P<value>[0-9.]+)\s*$")
_DONE_RE = re.compile(
    r"^Done\s+(?P<runs>\d+)\s+runs\s+in\s+(?P<seconds>\d+)\s+second"
)
_SIZE_UNITS = {"b": 1, "": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3, "tb": 1024**4}

MAX_LOG_LINE_CHARS = 4096
MAX_CAPTURED_LINES = 20_000
MAX_CAPTURED_CHARS = 1_000_000


def clip_log_line(line: str) -> str:
    if len(line) <= MAX_LOG_LINE_CHARS:
        return line
    return line[:MAX_LOG_LINE_CHARS] + " ...[truncated]"


class OutputBuffer:
    """Bounded line buffer for untrusted worker output."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self._chars = 0

    def append(self, line: str) -> str:
        clipped = clip_log_line(line)
        if (
            len(self.lines) >= MAX_CAPTURED_LINES
            or self._chars + len(clipped) + 1 > MAX_CAPTURED_CHARS
        ):
            if not self.lines or self.lines[-1] != "...[output truncated]":
                self.lines.append("...[output truncated]")
            return clipped
        self.lines.append(clipped)
        self._chars += len(clipped) + 1
        return clipped

    def text(self) -> str:
        return "\n".join(self.lines)


def _to_bytes(value: str, unit: str) -> int:
    return int(int(value) * _SIZE_UNITS.get(unit.lower(), 1))


class WorkerLogParser:
    """Incrementally parse libFuzzer output for one worker."""

    def __init__(self, *, max_timeline: int = 1500) -> None:
        self.timeline: list[dict] = []
        self.stats: dict[str, float] = {}
        self.done_runs: int | None = None
        self.done_seconds: int | None = None
        self.max_cov = 0
        self.max_ft = 0
        self.max_execs = 0
        self.max_corp_entries = 0
        self.max_corp_size = 0
        self.max_eps = 0
        self.last_eps = 0
        self.total_execs = 0
        self.total_new_units = 0.0
        self.max_peak_rss = 0.0
        self._attempt_active = False
        self._attempt_progress_max = 0
        self._exec_offset = 0
        self._attempt_avg_eps = 0.0
        self._line_count = 0
        self._max_timeline = max_timeline
        self._last_cov = 0
        self._last_ft = 0
        self._last_entries = 0
        self._last_size = 0
        self._last_eps = 0

    def start_attempt(self) -> None:
        """Mark the boundary before a new worker (re)start."""
        if self._attempt_active:
            self.finish_attempt()
        self._attempt_active = True

    def _current_attempt_execs(self) -> int:
        estimate = self._attempt_progress_max
        if "number_of_executed_units" in self.stats:
            estimate = max(estimate, int(self.stats["number_of_executed_units"]))
        if self.done_runs is not None:
            estimate = max(estimate, self.done_runs)
        return estimate

    def finish_attempt(self) -> None:
        """Accumulate this attempt's final stats instead of overwriting them."""
        attempt_execs = self._current_attempt_execs()
        self.total_execs += attempt_execs
        self._exec_offset += attempt_execs
        self.max_execs = max(self.max_execs, self.total_execs)
        if "new_units_added" in self.stats:
            self.total_new_units += self.stats["new_units_added"]
        if "peak_rss_mb" in self.stats:
            self.max_peak_rss = max(self.max_peak_rss, self.stats["peak_rss_mb"])
        avg = self.stats.get("average_exec_per_sec")
        if avg:
            self._attempt_avg_eps = max(self._attempt_avg_eps, avg)
        self.stats = {}
        self.done_runs = None
        self.done_seconds = None
        self._attempt_progress_max = 0
        self._attempt_active = False

    def feed(self, line: str, elapsed: float) -> None:
        self._line_count += 1
        m = _PROGRESS_RE.match(line.strip())
        if m:
            execs_in_attempt = int(m.group("execs"))
            execs = self._exec_offset + execs_in_attempt
            self._attempt_progress_max = max(self._attempt_progress_max, execs_in_attempt)
            rest = m.group("rest")
            cov_m = _FIELD_PATTERNS["cov"].search(rest)
            ft_m = _FIELD_PATTERNS["ft"].search(rest)
            corp_m = _FIELD_PATTERNS["corp"].search(rest)
            eps_m = _FIELD_PATTERNS["eps"].search(rest)
            cov = int(cov_m.group(1)) if cov_m else self._last_cov
            ft = int(ft_m.group(1)) if ft_m else self._last_ft
            if corp_m:
                entries = int(corp_m.group(1))
                size = _to_bytes(corp_m.group(2), corp_m.group(3))
            else:
                entries, size = self._last_entries, self._last_size
            eps = int(eps_m.group(1)) if eps_m else self._last_eps
            # A worker may be restarted after a crash; keep the cumulative
            # maxima monotonic so charts and summaries stay meaningful.
            cov = max(cov, self.max_cov)
            ft = max(ft, self.max_ft)
            entries = max(entries, self.max_corp_entries)
            size = max(size, self.max_corp_size)
            self._last_cov, self._last_ft = cov, ft
            self._last_entries, self._last_size = entries, size
            self._last_eps = eps
            self.max_cov = max(self.max_cov, cov)
            self.max_ft = max(self.max_ft, ft)
            self.max_execs = max(self.max_execs, execs)
            self.max_corp_entries = max(self.max_corp_entries, entries)
            self.max_corp_size = max(self.max_corp_size, size)
            self.max_eps = max(self.max_eps, eps)
            point = {
                "t": round(elapsed, 2),
                "execs": execs,
                "cov": cov,
                "ft": ft,
                "exec_per_sec": eps,
                "corpus_entries": entries,
                "corpus_bytes": size,
            }
            timeline = self.timeline
            if len(timeline) < self._max_timeline:
                timeline.append(point)
            elif timeline and timeline[-1]["t"] == point["t"]:
                timeline[-1] = point
            else:
                # thin older points to keep the timeline bounded
                self.timeline = timeline[::2]
                self.timeline.append(point)
            return
        sm = _STAT_RE.match(line.strip())
        if sm:
            try:
                self.stats[sm.group("key")] = float(sm.group("value"))
            except ValueError:
                pass
            return
        dm = _DONE_RE.match(line.strip())
        if dm:
            self.done_runs = int(dm.group("runs"))
            self.done_seconds = int(dm.group("seconds"))

    @property
    def execs(self) -> int:
        return self.total_execs + self._current_attempt_execs()

    def exec_per_sec_with(self, duration: float | None = None) -> int:
        if self.max_eps:
            return self.max_eps
        average = self.stats.get("average_exec_per_sec")
        if average:
            return int(average)
        if self._attempt_avg_eps:
            return int(self._attempt_avg_eps)
        if self.done_runs is not None and self.done_seconds:
            return int(self.done_runs / max(self.done_seconds, 1))
        if duration and duration > 0:
            # libFuzzer reports exec/s as 0 until a full second has elapsed;
            # crashes found within the first second would otherwise show 0.
            return int(self.execs / duration)
        return 0

    @property
    def exec_per_sec(self) -> int:
        return self.exec_per_sec_with()

    def as_dict(self, duration: float | None = None) -> dict:
        eps = self.exec_per_sec_with(duration)
        timeline = self.timeline
        if eps and any(point["exec_per_sec"] == 0 for point in timeline):
            timeline = [
                {**point, "exec_per_sec": eps} if point["exec_per_sec"] == 0 else point
                for point in timeline
            ]
        peak_values = [
            value
            for value in (self.max_peak_rss, self.stats.get("peak_rss_mb"))
            if value is not None
        ]
        peak_rss = max(peak_values) if peak_values else None
        if self.total_new_units or "new_units_added" in self.stats:
            new_units: float | None = self.total_new_units + self.stats.get("new_units_added", 0.0)
        else:
            new_units = None
        return {
            "execs": self.execs,
            "cov": self.max_cov,
            "ft": self.max_ft,
            "exec_per_sec": eps,
            "corpus_entries": self.max_corp_entries,
            "corpus_bytes": self.max_corp_size,
            "peak_rss_mb": peak_rss,
            "new_units_added": new_units,
            "timeline": timeline,
        }


@dataclass
class ExecResult:
    exit_code: int
    output: str
    timed_out: bool = False
    duration: float = 0.0


@dataclass
class WorkerSpec:
    target: TargetConfig
    worker_id: int
    seconds: int
    seed: int
    corpus_dir: Path
    out_dir: Path
    project_dir: Path
    harness_path: Path
    memory_bytes: int = 1024**3
    cpus: float = 2.0


class Backend:
    """Interface implemented by the Docker and local execution backends."""

    name: str = "base"

    def __init__(self, project_dir: Path, config) -> None:
        self.project_dir = Path(project_dir).resolve()
        self.config = config
        self.work_root = self.project_dir / ".fuzzkit" / ".work"
        self._log: Callable[[str], None] | None = None
        self._closed = False

    # -- lifecycle -----------------------------------------------------
    def prepare(self, log: Callable[[str], None] | None = None) -> None:  # pragma: no cover
        raise NotImplementedError

    @property
    def image_ref(self) -> str | None:  # pragma: no cover
        return None

    def stop(self) -> None:  # pragma: no cover
        pass

    def close(self) -> None:  # pragma: no cover
        pass

    # -- execution -----------------------------------------------------
    def fuzz(self, spec: WorkerSpec, on_line: Callable[[str], None]) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    def reproduce(
        self, target: TargetConfig, harness_path: Path, data: bytes, timeout_seconds: int
    ) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    def regress(
        self,
        target: TargetConfig,
        harness_path: Path,
        corpus_dir: Path,
        timeout_seconds: int,
        max_seconds: int = 300,
        artifacts_dir: Path | None = None,
    ) -> ExecResult:  # pragma: no cover
        raise NotImplementedError

    # -- helpers -------------------------------------------------------
    def make_work_dir(self, prefix: str) -> Path:
        import tempfile

        base = self.work_root / "tmp"
        base.mkdir(parents=True, exist_ok=True)
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
        path.chmod(0o777)
        return path

    def rss_limit_mb(self, memory_bytes: int | None = None) -> int:
        mem = memory_bytes or self.config.limits.memory_bytes
        mem_mb = max(1, int(mem / (1024 * 1024)))
        # Keep libFuzzer's RSS limit below the container memory limit so it
        # reports a clean OOM/artifact instead of Docker killing the container.
        return max(1, int(mem_mb * 0.8))
