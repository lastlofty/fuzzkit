"""Loading, validation and saving of ``fuzzkit.yaml``."""

from __future__ import annotations

import math
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import yaml

from fuzzkit.errors import FuzzkitError
from fuzzkit.util import parse_duration, parse_size

SUPPORTED_VERSION = 1
SUPPORTED_INPUTS = ("bytes", "str")
_PYTHON_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,2}$")


def _check_relative_path(value: Any, label: str) -> str:
    """Reject absolute paths, drive letters and ``..`` traversal."""
    if not isinstance(value, str) or not value.strip():
        raise FuzzkitError(f"{label} must be a non-empty relative path")
    normalized = value.replace("\\", "/")
    posix = PurePosixPath(normalized)
    windows = PureWindowsPath(value)
    if (
        posix.is_absolute()
        or windows.is_absolute()
        or bool(windows.drive)
        or ".." in posix.parts
    ):
        raise FuzzkitError(
            f"{label} must be a relative path inside the project directory, "
            f"got {value!r}"
        )
    return value


@dataclass
class TargetConfig:
    name: str
    entry: str  # "module:function" or "module:Class.method"
    harness: str  # path relative to project root, e.g. ".fuzzkit/targets/foo.py"
    input: str = "bytes"
    seeds: list[str] = field(default_factory=list)
    timeout_seconds: int = 30

    @property
    def module(self) -> str:
        return self.entry.split(":", 1)[0]

    @property
    def symbol(self) -> str:
        return self.entry.split(":", 1)[1]

    @property
    def is_method(self) -> bool:
        return "." in self.symbol

    @property
    def function_name(self) -> str:
        return self.symbol.rsplit(".", 1)[-1]

    def validate(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name
            or not self.name.replace("_", "").replace("-", "").isalnum()
        ):
            raise FuzzkitError(
                f"Target name {self.name!r} must be a non-empty identifier "
                "(letters, digits, '_' or '-')"
            )
        if not isinstance(self.entry, str) or not isinstance(self.harness, str):
            raise FuzzkitError(f"Target {self.name!r}: entry and harness must be strings")
        if ":" not in self.entry or self.entry.startswith(":") or self.entry.endswith(":"):
            raise FuzzkitError(
                f"Target {self.name!r}: entry must look like 'package.module:function' "
                f"or 'package.module:Class.method', got {self.entry!r}"
            )
        module, symbol = self.entry.split(":", 1)
        if not all(part.isidentifier() for part in module.split(".")):
            raise FuzzkitError(
                f"Target {self.name!r}: invalid module path {module!r} in entry"
            )
        if not all(part.isidentifier() for part in symbol.split(".")):
            raise FuzzkitError(
                f"Target {self.name!r}: invalid symbol {symbol!r} in entry"
            )
        if not self.harness:
            raise FuzzkitError(f"Target {self.name!r}: harness path is required")
        _check_relative_path(self.harness, f"Target {self.name!r}: harness")
        if not isinstance(self.seeds, list) or not all(
            isinstance(seed, str) for seed in self.seeds
        ):
            raise FuzzkitError(
                f"Target {self.name!r}: seeds must be a list of relative paths"
            )
        for seed in self.seeds:
            _check_relative_path(seed, f"Target {self.name!r}: seed")
        if self.input not in SUPPORTED_INPUTS:
            raise FuzzkitError(
                f"Target {self.name!r}: input must be one of {SUPPORTED_INPUTS}, got {self.input!r}"
            )
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int)
            or self.timeout_seconds <= 0
        ):
            raise FuzzkitError(
                f"Target {self.name!r}: timeout_seconds must be a positive integer"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entry": self.entry,
            "harness": self.harness,
            "input": self.input,
            "seeds": list(self.seeds),
            "timeout_seconds": self.timeout_seconds,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TargetConfig":
        if not isinstance(data, dict):
            raise FuzzkitError(f"Each target must be a mapping, got {type(data).__name__}")
        known = {"name", "entry", "harness", "input", "seeds", "timeout_seconds"}
        unknown = set(data) - known
        if unknown:
            raise FuzzkitError(
                f"Target {data.get('name', '?')!r}: unknown fields {sorted(unknown)}"
            )
        missing = [k for k in ("name", "entry", "harness") if not data.get(k)]
        if missing:
            raise FuzzkitError(f"Target is missing required fields: {', '.join(missing)}")
        for key in ("name", "entry", "harness"):
            if not isinstance(data[key], str):
                raise FuzzkitError(f"Target field {key!r} must be a string")
        seeds = data.get("seeds")
        if seeds is None:
            seeds = []
        if not isinstance(seeds, list) or not all(isinstance(s, str) for s in seeds):
            raise FuzzkitError(
                f"Target {data['name']!r}: seeds must be a list of paths"
            )
        input_kind = data.get("input", "bytes")
        if not isinstance(input_kind, str):
            raise FuzzkitError(f"Target {data['name']!r}: input must be a string")
        timeout = data.get("timeout_seconds", 30)
        target = cls(
            name=data["name"],
            entry=data["entry"],
            harness=data["harness"],
            input=input_kind,
            seeds=list(seeds),
            timeout_seconds=timeout,
        )
        target.validate()
        return target


@dataclass
class LimitsConfig:
    cpus: float = 2.0
    memory: str = "1g"
    time: str = "10m"
    workers: int = 4
    seed: int | None = None

    @property
    def time_seconds(self) -> int:
        return parse_duration(self.time, field="limits.time")

    @property
    def memory_bytes(self) -> int:
        return parse_size(self.memory, field="limits.memory")

    def validate(self) -> None:
        if (
            isinstance(self.cpus, bool)
            or not isinstance(self.cpus, (int, float))
            or not math.isfinite(self.cpus)
            or self.cpus <= 0
        ):
            raise FuzzkitError(f"limits.cpus must be a positive number, got {self.cpus!r}")
        if not isinstance(self.memory, str):
            raise FuzzkitError(f"limits.memory must be a string like '512m', got {self.memory!r}")
        if not isinstance(self.time, str):
            raise FuzzkitError(f"limits.time must be a string like '10m', got {self.time!r}")
        parse_size(self.memory, field="limits.memory")
        parse_duration(self.time, field="limits.time")
        if isinstance(self.workers, bool) or not isinstance(self.workers, int) or self.workers < 1:
            raise FuzzkitError(f"limits.workers must be a positive integer, got {self.workers!r}")
        if self.seed is not None and (isinstance(self.seed, bool) or not isinstance(self.seed, int)):
            raise FuzzkitError(f"limits.seed must be an integer, got {self.seed!r}")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "cpus": self.cpus,
            "memory": self.memory,
            "time": self.time,
            "workers": self.workers,
        }
        if self.seed is not None:
            data["seed"] = self.seed
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "LimitsConfig":
        data = data or {}
        if not isinstance(data, dict):
            raise FuzzkitError("limits must be a mapping")
        unknown = set(data) - {"cpus", "memory", "time", "workers", "seed"}
        if unknown:
            raise FuzzkitError(f"limits: unknown fields {sorted(unknown)}")
        limits = cls(
            cpus=data.get("cpus", 2.0),
            memory=data.get("memory", "1g"),
            time=data.get("time", "10m"),
            workers=data.get("workers", 4),
            seed=data.get("seed"),
        )
        limits.validate()
        return limits


@dataclass
class SanitizersConfig:
    asan: bool = False
    ubsan: bool = False

    def validate(self) -> None:
        if not isinstance(self.asan, bool) or not isinstance(self.ubsan, bool):
            raise FuzzkitError("sanitizers.asan and sanitizers.ubsan must be booleans")

    def to_dict(self) -> dict[str, Any]:
        return {"asan": self.asan, "ubsan": self.ubsan}

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "SanitizersConfig":
        data = data or {}
        if not isinstance(data, dict):
            raise FuzzkitError("sanitizers must be a mapping")
        unknown = set(data) - {"asan", "ubsan"}
        if unknown:
            raise FuzzkitError(f"sanitizers: unknown fields {sorted(unknown)}")
        cfg = cls(asan=data.get("asan", False), ubsan=data.get("ubsan", False))
        cfg.validate()
        return cfg


@dataclass
class FuzzkitConfig:
    version: int = SUPPORTED_VERSION
    python: str = "3.12"
    targets: list[TargetConfig] = field(default_factory=list)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    sanitizers: SanitizersConfig = field(default_factory=SanitizersConfig)

    def validate(self) -> None:
        if self.version != SUPPORTED_VERSION:
            raise FuzzkitError(
                f"Unsupported fuzzkit.yaml version {self.version!r} "
                f"(this fuzzkit understands version {SUPPORTED_VERSION})"
            )
        if not isinstance(self.python, str) or not _PYTHON_VERSION_RE.fullmatch(
            self.python
        ):
            raise FuzzkitError(
                "python must be a version string like '3.12' "
                f"(no tags, whitespace or extra text), got {self.python!r}"
            )
        if not self.targets:
            raise FuzzkitError("fuzzkit.yaml defines no targets")
        seen: set[str] = set()
        for target in self.targets:
            target.validate()
            if target.name in seen:
                raise FuzzkitError(f"Duplicate target name: {target.name!r}")
            seen.add(target.name)
        self.limits.validate()
        self.sanitizers.validate()

    def get_target(self, name: str) -> TargetConfig:
        for target in self.targets:
            if target.name == name:
                return target
        known = ", ".join(t.name for t in self.targets) or "<none>"
        raise FuzzkitError(f"Unknown target {name!r}. Known targets: {known}")

    def select_targets(self, names: list[str] | None) -> list[TargetConfig]:
        if not names:
            return list(self.targets)
        return [self.get_target(name) for name in names]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "python": self.python,
            "targets": [t.to_dict() for t in self.targets],
            "limits": self.limits.to_dict(),
            "sanitizers": self.sanitizers.to_dict(),
        }

    def to_yaml(self) -> str:
        body = yaml.safe_dump(
            self.to_dict(), sort_keys=False, allow_unicode=True, default_flow_style=False
        )
        header = (
            "# fuzzkit configuration. Edit freely: targets, limits, seeds.\n"
            "# Run `fuzzkit run` to fuzz the targets below.\n"
        )
        return header + body

    def save(self, path: Path) -> None:
        self.validate()
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(self.to_yaml())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FuzzkitConfig":
        if not isinstance(data, dict):
            raise FuzzkitError("fuzzkit.yaml must contain a mapping at the top level")
        known = {"version", "python", "targets", "limits", "sanitizers"}
        unknown = set(data) - known
        if unknown:
            raise FuzzkitError(f"fuzzkit.yaml: unknown top-level fields {sorted(unknown)}")
        raw_targets = data.get("targets") or []
        if not isinstance(raw_targets, list):
            raise FuzzkitError("fuzzkit.yaml: targets must be a list")
        cfg = cls(
            version=data.get("version", SUPPORTED_VERSION),
            python=data.get("python", "3.12"),
            targets=[TargetConfig.from_dict(t) for t in raw_targets],
            limits=LimitsConfig.from_dict(data.get("limits")),
            sanitizers=SanitizersConfig.from_dict(data.get("sanitizers")),
        )
        cfg.validate()
        return cfg

    @classmethod
    def load(cls, path: Path) -> "FuzzkitConfig":
        if not path.exists():
            raise FuzzkitError(
                f"{path} not found. Run `fuzzkit init` first to create it."
            )
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise FuzzkitError(f"Could not read {path}: {exc}") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise FuzzkitError(f"Could not parse {path}: {exc}") from exc
        if data is None:
            raise FuzzkitError(f"{path} is empty")
        return cls.from_dict(data)
