"""Small helpers shared across fuzzkit modules."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fuzzkit.errors import FuzzkitError

_DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([smhdw])", re.IGNORECASE)
_DURATION_FACTORS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([kmgt]?)i?b?$", re.IGNORECASE)
_SIZE_FACTORS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}


def utcnow() -> str:
    """Current UTC time as an ISO-8601 string with a trailing ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(text: str) -> str:
    """Turn arbitrary text into a DNS-label-ish slug."""
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", text.strip()).strip("-._")
    return slug.lower() or "project"


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def short_hash(data: bytes | str, length: int = 8) -> str:
    return sha256_hex(data)[:length]


def random_token(length: int = 4) -> str:
    return secrets.token_hex((length + 1) // 2)[:length]


def parse_duration(value: int | float | str, *, field: str = "time") -> int:
    """Parse ``"10m"`` / ``"1h30m"`` / ``"45s"`` / ``180`` into seconds."""
    if isinstance(value, bool):
        raise FuzzkitError(f"Invalid {field}: {value!r}")
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value <= 0:
            raise FuzzkitError(f"{field} must be positive, got {value!r}")
        return max(1, int(value))
    if not isinstance(value, str):
        raise FuzzkitError(f"Invalid {field}: {value!r}")
    text = value.strip().lower()
    if not text:
        raise FuzzkitError(f"Invalid {field}: empty value")
    if text.isdigit():
        seconds = int(text)
    else:
        matches = _DURATION_RE.findall(text)
        consumed = "".join(f"{n}{u}" for n, u in matches).replace(" ", "")
        if not matches or consumed != text.replace(" ", ""):
            raise FuzzkitError(
                f"Invalid {field}: {value!r} (expected e.g. '30s', '10m', '1h30m')"
            )
        seconds = int(sum(float(n) * _DURATION_FACTORS[u.lower()] for n, u in matches))
    if seconds <= 0:
        raise FuzzkitError(f"{field} must be positive, got {value!r}")
    return seconds


def human_duration(seconds: int | float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s" if sec else f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


def format_duration_compact(seconds: int | float) -> str:
    return human_duration(seconds)


def parse_size(value: int | str, *, field: str = "memory") -> int:
    """Parse ``"1g"`` / ``"512m"`` / ``"256mb"`` / ``1048576`` into bytes."""
    if isinstance(value, bool):
        raise FuzzkitError(f"Invalid {field}: {value!r}")
    if isinstance(value, int):
        if value <= 0:
            raise FuzzkitError(f"{field} must be positive, got {value!r}")
        return value
    if not isinstance(value, str):
        raise FuzzkitError(f"Invalid {field}: {value!r}")
    m = _SIZE_RE.match(value.strip())
    if not m:
        raise FuzzkitError(f"Invalid {field}: {value!r} (expected e.g. '1g', '512m')")
    number, unit = m.groups()
    result = int(float(number) * _SIZE_FACTORS[unit.lower()])
    if result <= 0:
        raise FuzzkitError(f"{field} must be positive, got {value!r}")
    return result


def parse_seed(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise FuzzkitError(f"Invalid seed: {value!r}") from exc


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, ensure_ascii=False, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def prepare_writable_dir(path: Path) -> Path:
    """Create a directory and make it writable for container users (non-root uid)."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o777)
    except OSError:  # pragma: no cover - e.g. exotic filesystems
        pass
    return path


def safe_name(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._") or "item"


def relative_to_root(path: str | Path, root: str | Path) -> str | None:
    """Return *path* relative to *root* (POSIX style) or ``None`` if outside."""
    try:
        rel = Path(path).resolve().relative_to(Path(root).resolve())
    except (ValueError, OSError):
        return None
    return rel.as_posix()
