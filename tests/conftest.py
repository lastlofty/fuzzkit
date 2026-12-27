"""Shared pytest fixtures for the fuzzkit test suite."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "vulnerable-parser"


@pytest.fixture
def demo_copy(tmp_path: Path) -> Path:
    """A writable copy of the seeded-bug example repository."""
    dest = tmp_path / "vulnerable-parser"
    shutil.copytree(
        DEMO_DIR,
        dest,
        ignore=shutil.ignore_patterns(
            "__pycache__", ".fuzzkit", "fuzzkit.yaml", ".pytest_cache", "*.pyc"
        ),
    )
    return dest


SAMPLE_CODEC = '''\
"""Sample codec module used by tests."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

__all__ = ["decode", "helper"]

MAGIC = b"OK"


class CodecError(ValueError):
    pass


def decode(data: bytes) -> str:
    """Decode bytes; raises CodecError on bad input."""
    if not data:
        raise CodecError("empty")
    if not data.startswith(MAGIC):
        raise CodecError("bad magic")
    return data[len(MAGIC):].decode("utf-8")


def helper(value: int = 0) -> int:
    return value * 2


def _private_parse(data: bytes) -> bytes:
    return data


async def fetch(data: bytes) -> bytes:
    return data


def reads_file(path: str) -> str:
    with open(path) as fh:
        return fh.read()


def no_annotation(data):
    return data


def fanned(
    raw: bytes,
    text: str,
    flag: bool,
    mapping: dict[str, int],
    items: list[bytes],
    maybe: Optional[int] = None,
) -> int:
    return len(raw) + len(text) + int(flag) + len(mapping) + len(items) + (maybe or 0)
'''


@pytest.fixture
def sample_project(tmp_path: Path) -> Path:
    """A minimal src-layout project with one fuzzable module."""
    root = tmp_path / "sample"
    (root / "src" / "mylib").mkdir(parents=True)
    (root / "src" / "mylib" / "__init__.py").write_text(
        "from mylib.codec import CodecError, decode, helper\n", encoding="utf-8"
    )
    (root / "src" / "mylib" / "codec.py").write_text(SAMPLE_CODEC, encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_codec.py").write_text(
        "from mylib.codec import decode\n\n"
        "def test_decode():\n"
        "    assert decode(b'OKhi') == 'hi'\n",
        encoding="utf-8",
    )
    (root / "tests" / "fixtures").mkdir()
    (root / "tests" / "fixtures" / "valid.bin").write_bytes(b"OKfixture-data")
    (root / "tests" / "fixtures" / "notes.md").write_text("not a fixture", encoding="utf-8")
    return root
