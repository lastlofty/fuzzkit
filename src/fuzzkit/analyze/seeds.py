"""Build a starting corpus from test fixtures and literals in tests."""

from __future__ import annotations

import ast
import shutil
from dataclasses import dataclass
from pathlib import Path

from fuzzkit.analyze.candidates import SKIP_DIRS, Candidate
from fuzzkit.errors import FuzzkitError
from fuzzkit.paths import Workspace
from fuzzkit.util import safe_name, sha256_hex

MAX_FIXTURE_BYTES = 64 * 1024
MAX_LITERAL_BYTES = 4 * 1024
MAX_FIXTURES_PER_TARGET = 8
MAX_LITERALS_PER_TARGET = 16

_EXCLUDED_SUFFIXES = {
    ".py",
    ".pyc",
    ".pyo",
    ".pyi",
    ".md",
    ".rst",
    ".toml",
    ".lock",
    ".cfg",
    ".egg-info",
}
_FIXTURE_DIR_NAMES = {"tests", "test", "testdata", "test_data", "fixtures", "data"}


@dataclass
class _Fixture:
    path: Path
    data: bytes
    label: str


@dataclass
class _Literal:
    data: bytes
    label: str


def _iter_fixture_files(root: Path) -> list[Path]:
    files: list[Path] = []
    root = root.resolve()
    for path in sorted(root.rglob("*")):
        # Never follow symlinks: a fixture link could copy host files that
        # live outside the project into the committed seed corpus.
        if path.is_symlink() or not path.is_file():
            continue
        try:
            resolved = path.resolve()
            rel = resolved.relative_to(root)
        except (ValueError, OSError):
            continue
        if len(rel.parts) > 6:
            continue
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts[:-1]):
            continue
        if not any(part.lower() in _FIXTURE_DIR_NAMES for part in rel.parts[:-1]):
            continue
        if path.suffix.lower() in _EXCLUDED_SUFFIXES or path.name.startswith("."):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size <= 0 or size > MAX_FIXTURE_BYTES:
            continue
        files.append(path)
    return files


def _load_fixtures(root: Path) -> list[_Fixture]:
    fixtures: list[_Fixture] = []
    root = root.resolve()
    for path in _iter_fixture_files(root):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        fixtures.append(_Fixture(path=path, data=data, label=path.relative_to(root).as_posix()))
    return fixtures


def _iter_test_files(root: Path) -> list[Path]:
    result: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel.parts[:-1]):
            continue
        is_test = path.name.startswith("test_") or path.name.endswith("_test.py")
        in_tests = bool(rel.parts) and rel.parts[0] in {"tests", "test"}
        if (is_test or in_tests) and path.name != "conftest.py":
            result.append(path)
    return result


def _literal_value(node: ast.AST) -> bytes | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            data = node.value.encode("utf-8", errors="surrogatepass")
        elif isinstance(node.value, bytes):
            data = node.value
        else:
            return None
        if 0 < len(data) <= MAX_LITERAL_BYTES:
            return data
    return None


def _call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _collect_literals(root: Path, function_name: str) -> list[_Literal]:
    literals: list[_Literal] = []
    seen: set[str] = {sha256_hex(b"")}
    for path in _iter_test_files(root):
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (SyntaxError, UnicodeDecodeError, OSError, ValueError):
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or _call_name(node) != function_name:
                continue
            candidates: list[bytes] = []
            for arg in node.args:
                value = _literal_value(arg)
                if value is not None:
                    candidates.append(value)
            for kw in node.keywords:
                if kw.arg is not None:
                    value = _literal_value(kw.value)
                    if value is not None:
                        candidates.append(value)
            for index, value in enumerate(candidates):
                digest = sha256_hex(value)
                if digest in seen:
                    continue
                seen.add(digest)
                literals.append(
                    _Literal(data=value, label=f"literal-{len(literals):02d}-{rel.replace('/', '_')}-{index}")
                )
                if len(literals) >= MAX_LITERALS_PER_TARGET:
                    return literals
    return literals


def _relevance(candidate: Candidate, fixture: _Fixture) -> int:
    label = fixture.label.lower()
    score = 0
    names = {
        candidate.function_name.lower(),
        candidate.module.rsplit(".", 1)[-1].lower(),
    }
    if candidate.class_name:
        names.add(candidate.class_name.lower())
    for name in names:
        if name and name in label:
            score += 3
        for token in name.split("_"):
            if len(token) >= 3 and token in label:
                score += 1
    return score


def seed_items(root: Path, candidate: Candidate) -> list[tuple[str, bytes]]:
    """Return ``(file_name, content)`` seed pairs for one target."""
    if candidate.kind == "http":
        # HTTP harnesses synthesize a structured request from fuzzer bytes;
        # raw document fixtures are not meaningful starting points.
        return []
    root = Path(root).resolve()
    items: list[tuple[str, bytes]] = []
    seen: set[str] = set()

    for literal in _collect_literals(root, candidate.function_name):
        digest = sha256_hex(literal.data)
        if digest in seen:
            continue
        seen.add(digest)
        items.append((safe_name(literal.label), literal.data))

    fixtures = _load_fixtures(root)
    ranked = sorted(
        fixtures,
        key=lambda f: (-_relevance(candidate, f), len(f.data), f.label),
    )
    added = 0
    for fixture in ranked:
        if added >= MAX_FIXTURES_PER_TARGET:
            break
        digest = sha256_hex(fixture.data)
        if digest in seen:
            continue
        if fixture.label.startswith("examples/") and added > 0:
            continue
        seen.add(digest)
        stem = safe_name(Path(fixture.label).name)
        items.append((f"fixture-{stem}", fixture.data))
        added += 1
    return items


def clear_seeds(workspace: Workspace) -> None:
    """Remove the generated seed directory (never following a symlink)."""
    seeds_dir = workspace.seeds_dir
    if seeds_dir.is_symlink():
        seeds_dir.unlink()
    elif seeds_dir.exists():
        shutil.rmtree(seeds_dir)


def write_seeds(workspace: Workspace, candidates: list[Candidate]) -> dict[str, list[str]]:
    """Write seed files for each candidate and return relative paths per target."""
    for candidate in candidates:
        if not candidate.name or candidate.name != safe_name(candidate.name):
            raise FuzzkitError(f"Unsafe target name for seeds: {candidate.name!r}")
    # Rebuild from scratch so seeds from a previous configuration (including
    # targets that no longer exist) do not linger after ``init --force``.
    clear_seeds(workspace)
    result: dict[str, list[str]] = {}
    for candidate in candidates:
        target_dir = workspace.target_seeds_dir(candidate.name)
        target_dir.mkdir(parents=True, exist_ok=True)
        rel_paths: list[str] = []
        used_names: set[str] = set()
        for name, data in seed_items(workspace.root, candidate):
            candidate_name = name
            if candidate_name in used_names:
                candidate_name = f"{name}-{sha256_hex(data)[:8]}"
            # Windows-hostile characters are already stripped by safe_name
            used_names.add(candidate_name)
            path = target_dir / candidate_name
            path.write_bytes(data)
            rel_paths.append(f".fuzzkit/seeds/{candidate.name}/{candidate_name}")
        result[candidate.name] = rel_paths
    return result
