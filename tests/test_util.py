from pathlib import Path

import pytest

from fuzzkit.errors import FuzzkitError
from fuzzkit.util import (
    human_duration,
    parse_duration,
    parse_seed,
    parse_size,
    prepare_writable_dir,
    random_token,
    read_json,
    relative_to_root,
    safe_name,
    sha256_hex,
    short_hash,
    slugify,
    utcnow,
    write_json,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (30, 30),
        (2.9, 2),
        ("30s", 30),
        ("10m", 600),
        ("1h", 3600),
        ("1h30m", 5400),
        ("2d", 172800),
        ("1w", 604800),
        (" 45s ", 45),
        ("1m30s", 90),
        ("60", 60),
    ],
)
def test_parse_duration_ok(value, expected):
    assert parse_duration(value) == expected


@pytest.mark.parametrize("value", [0, -5, "0s", "-1m", "", "abc", "10x", "1m2", "10 s 5"])
def test_parse_duration_invalid(value):
    with pytest.raises(FuzzkitError):
        parse_duration(value)


def test_parse_duration_bool_rejected():
    with pytest.raises(FuzzkitError):
        parse_duration(True)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1g", 1024**3),
        ("512m", 512 * 1024**2),
        ("256mb", 256 * 1024**2),
        ("64k", 64 * 1024),
        ("1GiB", 1024**3),
        (1048576, 1048576),
        ("1.5g", int(1.5 * 1024**3)),
    ],
)
def test_parse_size_ok(value, expected):
    assert parse_size(value) == expected


@pytest.mark.parametrize("value", [0, -1, "0m", "1x", "", "gb", True])
def test_parse_size_invalid(value):
    with pytest.raises(FuzzkitError):
        parse_size(value)


def test_human_duration():
    assert human_duration(0) == "0s"
    assert human_duration(59) == "59s"
    assert human_duration(60) == "1m"
    assert human_duration(61) == "1m01s"
    assert human_duration(3660) == "1h01m"


def test_parse_seed():
    assert parse_seed(None) is None
    assert parse_seed("42") == 42
    with pytest.raises(FuzzkitError):
        parse_seed("nope")


def test_slugify_and_safe_name():
    assert slugify("My Project!") == "my-project"
    assert slugify("  ") == "project"
    assert safe_name("a/b c.py") == "a_b_c.py"
    assert safe_name("..") == "item"


def test_hashes_and_tokens():
    assert sha256_hex("abc") == sha256_hex(b"abc")
    assert len(sha256_hex("abc")) == 64
    assert short_hash("abc", 8) == sha256_hex("abc")[:8]
    token = random_token(6)
    assert len(token) == 6
    assert int(token, 16) >= 0


def test_utcnow_format():
    value = utcnow()
    assert value.endswith("Z")
    assert value.count("T") == 1
    assert len(value) == 20


def test_json_roundtrip(tmp_path: Path):
    path = tmp_path / "nested" / "data.json"
    write_json(path, {"a": [1, "два", None], "b": True})
    assert read_json(path) == {"a": [1, "два", None], "b": True}
    assert read_json(tmp_path / "missing.json", default={}) == {}
    # No temp files left behind
    assert [p.name for p in path.parent.iterdir()] == ["data.json"]


def test_prepare_writable_dir(tmp_path: Path):
    path = tmp_path / "a" / "b"
    prepare_writable_dir(path)
    assert path.is_dir()
    assert path.stat().st_mode & 0o777 == 0o777


def test_relative_to_root(tmp_path: Path):
    root = tmp_path / "root"
    nested = root / "src" / "x.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("")
    assert relative_to_root(nested, root) == "src/x.py"
    outside = tmp_path / "other.py"
    outside.write_text("")
    assert relative_to_root(outside, root) is None


def test_parse_duration_rejects_non_finite_floats():

    import pytest

    from fuzzkit.errors import FuzzkitError
    from fuzzkit.util import parse_duration

    for value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(FuzzkitError):
            parse_duration(value)
    assert parse_duration(0.5) == 1
    assert parse_duration(2.9) == 2


def test_workspace_component_paths_reject_traversal(tmp_path: Path):
    from fuzzkit.paths import Workspace

    workspace = Workspace(tmp_path)
    for method, bad in (
        (workspace.run_dir, "../escape"),
        (workspace.run_dir, "a/b"),
        (workspace.target_corpus_dir, ".."),
        (workspace.target_seeds_dir, "a\\b"),
        (workspace.set_latest_run, "bad/id"),
    ):
        with pytest.raises(FuzzkitError, match="Unsafe"):
            method(bad)
