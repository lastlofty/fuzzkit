from pathlib import Path

from fuzzkit.analyze.candidates import discover
from fuzzkit.analyze.seeds import seed_items, write_seeds
from fuzzkit.paths import Workspace


def _candidate(root: Path, name: str):
    candidates, _ = discover(root)
    return {c.function_name: c for c in candidates}[name]


def test_seed_items_literals_and_fixtures(sample_project: Path):
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    names = [name for name, _ in items]
    values = [data for _, data in items]
    assert values[0] == b"OKhi"
    assert b"OKfixture-data" in values
    assert not any(name.endswith(".md") for name in names)  # notes.md ignored
    assert len(names) == len(set(names))
    # Literal labels mention where they came from
    assert "test_codec" in names[0]


def test_seed_items_deduplicates(sample_project: Path):
    (sample_project / "tests" / "fixtures" / "dup.bin").write_bytes(b"OKfixture-data")
    (sample_project / "tests" / "fixtures" / "dup2.bin").write_bytes(b"OKfixture-data")
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    values = [data for _, data in items]
    assert values.count(b"OKfixture-data") == 1


def test_seed_items_excludes_empty_and_oversized_fixtures(sample_project: Path):
    fixtures = sample_project / "tests" / "fixtures"
    (fixtures / "empty.bin").write_bytes(b"")
    (fixtures / "huge.bin").write_bytes(b"x" * (64 * 1024 + 1))
    (fixtures / ".hidden.bin").write_bytes(b"hidden")
    (fixtures / "__init__.py").write_bytes(b"not a fixture")
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    values = [data for _, data in items]
    assert b"" not in values
    assert b"x" * (64 * 1024 + 1) not in values
    assert all(b"hidden" != v for v in values)


def test_seed_items_prefers_relevant_fixture_names(sample_project: Path):
    fixtures = sample_project / "tests" / "fixtures"
    (fixtures / "codec_sample.bin").write_bytes(b"relevant")
    (fixtures / "zzz_other.bin").write_bytes(b"unrelated")
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    values = [data for _, data in items]
    assert values.index(b"relevant") < values.index(b"unrelated")


def test_seed_items_limits_fixture_count(sample_project: Path):
    fixtures = sample_project / "tests" / "fixtures"
    for i in range(12):
        (fixtures / f"extra-{i:02d}.bin").write_bytes(f"payload-{i}".encode())
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    fixture_items = [(n, v) for n, v in items if n.startswith("fixture-")]
    assert len(fixture_items) <= 8


def test_seed_items_collects_keyword_literals_and_dedupes(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes = b'') -> int:\n    return len(data)\n"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_mod.py").write_text(
        "from mod import parse\n"
        "parse(data=b'one')\n"
        "parse(b'two')\n"
        "parse(b'one')\n"
    )
    items = seed_items(tmp_path, _candidate(tmp_path, "parse"))
    assert [v for _, v in items] == [b"one", b"two"]


def test_write_seeds(sample_project: Path):
    candidates, _ = discover(sample_project)
    from fuzzkit.analyze.candidates import assign_unique_names

    chosen = assign_unique_names(candidates)
    workspace = Workspace(sample_project)
    result = write_seeds(workspace, chosen)
    assert set(result) == {c.name for c in chosen}
    for name, rel_paths in result.items():
        assert rel_paths, name
        for rel in rel_paths:
            assert rel.startswith(f".fuzzkit/seeds/{name}/")
            path = sample_project / rel
            assert path.is_file()
            assert path.stat().st_size > 0
            assert path.parent == workspace.target_seeds_dir(name)


def test_seed_items_skips_symlinked_fixtures(sample_project: Path, tmp_path: Path):
    outside = tmp_path / "outside-secret.bin"
    outside.write_bytes(b"top-secret-host-data")
    link = sample_project / "tests" / "fixtures" / "escape.bin"
    link.symlink_to(outside)
    items = seed_items(sample_project, _candidate(sample_project, "decode"))
    values = [data for _, data in items]
    assert b"top-secret-host-data" not in values


def test_seed_items_reads_non_utf8_test_files(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes) -> int:\n    return len(data)\n", encoding="utf-8"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\n# caf\xe9\nfrom mod import parse\nparse('caf\xe9')\n"
    )
    (tests / "test_bom.py").write_bytes(
        "\ufefffrom mod import parse\nparse('bom')\n".encode("utf-8")
    )
    items = seed_items(tmp_path, _candidate(tmp_path, "parse"))
    values = [data for _, data in items]
    assert "café".encode("utf-8") in values
    assert b"bom" in values


def test_write_seeds_rebuilds_directory_and_ignores_symlinks(sample_project: Path, tmp_path: Path):
    from fuzzkit.analyze.candidates import assign_unique_names

    candidates, _ = discover(sample_project)
    chosen = assign_unique_names(candidates)
    workspace = Workspace(sample_project)
    write_seeds(workspace, chosen)
    stale = workspace.target_seeds_dir("decode") / "stale.bin"
    stale.write_bytes(b"stale")
    write_seeds(workspace, chosen)
    assert not stale.exists()

    # A symlinked seed directory must not be followed or deleted through.
    external = tmp_path / "external"
    external.mkdir()
    marker = external / "keep-me.txt"
    marker.write_text("keep", encoding="utf-8")
    import shutil

    shutil.rmtree(workspace.target_seeds_dir("decode"))
    workspace.target_seeds_dir("decode").symlink_to(external)
    write_seeds(workspace, chosen)
    assert not workspace.target_seeds_dir("decode").is_symlink()
    assert workspace.target_seeds_dir("decode").is_dir()
    assert marker.read_text(encoding="utf-8") == "keep"
    assert not (workspace.target_seeds_dir("decode") / "keep-me.txt").exists()


def test_write_seeds_rejects_unsafe_target_names(sample_project: Path):
    import pytest

    from fuzzkit.analyze.candidates import assign_unique_names
    from fuzzkit.errors import FuzzkitError

    candidates, _ = discover(sample_project)
    chosen = assign_unique_names(candidates)
    chosen[0].name = "../escape"
    with pytest.raises(FuzzkitError, match="Unsafe target name"):
        write_seeds(Workspace(sample_project), chosen)
    # Nothing was written outside or inside the seeds directory.
    assert not (sample_project / ".fuzzkit" / "seeds").exists()


def test_seed_literals_ignore_symlinked_test_files(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes) -> int:\n    return len(data)\n", encoding="utf-8"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    outside = tmp_path.parent / f"{tmp_path.name}-outside-test.py"
    outside.write_text("parse(b'host-only-literal')\n", encoding="utf-8")
    try:
        (tests / "test_link.py").symlink_to(outside)
        items = seed_items(tmp_path, _candidate(tmp_path, "parse"))
        assert all(data != b"host-only-literal" for _, data in items)
    finally:
        outside.unlink(missing_ok=True)


def test_seed_items_skips_http_candidates(tmp_path: Path):
    (tmp_path / "web.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n", encoding="utf-8"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "fixtures").mkdir()
    (tests / "fixtures" / "payload.json").write_bytes(b'{"a": 1}')
    candidate = next(c for c in discover(tmp_path)[0] if c.kind == "http")
    assert seed_items(tmp_path, candidate) == []
