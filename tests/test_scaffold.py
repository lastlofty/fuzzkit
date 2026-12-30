from pathlib import Path

import pytest

from fuzzkit.config import FuzzkitConfig
from fuzzkit.errors import FuzzkitError
from fuzzkit.scaffold import init_project


def test_init_creates_config_harnesses_and_seeds(sample_project: Path):
    result = init_project(sample_project)
    assert [c.name for c in result.candidates] == ["decode", "helper", "fetch"]
    assert result.seed_counts["decode"] >= 2
    assert "helper" in result.seed_counts
    assert result.warnings  # excluded functions are reported

    config_path = sample_project / "fuzzkit.yaml"
    assert config_path.is_file()
    config = FuzzkitConfig.load(config_path)
    assert [t.name for t in config.targets] == ["decode", "helper", "fetch"]
    assert config.targets[0].entry == "mylib.codec:decode"
    assert config.targets[0].harness == ".fuzzkit/targets/decode.py"
    assert config.targets[0].input == "bytes"
    assert config.targets[0].timeout_seconds == 30
    assert config.targets[0].seeds
    assert all((sample_project / s).is_file() for s in config.targets[0].seeds)

    harness = sample_project / ".fuzzkit/targets/decode.py"
    assert harness.is_file()
    text = harness.read_text(encoding="utf-8")
    assert "from mylib.codec import (" in text
    assert "decode as _fuzzkit_target," in text
    assert "CodecError as _FuzzkitExpected0," in text
    assert "_fuzzkit_atheris.Fuzz()" in text
    compile(text, str(harness), "exec")

    gitignore = (sample_project / ".fuzzkit" / ".gitignore").read_text(encoding="utf-8")
    for entry in ("runs/", "crashes/", "corpus/", ".build/", ".work/", "latest_run"):
        assert entry in gitignore
    rules = [line.strip() for line in gitignore.splitlines() if line.strip() and not line.startswith("#")]
    assert "targets/" not in rules
    assert "seeds/" not in rules


def test_init_refuses_to_overwrite_without_force(sample_project: Path):
    init_project(sample_project)
    config = sample_project / "fuzzkit.yaml"
    original = config.read_text(encoding="utf-8")
    config.write_text(original + "# marker\n", encoding="utf-8")
    with pytest.raises(FuzzkitError, match="already exists"):
        init_project(sample_project)
    assert config.read_text(encoding="utf-8").endswith("# marker\n")
    init_project(sample_project, force=True)
    assert "# marker" not in config.read_text(encoding="utf-8")


def test_init_force_rewrites_harness(sample_project: Path):
    init_project(sample_project)
    harness = sample_project / ".fuzzkit/targets/decode.py"
    harness.write_text("# edited by hand\n", encoding="utf-8")
    init_project(sample_project, force=True)
    assert "_fuzzkit_atheris.Setup" in harness.read_text(encoding="utf-8")


def test_init_without_seeds(sample_project: Path):
    result = init_project(sample_project, with_seeds=False)
    assert result.seed_counts == {}
    config = FuzzkitConfig.load(sample_project / "fuzzkit.yaml")
    assert all(t.seeds == [] for t in config.targets)
    assert not (sample_project / ".fuzzkit" / "seeds").exists()


def test_init_max_targets(sample_project: Path):
    result = init_project(sample_project, max_targets=1)
    assert [c.name for c in result.candidates] == ["decode"]
    assert len(result.config.targets) == 1
    assert not (sample_project / ".fuzzkit/targets/helper.py").exists()
    with pytest.raises(FuzzkitError, match="max-targets"):
        init_project(sample_project, max_targets=0, force=True)


def test_init_no_candidates_explains_why(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def gen(data: bytes):\n    yield data\n"
        "def _hidden(data: bytes) -> bytes:\n    return data\n"
    )
    with pytest.raises(FuzzkitError) as info:
        init_project(tmp_path)
    message = str(info.value)
    assert "No fuzzable functions found" in message
    assert "generator" in message
    assert "private" in message
    assert not (tmp_path / "fuzzkit.yaml").exists()


def test_init_generates_async_harness(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "async def fetch(data: bytes) -> bytes:\n    return data\n"
    )
    result = init_project(tmp_path)
    assert [c.name for c in result.candidates] == ["fetch"]
    harness = (tmp_path / ".fuzzkit/targets/fetch.py").read_text(encoding="utf-8")
    assert "import asyncio as _fuzzkit_asyncio" in harness
    assert "_fuzzkit_asyncio.run(_fuzzkit_target(arg0))" in harness
    compile(harness, "harness.py", "exec")


def test_init_missing_directory(tmp_path: Path):
    with pytest.raises(FuzzkitError, match="does not exist"):
        init_project(tmp_path / "nope")


def test_init_on_demo_repo(demo_copy: Path):
    result = init_project(demo_copy)
    names = [c.name for c in result.candidates]
    assert set(names) == {"decode-escapes", "parse-packet"}
    entries = {c.entry for c in result.candidates}
    assert entries == {"vulnparser.parser:decode_escapes", "vulnparser.parser:parse_packet"}
    for candidate in result.candidates:
        assert candidate.expected_exceptions == ["ParseError", "ProtocolError"]
        assert result.seed_counts[candidate.name] >= 4
        source = (demo_copy / ".fuzzkit/targets" / f"{candidate.name}.py").read_text(encoding="utf-8")
        assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0, _FuzzkitExpected1,)" in source
        assert "with _fuzzkit_atheris.instrument_imports():" in source
        compile(source, "harness.py", "exec")
    config = FuzzkitConfig.load(demo_copy / "fuzzkit.yaml")
    assert {t.name for t in config.targets} == {"decode-escapes", "parse-packet"}


def test_init_refuses_existing_harnesses_without_config(sample_project: Path):
    init_project(sample_project)
    (sample_project / "fuzzkit.yaml").unlink()
    harness = sample_project / ".fuzzkit/targets/decode.py"
    harness.write_text("# hand edited\n", encoding="utf-8")
    with pytest.raises(FuzzkitError, match="Existing harnesses would be overwritten"):
        init_project(sample_project)
    assert harness.read_text(encoding="utf-8") == "# hand edited\n"
    assert not (sample_project / "fuzzkit.yaml").exists()
    init_project(sample_project, force=True)
    assert "_fuzzkit_atheris.Setup" in harness.read_text(encoding="utf-8")
    assert (sample_project / "fuzzkit.yaml").is_file()


def test_init_force_validates_max_targets_first(sample_project: Path):
    init_project(sample_project)
    with pytest.raises(FuzzkitError, match="max-targets"):
        init_project(sample_project, max_targets=0)


def test_init_force_removes_stale_seeds(sample_project: Path):
    init_project(sample_project)
    seeds_dir = sample_project / ".fuzzkit/seeds"
    stale = seeds_dir / "decode" / "old-seed.bin"
    stale.write_bytes(b"old")
    stale_target = seeds_dir / "removed-target" / "seed.bin"
    stale_target.parent.mkdir(parents=True)
    stale_target.write_bytes(b"old")
    init_project(sample_project, force=True)
    assert not stale.exists()
    assert not stale_target.parent.exists()
    # --force --no-seeds also clears the old generated corpus.
    init_project(sample_project, force=True, with_seeds=False)
    assert not seeds_dir.exists()
