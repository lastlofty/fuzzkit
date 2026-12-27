from pathlib import Path

import pytest
import yaml

from fuzzkit.config import FuzzkitConfig, LimitsConfig, SanitizersConfig, TargetConfig
from fuzzkit.errors import FuzzkitError

VALID = {
    "version": 1,
    "python": "3.12",
    "targets": [
        {
            "name": "parse-message",
            "entry": "mylib.parser:parse_message",
            "harness": ".fuzzkit/targets/parse-message.py",
            "input": "bytes",
            "seeds": [".fuzzkit/seeds/parse-message/a"],
            "timeout_seconds": 15,
        }
    ],
    "limits": {"cpus": 1.5, "memory": "512m", "time": "2m", "workers": 2, "seed": 7},
    "sanitizers": {"asan": False, "ubsan": True},
}


def test_roundtrip_yaml(tmp_path: Path):
    config = FuzzkitConfig.from_dict(VALID)
    path = tmp_path / "fuzzkit.yaml"
    config.save(path)
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# fuzzkit configuration")
    loaded = FuzzkitConfig.load(path)
    assert loaded.to_dict() == config.to_dict()
    assert loaded.targets[0].name == "parse-message"
    assert loaded.targets[0].timeout_seconds == 15
    assert loaded.limits.memory_bytes == 512 * 1024**2
    assert loaded.limits.time_seconds == 120
    assert loaded.sanitizers.ubsan is True


def test_target_helpers():
    target = TargetConfig.from_dict(VALID["targets"][0])
    assert target.module == "mylib.parser"
    assert target.symbol == "parse_message"
    assert target.function_name == "parse_message"
    assert target.is_method is False

    method = TargetConfig.from_dict(
        {
            "name": "codec-run",
            "entry": "mylib.codec:Codec.run",
            "harness": ".fuzzkit/targets/codec-run.py",
        }
    )
    assert method.is_method is True
    assert method.function_name == "run"
    assert method.to_dict()["input"] == "bytes"
    assert method.to_dict()["seeds"] == []


def test_defaults():
    config = FuzzkitConfig.from_dict(
        {
            "targets": [
                {"name": "t", "entry": "pkg.mod:fn", "harness": ".fuzzkit/targets/t.py"}
            ]
        }
    )
    assert config.version == 1
    assert config.python == "3.12"
    assert config.limits == LimitsConfig()
    assert config.sanitizers == SanitizersConfig()
    assert config.limits.time_seconds == 600
    assert config.limits.workers == 4
    assert "seed" not in config.limits.to_dict()


@pytest.mark.parametrize(
    "entry",
    ["pkg.mod", "pkg.mod:", ":fn", "pkg..mod:fn", "pkg.1mod:fn", "pkg.mod:1fn", "pkg.mod:a-b"],
)
def test_invalid_entry(entry: str):
    with pytest.raises(FuzzkitError):
        TargetConfig.from_dict({"name": "t", "entry": entry, "harness": "h.py"})


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"harness": "/abs/h.py"}, "relative"),
        ({"harness": ""}, "missing required"),
        ({"input": "int"}, "input must be one of"),
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"seeds": "a,b"}, "seeds must be a list"),
        ({"extra": 1}, "unknown fields"),
        ({"name": "bad name!"}, "Target name"),
    ],
)
def test_invalid_target(override: dict, message: str):
    data = {**VALID["targets"][0], **override}
    with pytest.raises(FuzzkitError, match=message):
        TargetConfig.from_dict(data)


def test_duplicate_target_names():
    data = {**VALID, "targets": [VALID["targets"][0], dict(VALID["targets"][0])]}
    with pytest.raises(FuzzkitError, match="Duplicate"):
        FuzzkitConfig.from_dict(data)


def test_no_targets():
    with pytest.raises(FuzzkitError, match="no targets"):
        FuzzkitConfig.from_dict({"version": 1, "targets": []})


def test_unknown_version_and_fields():
    with pytest.raises(FuzzkitError, match="version"):
        FuzzkitConfig.from_dict({**VALID, "version": 2})
    with pytest.raises(FuzzkitError, match="unknown top-level"):
        FuzzkitConfig.from_dict({**VALID, "bogus": 1})
    with pytest.raises(FuzzkitError, match="unknown fields"):
        FuzzkitConfig.from_dict({**VALID, "limits": {"cpus": 1, "bogus": 2}})
    with pytest.raises(FuzzkitError, match="unknown fields"):
        FuzzkitConfig.from_dict({**VALID, "sanitizers": {"bogus": True}})


@pytest.mark.parametrize(
    "limits",
    [
        {"cpus": 0},
        {"cpus": True},
        {"memory": "lots"},
        {"time": "soon"},
        {"workers": 0},
        {"workers": True},
        {"seed": "x"},
    ],
)
def test_invalid_limits(limits: dict):
    with pytest.raises(FuzzkitError):
        LimitsConfig.from_dict(limits)


def test_non_mapping_documents():
    with pytest.raises(FuzzkitError, match="mapping"):
        FuzzkitConfig.from_dict([1, 2])
    with pytest.raises(FuzzkitError, match="targets must be a list"):
        FuzzkitConfig.from_dict({"targets": "nope"})
    with pytest.raises(FuzzkitError, match="Each target must be a mapping"):
        FuzzkitConfig.from_dict(
            {"targets": ["nope"]}  # type: ignore[list-item]
        )


def test_load_errors(tmp_path: Path):
    with pytest.raises(FuzzkitError, match="not found"):
        FuzzkitConfig.load(tmp_path / "missing.yaml")
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(FuzzkitError, match="empty"):
        FuzzkitConfig.load(empty)
    broken = tmp_path / "broken.yaml"
    broken.write_text("targets: [unclosed", encoding="utf-8")
    with pytest.raises(FuzzkitError, match="Could not parse"):
        FuzzkitConfig.load(broken)


def test_select_targets():
    second = {
        "name": "other",
        "entry": "mylib.other:fn",
        "harness": ".fuzzkit/targets/other.py",
    }
    config = FuzzkitConfig.from_dict({**VALID, "targets": [VALID["targets"][0], second]})
    assert [t.name for t in config.select_targets(None)] == ["parse-message", "other"]
    assert [t.name for t in config.select_targets([])] == ["parse-message", "other"]
    assert [t.name for t in config.select_targets(["other"])] == ["other"]
    with pytest.raises(FuzzkitError, match="Unknown target 'nope'"):
        config.select_targets(["nope"])


def test_yaml_snapshot_lists_documented_fields():
    config = FuzzkitConfig.from_dict(VALID)
    data = yaml.safe_load(config.to_yaml())
    assert list(data) == ["version", "python", "targets", "limits", "sanitizers"]
    assert data["targets"][0]["entry"] == "mylib.parser:parse_message"
    assert data["sanitizers"] == {"asan": False, "ubsan": True}
