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


@pytest.mark.parametrize(
    "path",
    ["../outside.py", "/abs/h.py", "C:\\h.py", "a\\..\\h.py", "a/../../h.py"],
)
def test_harness_must_be_relative_and_contained(path: str):
    data = {**VALID["targets"][0], "harness": path}
    with pytest.raises(FuzzkitError, match="relative path inside the project"):
        TargetConfig.from_dict(data)


@pytest.mark.parametrize(
    "seeds",
    [["../s"], ["/abs/s"], ["C:\\s"], ["a\\..\\s"], [1], {"a": 1}, "a,b"],
)
def test_seeds_must_be_relative_paths(seeds):
    data = {**VALID["targets"][0], "seeds": seeds}
    with pytest.raises(FuzzkitError, match=r"seeds? must be"):
        TargetConfig.from_dict(data)


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"timeout_seconds": "15"}, "timeout_seconds"),
        ({"timeout_seconds": True}, "timeout_seconds"),
        ({"input": 1}, "input must be a string"),
        ({"name": 1}, "name.*must be a string|missing required"),
    ],
)
def test_target_field_types(override: dict, message: str):
    data = {**VALID["targets"][0], **override}
    with pytest.raises(FuzzkitError, match=message):
        TargetConfig.from_dict(data)


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
def test_sanitizers_require_real_booleans(value):
    with pytest.raises(FuzzkitError, match="booleans"):
        SanitizersConfig.from_dict({"asan": value})


@pytest.mark.parametrize(
    "limits",
    [
        {"cpus": float("nan")},
        {"cpus": float("inf")},
        {"memory": 512},
        {"time": 10},
        {"workers": 1.5},
    ],
)
def test_invalid_limits_types(limits: dict):
    with pytest.raises(FuzzkitError):
        LimitsConfig.from_dict(limits)


def test_load_unreadable_files(tmp_path: Path):
    bad_bytes = tmp_path / "bad-encoding.yaml"
    bad_bytes.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(FuzzkitError, match="Could not read"):
        FuzzkitConfig.load(bad_bytes)

    as_dir = tmp_path / "dir.yaml"
    as_dir.mkdir()
    with pytest.raises(FuzzkitError, match="Could not read"):
        FuzzkitConfig.load(as_dir)


@pytest.mark.parametrize(
    "value",
    [
        "3.12\nRUN evil",
        "3.12-slim",
        "3",
        "3.12.1.4",
        "latest",
        " 3.12",
        "3.12 ",
        "3.x",
    ],
)
def test_python_version_rejects_injection_and_tags(value: str):
    with pytest.raises(FuzzkitError, match="python must be a version"):
        FuzzkitConfig.from_dict({**VALID, "python": value})


def test_render_dockerfile_rejects_invalid_python_before_interpolation():
    from fuzzkit.runner.docker import render_dockerfile

    config = FuzzkitConfig.from_dict(VALID)
    config.python = "3.12\nRUN echo pwned"
    with pytest.raises(FuzzkitError, match="python must be a version"):
        render_dockerfile(config)


def test_save_is_atomic_and_leaves_no_temp_files(tmp_path: Path):
    config = FuzzkitConfig.from_dict(VALID)
    path = tmp_path / "fuzzkit.yaml"
    config.save(path)
    assert [p.name for p in tmp_path.iterdir()] == ["fuzzkit.yaml"]
    assert FuzzkitConfig.load(path).to_dict() == config.to_dict()
