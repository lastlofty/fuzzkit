"""Guards for repository-level assets: action manifest, workflow and demo config."""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "vulnerable-parser"


def test_action_manifest_is_composite_and_wires_reports_and_code_scanning():
    data = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    inputs = data["inputs"]
    for name in (
        "backend",
        "target",
        "report",
        "code-scanning",
        "comment",
        "python-version",
        "working-directory",
        "cache",
        "cache-key",
    ):
        assert name in inputs, f"missing action input {name}"

    steps = data["runs"]["steps"]
    uses = [str(step.get("uses", "")) for step in steps]
    assert "actions/cache@v4" in uses
    assert any(use.startswith("github/codeql-action/upload-sarif@") for use in uses)
    assert any(use.startswith("actions/github-script@") for use in uses)
    assert any(use.startswith("actions/upload-artifact@") for use in uses)

    text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "--report" in text
    assert "report.sarif" in text
    assert "fuzzkit-report.sarif" in text
    assert "<!-- fuzzkit-ci -->" in text

    # Atheris is needed for both local and auto backends.
    atheris_step = next(
        step for step in steps if "atheris" in str(step.get("run", "")).lower()
    )
    atheris_if = str(atheris_step.get("if", ""))
    assert "inputs.backend == 'local'" in atheris_if
    assert "inputs.backend == 'auto'" in atheris_if

    # The cache primary key is unique per run so updated corpus/crash inputs
    # are saved; restore-keys keep stable prefixes.
    cache_step = next(
        step for step in steps if str(step.get("uses", "")).startswith("actions/cache@")
    )
    cache_with = cache_step["with"]
    primary_key = str(cache_with["key"])
    assert "${{ github.run_id }}" in primary_key
    assert "${{ github.run_attempt }}" in primary_key
    assert primary_key.endswith("${{ github.run_id }}-${{ github.run_attempt }}")
    assert primary_key.index("hashFiles") < primary_key.index("github.run_id")
    cache_paths = str(cache_with["path"])
    assert ".fuzzkit/corpus" in cache_paths
    assert ".fuzzkit/crashes" in cache_paths
    assert ".fuzzkit/runs" not in cache_paths
    restore_keys = str(cache_with["restore-keys"])
    assert "fuzzkit-${{ runner.os }}-${{ inputs.cache-key }}-" in restore_keys
    assert "fuzzkit-${{ runner.os }}-" in restore_keys

    # Subdirectory projects pass their working directory as a SARIF URI prefix.
    assert "--path-prefix" in text
    assert "FUZZKIT_PATH_PREFIX: ${{ inputs.working-directory }}" in text

    # Report collection/upload and SARIF upload must run even when ci exits 1.
    collect_step = next(step for step in steps if step.get("id") == "reports")
    assert "always()" in str(collect_step.get("if", ""))
    for use_prefix in ("actions/upload-artifact@", "github/codeql-action/upload-sarif@"):
        upload_step = next(
            step for step in steps if str(step.get("uses", "")).startswith(use_prefix)
        )
        assert "always()" in str(upload_step.get("if", ""))

    # The PR comment step must not break builds when pull-requests: write is absent.
    comment_step = next(
        step for step in steps if str(step.get("uses", "")).startswith("actions/github-script@")
    )
    assert comment_step.get("continue-on-error") is True
    assert "pull_request" in comment_step.get("if", "")


def test_project_workflow_runs_unit_and_docker_jobs():
    data = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = data["jobs"]
    assert {"unit", "docker-integration"} <= set(jobs)
    unit_runs = [str(step.get("run", "")) for step in jobs["unit"]["steps"]]
    assert any('pytest -q -m "not docker"' in run for run in unit_runs)
    docker_runs = [str(step.get("run", "")) for step in jobs["docker-integration"]["steps"]]
    assert any("pytest -q -m docker" in run for run in docker_runs)


def test_demo_has_committed_config_harnesses_and_seeds():
    config = yaml.safe_load((DEMO_DIR / "fuzzkit.yaml").read_text(encoding="utf-8"))
    assert {target["name"] for target in config["targets"]} == {
        "decode-escapes",
        "parse-packet",
    }
    for target in config["targets"]:
        harness = DEMO_DIR / target["harness"]
        assert harness.is_file()
        assert "atheris.Fuzz()" in harness.read_text(encoding="utf-8")
        assert target["seeds"]
        assert all((DEMO_DIR / seed).is_file() for seed in target["seeds"])
    gitignore = (DEMO_DIR / ".fuzzkit" / ".gitignore").read_text(encoding="utf-8")
    for entry in ("runs/", "crashes/", "corpus/", ".build/", ".work/", "latest_run"):
        assert entry in gitignore
