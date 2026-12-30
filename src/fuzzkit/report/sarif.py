"""SARIF 2.1.0 export for GitHub Code Scanning and other SARIF consumers."""

from __future__ import annotations

import json
from urllib.parse import quote

from fuzzkit import __version__
from fuzzkit.errors import FuzzkitError

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/lastlofty/fuzzkit"
FINGERPRINT_KEY = "fuzzkitCrashId/v1"


def normalize_path_prefix(path_prefix: str | None) -> str | None:
    """Validate and normalize a repository-relative SARIF path prefix."""
    if path_prefix is None:
        return None
    if not isinstance(path_prefix, str):
        raise FuzzkitError("--path-prefix must be a relative directory path")
    normalized = path_prefix.strip().replace("\\", "/")
    if normalized in ("", "."):
        return None
    if normalized.startswith("/") or ":" in normalized.split("/", 1)[0]:
        raise FuzzkitError(
            f"Invalid --path-prefix {path_prefix!r}: must be a relative repository path"
        )
    normalized = normalized.strip("/")
    if normalized in ("", "."):
        return None
    parts = normalized.split("/")
    if any(part in (".", "..") for part in parts):
        raise FuzzkitError(
            f"Invalid --path-prefix {path_prefix!r}: '.' and '..' segments are not allowed"
        )
    return normalized


def _safe_relative_uri(path: object, path_prefix: str | None = None) -> str | None:
    """Return a percent-encoded repository-relative URI, or None if unsafe."""
    if not isinstance(path, str) or not path:
        return None
    normalized = path.replace("\\", "/")
    if path_prefix:
        normalized = f"{path_prefix}/{normalized}"
    if normalized.startswith("/"):
        return None
    segments = normalized.split("/")
    if any(segment in (".", "..") for segment in segments):
        return None
    if ":" in segments[0]:
        return None
    return quote(normalized, safe="/._-~")


def _crashing_location(
    crash: dict,
    run_id: str,
    harnesses: dict[str, str],
    path_prefix: str | None = None,
) -> dict:
    frames = crash.get("frames") or []
    candidates = [
        frame
        for frame in frames
        if isinstance(frame, dict)
        and not frame.get("is_harness")
        and isinstance(frame.get("line"), int)
        and frame.get("line", 0) >= 1
    ]
    if str(crash.get("kind") or "") == "exception":
        # Python tracebacks are stored outermost -> innermost; the failing user
        # frame is the last one.  Reverse the frames first.
        candidates.reverse()
        candidates.sort(key=lambda frame: 0 if frame.get("is_user") else 1)
    else:
        # Sanitizer/signal stacks are crash-frame-first; prefer the top user frame.
        candidates.sort(key=lambda frame: 0 if frame.get("is_user") else 1)

    for frame in candidates:
        uri = _safe_relative_uri(frame.get("file"), path_prefix)
        if uri:
            return {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": int(frame["line"])},
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": str(frame.get("function") or "<module>"),
                        "kind": "function",
                    }
                ],
            }

    # Frame-less crashes (timeouts, OOMs) have no failing source line.  Point
    # at the target harness rather than the run-specific crash artifact:
    # GitHub Code Scanning computes its primaryLocationLineHash from a file
    # in the repository, and a stable path keeps alerts attached across runs.
    target = str(crash.get("target") or "")
    harness_uri = _safe_relative_uri(harnesses.get(target), path_prefix)
    if harness_uri:
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": harness_uri},
                "region": {"startLine": 1},
            }
        }

    crash_id = str(crash.get("id", "unknown"))
    fallback_uri = _safe_relative_uri(f".fuzzkit/runs/{run_id}/crash-{crash_id}/input", path_prefix)
    if fallback_uri is None:
        fallback_uri = (
            f"{path_prefix}/.fuzzkit/runs/crash/input"
            if path_prefix
            else ".fuzzkit/runs/crash/input"
        )
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": fallback_uri},
            "region": {"startLine": 1},
        }
    }


def _rule(crash: dict, crash_id: str) -> dict:
    target = str(crash.get("target") or "target")
    summary = str(crash.get("summary") or crash.get("exception_type") or "crash")
    kind = str(crash.get("kind") or "crash")
    return {
        "id": f"fuzzkit/{target}/{crash_id}",
        # GitHub Code Scanning limits rule names to 255 characters.
        "name": f"Fuzzkit_{target}_{crash_id}".replace("-", "_")[:255],
        # GitHub Code Scanning limits these strings to 1024 characters each.
        "shortDescription": {"text": summary[:1024]},
        "fullDescription": {
            "text": (
                f"Fuzzkit detected a crash in target {target} "
                f"(kind: {kind}; signature: {crash.get('signature', '')})."
            )[:1024]
        },
        "help": {
            "text": (
                f"Reproduce locally with `fuzzkit repro {crash_id}` and inspect "
                f"`.fuzzkit/runs/{crash.get('run_id', '')}/crash-{crash_id}/meta.json`."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "fuzzing", kind],
            "precision": "high",
        },
    }


def _message(crash: dict, crash_id: str) -> str:
    target = crash.get("target") or "target"
    lines = [str(crash.get("summary") or crash.get("exception_type") or "crash")]
    lines.append(f"Target: {target} ({crash.get('entry') or 'unknown entry'})")
    lines.append(f"Crash id: {crash_id}")
    preview = crash.get("preview")
    if isinstance(preview, dict):
        lines.append(
            f"Minimal input ({preview.get('size', crash.get('input_size', 0))} bytes): "
            f"{preview.get('repr', '')}"
        )
        if preview.get("hex"):
            lines.append(f"Hex: {preview['hex']}")
    lines.append(f"Reproduce: fuzzkit repro {crash_id}")
    return "\n".join(lines)


def _result(
    crash: dict,
    crash_id: str,
    rule_index: int,
    ctx: dict,
    harnesses: dict[str, str],
    path_prefix: str | None = None,
) -> dict:
    run_id = str(ctx["run_id"])
    target = str(crash.get("target") or "target")
    properties = {
        "crashId": crash_id,
        "target": target,
        "kind": crash.get("kind", "crash"),
        "signature": crash.get("signature", ""),
        "firstSeen": crash.get("first_seen", ""),
        "isNew": bool(crash.get("is_new")),
    }
    if crash_id in set(ctx.get("regressed_ids") or []):
        properties["regressed"] = True
    return {
        "ruleId": f"fuzzkit/{target}/{crash_id}",
        "ruleIndex": rule_index,
        "kind": "fail",
        "level": "error",
        "message": {"text": _message(crash, crash_id)},
        "locations": [_crashing_location(crash, run_id, harnesses, path_prefix)],
        "partialFingerprints": {FINGERPRINT_KEY: crash_id},
        "properties": properties,
    }


def render_sarif(ctx: dict, *, path_prefix: str | None = None) -> str:
    """Render report context *ctx* as a SARIF 2.1.0 document."""
    prefix = normalize_path_prefix(path_prefix)
    rules: list[dict] = []
    rule_indices: dict[str, int] = {}
    results: list[dict] = []
    harnesses = {
        str(target.get("name")): str(target.get("harness"))
        for target in ctx.get("targets") or []
        if isinstance(target, dict) and target.get("name") and target.get("harness")
    }

    seen: set[str] = set()
    for crash in ctx.get("crashes") or []:
        crash_id = str(crash.get("id") or "")
        if not crash_id or crash_id in seen:
            continue
        seen.add(crash_id)
        rule_id = f"fuzzkit/{crash.get('target') or 'target'}/{crash_id}"
        if rule_id not in rule_indices:
            rule_indices[rule_id] = len(rules)
            rules.append(_rule(crash, crash_id))
        results.append(
            _result(crash, crash_id, rule_indices[rule_id], ctx, harnesses, prefix)
        )

    status = str(ctx.get("status") or "unknown")
    run = {
        "tool": {
            "driver": {
                "name": "fuzzkit",
                "version": __version__,
                "informationUri": TOOL_URI,
                "rules": rules,
            }
        },
        "automationDetails": {"id": "fuzzkit/"},
        "results": results,
        "properties": {
            "runId": ctx.get("run_id", ""),
            "kind": ctx.get("kind", "fuzz"),
            "status": status,
            "fixedCrashIds": list(ctx.get("fixed_ids") or []),
            "regressedCrashIds": list(ctx.get("regressed_ids") or []),
        },
    }
    document = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


__all__ = [
    "FINGERPRINT_KEY",
    "SARIF_SCHEMA",
    "SARIF_VERSION",
    "normalize_path_prefix",
    "render_sarif",
]
