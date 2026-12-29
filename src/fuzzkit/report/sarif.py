"""SARIF 2.1.0 export for GitHub Code Scanning and other SARIF consumers."""

from __future__ import annotations

import json
from urllib.parse import quote

from fuzzkit import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_URI = "https://github.com/lastlofty/fuzzkit"
FINGERPRINT_KEY = "fuzzkitCrashId/v1"


def _safe_relative_uri(path: object) -> str | None:
    """Return a percent-encoded repository-relative URI, or None if unsafe."""
    if not isinstance(path, str) or not path:
        return None
    normalized = path.replace("\\", "/")
    if normalized.startswith(("/", "../")) or "/../" in normalized:
        return None
    if ":" in normalized.split("/", 1)[0]:
        return None
    return quote(normalized, safe="/._-~")


def _crashing_location(crash: dict, run_id: str) -> dict:
    frames = crash.get("frames") or []
    candidates = [
        frame
        for frame in frames
        if isinstance(frame, dict)
        and not frame.get("is_harness")
        and isinstance(frame.get("line"), int)
        and frame.get("line", 0) >= 1
    ]
    # Prefer the top user frame; fall back to any non-harness frame.
    candidates.sort(key=lambda frame: 0 if frame.get("is_user") else 1)

    for frame in candidates:
        uri = _safe_relative_uri(frame.get("file"))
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

    crash_id = str(crash.get("id", "unknown"))
    return {
        "physicalLocation": {
            "artifactLocation": {
                "uri": f".fuzzkit/runs/{run_id}/crash-{crash_id}/input",
            },
            "region": {"startLine": 1},
        }
    }


def _rule(crash: dict, crash_id: str) -> dict:
    target = str(crash.get("target") or "target")
    summary = str(crash.get("summary") or crash.get("exception_type") or "crash")
    kind = str(crash.get("kind") or "crash")
    return {
        "id": f"fuzzkit/{target}/{crash_id}",
        "name": f"Fuzzkit_{target}_{crash_id}".replace("-", "_"),
        "shortDescription": {"text": summary[:1024]},
        "fullDescription": {
            "text": (
                f"Fuzzkit found a {kind} in target {target} "
                f"(signature: {crash.get('signature', '')})."
            )[:4096]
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


def _result(crash: dict, crash_id: str, rule_index: int, ctx: dict) -> dict:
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
        "locations": [_crashing_location(crash, run_id)],
        "partialFingerprints": {FINGERPRINT_KEY: crash_id},
        "properties": properties,
    }


def render_sarif(ctx: dict) -> str:
    """Render report context *ctx* as a SARIF 2.1.0 document."""
    rules: list[dict] = []
    rule_indices: dict[str, int] = {}
    results: list[dict] = []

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
        results.append(_result(crash, crash_id, rule_indices[rule_id], ctx))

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


__all__ = ["FINGERPRINT_KEY", "SARIF_SCHEMA", "SARIF_VERSION", "render_sarif"]
