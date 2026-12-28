"""Telemetry-to-compliance mapping and OpenGRC evidence bundles.

Each perimeter is different: an industry profile selects the framework/control
mapping (for example HIPAA Security Rule, PCI DSS 4.0, NIST 800-53/FedRAMP or a
site-specific mapping), and a site can overlay/disable controls or change
thresholds. The engine only summarizes normalized metadata and hashes; it never
copies raw event payloads into evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .evidence import build_evidence, canonical_json_bytes, sha256_canonical
from .models import Event

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_MAPPING_PATH = DATA_DIR / "compliance-mapping.json"
PROFILES_DIR = DATA_DIR / "compliance-profiles"
ALLOWED_MATCH_KEYS = {"sources", "categories", "actions", "kinds", "severities", "signature_regex"}


class ComplianceError(ValueError):
    """Raised for invalid mapping/profile definitions or evaluation inputs."""


def list_profiles() -> dict[str, str]:
    """Return available compliance profile names and paths (baseline included)."""
    profiles = {"baseline": str(DEFAULT_MAPPING_PATH)}
    if PROFILES_DIR.exists():
        for p in sorted(PROFILES_DIR.glob("*.json")):
            profiles.setdefault(p.stem, str(p))
    return profiles


def resolve_mapping_source(mapping: str | Path | dict[str, Any] | None = None) -> dict[str, Any]:
    if isinstance(mapping, dict):
        return mapping
    if mapping is None or str(mapping).strip() == "":
        path = DEFAULT_MAPPING_PATH
    else:
        raw = str(mapping).strip()
        candidate = Path(raw)
        if candidate.exists():
            path = candidate
        else:
            name = raw[:-5] if raw.endswith(".json") else raw
            profile = list_profiles().get(name)
            if not profile:
                raise ComplianceError(f"unknown compliance mapping/profile: {raw}")
            path = Path(profile)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ComplianceError(f"cannot load compliance mapping {path}: {exc}") from exc
    return data


def validate_mapping(mapping: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(mapping, dict):
        return ["mapping must be an object"]
    if mapping.get("schema") != "swocts-ngfw-compliance-mapping-v1":
        errors.append("mapping.schema must be swocts-ngfw-compliance-mapping-v1")
    if not str(mapping.get("framework", "")).strip():
        errors.append("mapping.framework is required")
    controls = mapping.get("controls")
    if not isinstance(controls, list) or not controls:
        errors.append("mapping.controls must be a non-empty list")
        return errors
    seen: set[str] = set()
    for i, ctl in enumerate(controls):
        label = f"controls[{i}]"
        if not isinstance(ctl, dict):
            errors.append(f"{label} must be an object")
            continue
        cid = str(ctl.get("id", "")).strip()
        if not cid:
            errors.append(f"{label}.id is required")
        elif cid in seen:
            errors.append(f"duplicate control id: {cid}")
        else:
            seen.add(cid)
        if not str(ctl.get("title", "")).strip():
            errors.append(f"{label}.title is required")
        match = ctl.get("match")
        if match is not None:
            if not isinstance(match, dict):
                errors.append(f"{label}.match must be an object")
            else:
                bad = set(match) - ALLOWED_MATCH_KEYS
                if bad:
                    errors.append(f"{label}.match has unsupported keys: {sorted(bad)}")
                for key in ALLOWED_MATCH_KEYS - {"signature_regex"}:
                    if key in match and not isinstance(match[key], list):
                        errors.append(f"{label}.match.{key} must be a list")
                if "signature_regex" in match:
                    try:
                        re.compile(str(match["signature_regex"]))
                    except re.error as exc:
                        errors.append(f"{label}.match.signature_regex invalid: {exc}")
        threshold = ctl.get("threshold", 1)
        if not isinstance(threshold, int) or threshold < 0:
            errors.append(f"{label}.threshold must be a non-negative integer")
        min_sources = ctl.get("min_distinct_sources", 1)
        if not isinstance(min_sources, int) or min_sources < 1:
            errors.append(f"{label}.min_distinct_sources must be >= 1")
        ckeys = ctl.get("context_keys", [])
        if not isinstance(ckeys, list) or any(not isinstance(x, str) or not x.strip() for x in ckeys):
            errors.append(f"{label}.context_keys must be a list of strings")
        if "evidence_type" in ctl and not str(ctl["evidence_type"]).strip():
            errors.append(f"{label}.evidence_type must be non-empty when set")
    return errors


def apply_overrides(mapping: dict[str, Any], overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a copy of mapping with site-specific control overrides applied.

    overrides keys: disable_controls (list), extra_controls (list), thresholds
    (dict control_id -> int), context_keys (dict control_id -> list[str]),
    framework/title/description (str).
    """
    out = json.loads(json.dumps(mapping))
    if not overrides:
        return out
    disable = {str(x) for x in overrides.get("disable_controls") or []}
    controls = [c for c in out.get("controls", []) if str(c.get("id")) not in disable]
    by_id = {str(c.get("id")): c for c in controls}
    for cid, value in (overrides.get("thresholds") or {}).items():
        if str(cid) in by_id and isinstance(value, int) and value >= 0:
            by_id[str(cid)]["threshold"] = value
    for cid, keys in (overrides.get("context_keys") or {}).items():
        if str(cid) in by_id and isinstance(keys, list):
            by_id[str(cid)]["context_keys"] = [str(k) for k in keys]
    for extra in overrides.get("extra_controls") or []:
        if isinstance(extra, dict) and extra.get("id"):
            eid = str(extra["id"])
            if eid in by_id:
                by_id[eid].update(extra)
            else:
                controls.append(extra)
                by_id[eid] = extra
    out["controls"] = controls
    for key in ("framework", "title", "description", "industry", "open_grc_standards"):
        if key in overrides and overrides[key] not in (None, ""):
            out[key] = overrides[key]
    return out


def _source_matches(event_source: str, patterns: Iterable[str]) -> bool:
    src = str(event_source or "").lower()
    for raw in patterns:
        pat = str(raw or "").lower().strip()
        if not pat:
            continue
        if pat.endswith("*"):
            if src.startswith(pat[:-1]):
                return True
        elif src == pat:
            return True
    return False


def _event_dict(ev: Event | dict[str, Any]) -> dict[str, Any]:
    return ev.to_dict() if isinstance(ev, Event) else dict(ev)


def _matches(d: dict[str, Any], match: dict[str, Any]) -> bool:
    if not match:
        return True
    if "sources" in match and not _source_matches(str(d.get("source", "")), match["sources"]):
        return False
    field_map = {"categories": "category", "actions": "action", "kinds": "kind", "severities": "severity"}
    for key, field in field_map.items():
        if key in match:
            allowed = {str(x).strip().lower() for x in match[key] if str(x).strip()}
            if allowed and str(d.get(field, "")).strip().lower() not in allowed:
                return False
    if "signature_regex" in match:
        value = " ".join(str(d.get(k, "")) for k in ("signature", "signature_id", "app", "domain", "sni", "http_host", "http_url"))
        try:
            if not re.search(str(match["signature_regex"]), value, re.IGNORECASE):
                return False
        except re.error:
            return False
    return True


def evaluate_compliance(events: Iterable[Event | dict[str, Any]], decisions: Iterable[Any] | None = None,
                        context: dict[str, Any] | None = None,
                        mapping: str | Path | dict[str, Any] | None = None,
                        overrides: dict[str, Any] | None = None,
                        now: str | None = None) -> dict[str, Any]:
    """Evaluate telemetry/context against a compliance mapping.

    Returns a deterministic metadata-only summary with per-control status:
    covered | partial | gap, requirements, metrics, digest and remediation.
    """
    raw_mapping = resolve_mapping_source(mapping)
    errors = validate_mapping(raw_mapping)
    if errors:
        raise ComplianceError("; ".join(errors))
    resolved = apply_overrides(raw_mapping, overrides)
    errors = validate_mapping(resolved)
    if errors:
        raise ComplianceError("; ".join(errors))
    evs = [_event_dict(e) for e in (events or [])]
    ctx = context if isinstance(context, dict) else {}
    generated_at = now or datetime.now(timezone.utc).isoformat()
    digest = sha256_canonical(resolved)
    control_results: list[dict[str, Any]] = []
    for ctl in resolved.get("controls", []):
        match = ctl.get("match") if isinstance(ctl.get("match"), dict) else {}
        threshold = int(ctl.get("threshold", 1))
        min_sources = int(ctl.get("min_distinct_sources", 1))
        ctx_keys = [str(k) for k in (ctl.get("context_keys") or [])]
        if match:
            matched = [d for d in evs if _matches(d, match)]
        elif threshold == 0:
            matched = []  # context-only control (e.g., manifest/release/backup evidence)
        else:
            matched = list(evs)
        matched_sorted = sorted((canonical_json_bytes(d) for d in matched))
        matched_digest = hashlib.sha256(b"".join(matched_sorted)).hexdigest() if matched_sorted else ""
        sources = sorted({str(d.get("source", "")) for d in matched if str(d.get("source", "")).strip()})
        categories = Counter(str(d.get("category", "")) for d in matched if str(d.get("category", "")).strip())
        actions = Counter(str(d.get("action", "")) for d in matched if str(d.get("action", "")).strip())
        severities = Counter(str(d.get("severity", "")) for d in matched if str(d.get("severity", "")).strip())
        timestamps = sorted(str(d.get("ts", "")) for d in matched if str(d.get("ts", "")).strip())
        missing_context = [k for k in ctx_keys if not ctx.get(k)]
        events_required = bool(match) or threshold > 0
        event_ok = len(matched) >= threshold and (not events_required or len(sources) >= min_sources)
        context_ok = not missing_context
        if event_ok and context_ok:
            status = "covered"
        elif len(matched) > 0 or (ctx_keys and len(missing_context) < len(ctx_keys)):
            status = "partial"
        else:
            status = "gap"
        reasons: list[str] = []
        if len(matched) < threshold:
            reasons.append(f"matched_events {len(matched)} < threshold {threshold}")
        if events_required and len(sources) < min_sources:
            reasons.append(f"distinct_sources {len(sources)} < required {min_sources}")
        if missing_context:
            reasons.append("missing context: " + ", ".join(missing_context))
        control_results.append({
            "id": str(ctl.get("id")),
            "framework": str(resolved.get("framework", "")),
            "title": str(ctl.get("title", "")),
            "description": str(ctl.get("description", "")),
            "status": status,
            "requirements": {
                "threshold": threshold,
                "min_distinct_sources": min_sources,
                "context_keys": ctx_keys,
                "match": match,
            },
            "metrics": {
                "matched_events": len(matched),
                "distinct_sources": len(sources),
                "sources": sources,
                "categories": [{"name": k, "count": v} for k, v in categories.most_common(6)],
                "actions": [{"name": k, "count": v} for k, v in actions.most_common(6)],
                "severities": [{"name": k, "count": v} for k, v in severities.most_common(6)],
                "first_event": timestamps[0] if timestamps else "",
                "last_event": timestamps[-1] if timestamps else "",
                "matched_events_sha256": matched_digest,
            },
            "reasons": reasons,
            "remediation": str(ctl.get("remediation", "")),
            "evidence_type": str(ctl.get("evidence_type") or resolved.get("default_evidence_type") or "detection-coverage"),
        })
    covered = [c for c in control_results if c["status"] == "covered"]
    partial = [c for c in control_results if c["status"] == "partial"]
    gaps = [c for c in control_results if c["status"] == "gap"]
    all_sources = Counter(str(d.get("source", "")) for d in evs if str(d.get("source", "")).strip())
    summary: dict[str, Any] = {
        "schema": "swocts.compliance.summary/v1",
        "generated_at": generated_at,
        "framework": str(resolved.get("framework", "")),
        "industry": str(resolved.get("industry", "")),
        "title": str(resolved.get("title", resolved.get("framework", ""))),
        "mapping_digest": digest,
        "telemetry_events": len(evs),
        "telemetry_sources": [{"name": k, "count": v} for k, v in all_sources.most_common()],
        "context_keys": sorted(k for k in ctx.keys()),
        "total_controls": len(control_results),
        "covered": len(covered),
        "partial": len(partial),
        "gap": len(gaps),
        "coverage_percent": round((100.0 * len(covered) / len(control_results)), 1) if control_results else 0.0,
        "gap_controls": [c["id"] for c in gaps],
        "partial_controls": [c["id"] for c in partial],
        "controls": control_results,
    }
    return summary


def context_info_from_file(path: str | Path, kind: str) -> dict[str, Any]:
    """Build a redacted context reference (name/hash/metadata) for evidence."""
    p = Path(path)
    if not p.is_file():
        raise ComplianceError(f"context file not found: {p}")
    data = p.read_bytes()
    info: dict[str, Any] = {
        "path": p.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
    if kind == "manifest":
        try:
            m = json.loads(data.decode("utf-8", "replace"))
            for key in ("schema", "generated_at", "policy_mode", "enforced", "rule_count", "domain_rule_count"):
                if key in m:
                    info[key] = m[key]
            if isinstance(m.get("blocked_domains"), list):
                info["blocked_domains"] = len(m["blocked_domains"])
        except json.JSONDecodeError:
            pass
    elif kind == "release":
        text = data.decode("utf-8", "replace")
        info["signed"] = "signature=yes" in text or ".sig" in text
        for line in text.splitlines():
            if line.startswith("product_version="):
                info["product_version"] = line.split("=", 1)[1].strip()
            if line.startswith("signing_key_fingerprint_sha256="):
                info["signing_key_fingerprint_sha256"] = line.split("=", 1)[1].strip()
    elif kind == "backup":
        info["label"] = p.stem
    elif kind == "ztna":
        try:
            plan = json.loads(data.decode("utf-8", "replace"))
            for key in ("schema", "provider", "default_deny", "enabled", "generated_at"):
                if key in plan and not isinstance(plan[key], (dict, list)):
                    info[key] = plan[key]
            access = plan.get("access") if isinstance(plan.get("access"), dict) else {}
            ztna = access.get("ztna") if isinstance(access.get("ztna"), dict) else {}
            info["provider"] = ztna.get("provider") or info.get("provider", "")
            for key in ("require_mfa", "allowed_groups", "posture_checks", "never_targets"):
                if key in ztna:
                    info[key] = ztna[key]
            services = ztna.get("services")
            if isinstance(services, list):
                info["service_count"] = len(services)
                info["services"] = [
                    s.get("name") for s in services if isinstance(s, dict) and s.get("name")
                ][:20]
            management = access.get("management") if isinstance(access.get("management"), dict) else {}
            for key in ("ssh_enabled", "expose_via_ztna", "expose_via_waf", "break_glass_local_admin"):
                if key in management:
                    info[key] = management[key]
        except json.JSONDecodeError:
            info["label"] = p.stem
    return info


def build_compliance_evidence(events: Iterable[Event | dict[str, Any]], decisions: Iterable[Any] | None = None,
                              context: dict[str, Any] | None = None,
                              mapping: str | Path | dict[str, Any] | None = None,
                              overrides: dict[str, Any] | None = None,
                              asset_identifier: str | None = None,
                              title: str | None = None,
                              now: str | None = None) -> dict[str, Any]:
    """Evaluate compliance and build one OpenGRC evidence payload per control."""
    evs = [e if isinstance(e, Event) else Event.from_dict(e) for e in (events or [])]
    summary = evaluate_compliance(evs, decisions=decisions, context=context, mapping=mapping, overrides=overrides, now=now)
    base_title = title or "SWOCTS Perimeter compliance snapshot"
    payloads: list[dict[str, Any]] = []
    for ctl in summary["controls"]:
        extra = {
            "framework": summary["framework"],
            "industry": summary.get("industry", ""),
            "mapping_digest": summary["mapping_digest"],
            "compliance": ctl,
            "context_sources": {k: ({"sha256": v.get("sha256"), "path": v.get("path")} if isinstance(v, dict) else v) for k, v in (context or {}).items()},
            "evidence_policy": "metadata-and-hashes-only",
        }
        payload = build_evidence(
            evs, decisions=decisions,
            title=f"{base_title} — {ctl['id']} {ctl['title']}",
            evidence_type=ctl.get("evidence_type") or "detection-coverage",
            asset_identifier=asset_identifier,
            control_identifier=ctl["id"],
            extra=extra,
        )
        payloads.append(payload)
    return {"summary": summary, "evidence": payloads}
