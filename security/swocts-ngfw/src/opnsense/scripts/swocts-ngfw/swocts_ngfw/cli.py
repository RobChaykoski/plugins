"""Command-line interface for the SWOCTS NGFW Phase 1 library."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .apply import ApplyError, apply_compiled, create_approval, diff_compiled, list_backups, rollback_apply, verify_compiled
from .catalog import Catalog, default_catalog_path
from .collector import Collector, load_sources
from .compliance import (
    ComplianceError,
    build_compliance_evidence,
    context_info_from_file,
    list_profiles,
)
from .evidence import build_evidence, post_evidence, write_evidence
from .models import Event
from .normalize import normalize_file
from .openapi_cloud import (
    ConnectorError,
    get_connector,
    inspect_spec,
    list_connectors,
    plan_operation,
    run_sync_jobs,
    sync_connector,
)
from .platform import (
    PlatformError,
    collect_platform,
    inspect_config as inspect_platform_config,
    list_supported as list_platform_sources,
    load_config as load_platform_config,
    validate_config as validate_platform_config,
)
from .policy import compile_policy, evaluate, load_policy, validate_policy
from .reporting import summarize, write_report
from .reputation import ReputationEngine, load_domain_list, load_feed
from .saas import discover_saas
from .synthetic import write_synthetic_dataset


def _cmd_catalog(args) -> int:
    cat = Catalog.load(args.catalog)
    print(json.dumps(cat.summary(), indent=1))
    return 0


def _cmd_compile(args) -> int:
    policy = load_policy(args.policy)
    errors = validate_policy(policy)
    if errors:
        for err in errors:
            print(f"validation error: {err}", file=sys.stderr)
        return 2
    cat = Catalog.load(args.catalog)
    result = compile_policy(policy, cat, args.out)
    manifest = result["manifest"]
    print(json.dumps({
        "out_dir": str(Path(args.out).resolve()),
        "mode": manifest["policy_mode"],
        "enforced": manifest["enforced"],
        "rule_count": manifest["rule_count"],
        "domain_rule_count": manifest["domain_rule_count"],
        "blocked_domains": len(manifest["blocked_domains"]),
        "pf_tables": manifest["pf_tables"],
        "suricata_rules": manifest["suricata_rules"],
        "skipped_protected_cidrs": manifest["skipped_protected_cidrs"],
        "manifest_sha256": hashlib.sha256(result["files"]["manifest.json"].encode("utf-8")).hexdigest(),
    }, indent=1))
    return 0


def _cmd_normalize(args) -> int:
    cat = Catalog.load(args.catalog)
    events: list[Event] = []
    for source, paths in (("suricata", args.eve), ("ntopng", args.ntopng), ("crowdsec", args.crowdsec), ("wazuh", args.wazuh)):
        for p in paths or []:
            events.extend(normalize_file(p, source))
    for ev in events:
        c, a = cat.classify(app=ev.app, category=ev.category, domain=ev.domain, sni=ev.sni, http_host=ev.http_host)
        if c:
            ev.category = c
        if a and not ev.app:
            ev.app = a
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev.to_dict(), sort_keys=True) + "\n")
    print(json.dumps({"out": str(out), "events": len(events)}))
    return 0


def _load_events(path: str | Path) -> list[Event]:
    events: list[Event] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(Event.from_dict(json.loads(line)))
    return events


def _cmd_evaluate(args) -> int:
    policy = load_policy(args.policy)
    errors = validate_policy(policy)
    if errors:
        for err in errors:
            print(f"validation error: {err}", file=sys.stderr)
        return 2
    cat = Catalog.load(args.catalog)
    events = _load_events(args.events)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    with out.open("w", encoding="utf-8") as fh:
        for ev in events:
            dec = evaluate(ev, policy, cat)
            counts[dec.action] = counts.get(dec.action, 0) + 1
            fh.write(json.dumps({"event": ev.to_dict(), "decision": dec.to_dict()}, sort_keys=True) + "\n")
    print(json.dumps({"out": str(out), "events": len(events), "actions": counts}))
    return 0


def _cmd_report(args) -> int:
    events = _load_events(args.events)
    decisions = []
    if args.decisions:
        with open(args.decisions, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    obj = json.loads(line)
                    decisions.append(obj.get("decision", obj))
    manifest = write_report(events, args.out, title=args.title, decisions=decisions)
    summary = summarize(events, decisions)
    print(json.dumps({
        "out_dir": str(Path(args.out).resolve()),
        "total_events": summary["total_events"],
        "total_decisions": summary["total_decisions"],
        "files": manifest["files"],
    }, indent=1))
    return 0


def _cmd_diff(args) -> int:
    try:
        result = diff_compiled(args.compiled, args.active)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2
    print(json.dumps({k: v for k, v in result.items() if k != "diffs"}, indent=1))
    if args.show_diffs:
        for rel, diff in result.get("diffs", {}).items():
            print(f"--- diff {rel} ---")
            print(diff, end="" if diff.endswith("\n") else "\n")
    return 0


def _cmd_approve(args) -> int:
    try:
        approval = create_approval(args.compiled, args.active, args.output, args.ttl)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2
    print(json.dumps(approval, indent=1))
    return 0


def _cmd_apply(args) -> int:
    try:
        result = apply_compiled(
            args.compiled, args.active, args.history,
            approval_token=args.approval_token,
            output_dir=args.output_dir,
            live=args.live,
            reload_commands=args.reload_command or [],
        )
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2
    print(json.dumps(result, indent=1))
    return 0 if result.get("status") == "applied" else 1


def _cmd_rollback(args) -> int:
    try:
        result = rollback_apply(args.active, args.history, args.backup_id)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2
    print(json.dumps(result, indent=1))
    return 0


def _cmd_backups(args) -> int:
    print(json.dumps(list_backups(args.history), indent=1))
    return 0


def _cmd_verify(args) -> int:
    try:
        manifest = verify_compiled(args.compiled)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2
    print(json.dumps({"status": "ok", "files": len(manifest.get("files", {})),
                      "mode": manifest.get("policy_mode"), "enforced": manifest.get("enforced")}, indent=1))
    return 0


def _cmd_collect(args) -> int:
    sources, state_file, events_file = load_sources(args.config)
    catalog = Catalog.load(args.catalog) if args.catalog else None
    collector = Collector(state_file, events_file, catalog=catalog)
    result = collector.run_once(sources)
    print(json.dumps(result, indent=1, sort_keys=True))
    return 0 if not result.get("errors") else 1


def _cmd_synthetic(args) -> int:
    catalog = Catalog.load(args.catalog)
    policy = load_policy(args.policy) if args.policy else None
    if policy is not None:
        errors = validate_policy(policy)
        if errors:
            for err in errors:
                print(f"validation error: {err}", file=sys.stderr)
            return 2
    result = write_synthetic_dataset(args.out, count=args.count, seed=args.seed, days=args.days,
                                     policy=policy, catalog=catalog)
    print(json.dumps(result, indent=1))
    return 0


def _cmd_reputation(args) -> int:
    feeds = []
    for spec in args.feed or []:
        # name:path[:weight[:category]]
        parts = spec.split(":", 2)
        if len(parts) == 1:
            name, path, rest = "feed", parts[0], ""
        else:
            name, path = parts[0], parts[1]
            rest = parts[2] if len(parts) > 2 else ""
        weight, category = 70, "threat-intel"
        if rest:
            bits = rest.split(":")
            if bits and bits[0]:
                weight = int(bits[0])
            if len(bits) > 1:
                category = bits[1]
        feeds.append(load_feed(name, path, weight=weight, category=category))
    allowlist = load_domain_list(args.allowlist) if args.allowlist else []
    engine = ReputationEngine(feeds, allowlist=allowlist,
                              allow_threshold=args.malicious_threshold,
                              suspicious_threshold=args.suspicious_threshold)
    results = engine.check_many(args.domain or [])
    print(json.dumps(results if len(results) != 1 else results[0], indent=1))
    return 0


def _cmd_saas(args) -> int:
    catalog = Catalog.load(args.catalog)
    events = _load_events(args.events)
    sanctioned = [s.strip() for s in args.sanctioned.split(",") if s.strip()] if args.sanctioned else None
    result = discover_saas(events, catalog, sanctioned=sanctioned)
    if args.out:
        Path(args.out).write_bytes((json.dumps(result, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    print(json.dumps(result, indent=1)[:8000])
    return 0


def _cmd_evidence(args) -> int:
    events = _load_events(args.events)
    decisions = []
    if args.decisions:
        with open(args.decisions, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    obj = json.loads(line)
                    decisions.append(obj.get("decision", obj))
    payload = build_evidence(events, decisions, title=args.title, evidence_type=args.evidence_type,
                             asset_identifier=args.asset_identifier, control_identifier=args.control_identifier)
    if args.out:
        write_evidence(payload, args.out)
    result = {"id": payload["id"], "sha256": payload["sha256"], "evidenceType": payload["evidenceType"]}
    if args.url and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
        url = args.url.rstrip("/")
        if not url.endswith("/api/v1/evidence"):
            url += "/api/v1/evidence"
        result["post"] = post_evidence(url, token, payload)
    print(json.dumps(result, indent=1))
    return 0


def _parse_pairs(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise ConnectorError(f"expected key=value, got: {item}")
        key, value = item.split("=", 1)
        out[key.strip()] = value
    return out


def _safe_filename(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value)


def _cmd_compliance(args) -> int:
    if getattr(args, "list_profiles", False):
        print(json.dumps({"profiles": list_profiles()}, indent=1))
        return 0
    try:
        if not getattr(args, "events", None) or not getattr(args, "out", None):
            raise ComplianceError("--events and --out are required (or use --list-profiles)")
        events = _load_events(args.events)
        decisions = []
        if args.decisions:
            with open(args.decisions, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        obj = json.loads(line)
                        decisions.append(obj.get("decision", obj))
        context = {}
        if args.manifest:
            context["manifest"] = context_info_from_file(args.manifest, "manifest")
        if args.release_manifest:
            context["release"] = context_info_from_file(args.release_manifest, "release")
        if args.backup_file:
            context["backup"] = context_info_from_file(args.backup_file, "backup")
        if getattr(args, "ztna_plan", None):
            context["ztna"] = context_info_from_file(args.ztna_plan, "ztna")
        if getattr(args, "platform_events", None):
            extra_events = _load_events(args.platform_events)
            events = list(events) + extra_events
        if args.context:
            extra = json.loads(Path(args.context).read_text(encoding="utf-8"))
            if not isinstance(extra, dict):
                raise ComplianceError("--context file must contain a JSON object")
            context.update(extra)
        mapping_arg = args.mapping or args.profile or None
        bundle = build_compliance_evidence(
            events, decisions=decisions, context=context, mapping=mapping_arg,
            asset_identifier=args.asset_identifier, title=args.title,
        )
        summary = bundle["summary"]
        out = Path(args.out)
        evidence_dir = out / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (out / "compliance-summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        for payload in bundle["evidence"]:
            cid = payload.get("controlIdentifier", "control")
            (evidence_dir / f"{_safe_filename(cid)}.json").write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        post_results = []
        if args.post:
            if not args.url or not args.token_file:
                raise ComplianceError("--post requires --url and --token-file")
            token = Path(args.token_file).read_text(encoding="utf-8").strip()
            url = args.url.rstrip("/")
            if not url.endswith("/api/v1/evidence"):
                url += "/api/v1/evidence"
            for payload in bundle["evidence"]:
                res = post_evidence(url, token, payload)
                post_results.append({
                    "control": payload.get("controlIdentifier"),
                    "id": payload.get("id"),
                    "sha256": payload.get("sha256"),
                    "http_status": res.get("status"),
                    "body": res.get("body"),
                })
            (out / "post-results.json").write_text(json.dumps(post_results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({
            "out": str(out), "framework": summary["framework"], "industry": summary.get("industry", ""),
            "title": summary.get("title", ""), "total_controls": summary["total_controls"],
            "covered": summary["covered"], "partial": summary["partial"], "gap": summary["gap"],
            "coverage_percent": summary["coverage_percent"], "gap_controls": summary["gap_controls"],
            "evidence_files": len(bundle["evidence"]), "post_results": post_results if args.post else [],
        }, indent=1))
        return 0
    except ComplianceError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2


def _cmd_platform(args) -> int:
    action = getattr(args, "platform_action", "")
    try:
        if action == "sources":
            print(json.dumps(list_platform_sources(), indent=1))
            return 0
        if not getattr(args, "config", None):
            raise PlatformError("--config is required")
        if action == "validate":
            config = load_platform_config(args.config)
            errors = validate_platform_config(config)
            if errors:
                print(json.dumps({"status": "error", "errors": errors}, indent=1))
                return 2
            print(json.dumps({"status": "ok", "config": args.config, "sources": len(config.get("sources") or [])}, indent=1))
            return 0
        if action == "inspect":
            config = load_platform_config(args.config)
            result = inspect_platform_config(config)
            print(json.dumps(result, indent=1, sort_keys=True))
            return 0 if result.get("valid") else 2
        if action == "collect":
            result = collect_platform(
                args.config,
                dry_run=bool(getattr(args, "dry_run", False)),
                out_events=getattr(args, "out_events", None),
                now=getattr(args, "now", None),
            )
            print(json.dumps(result, indent=1, sort_keys=True))
            return 0 if result.get("status") in ("ok", "partial", "planned") else 1
        raise PlatformError(f"unknown platform action: {action}")
    except PlatformError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2


def _cmd_cloud(args) -> int:
    try:
        if args.cloud_command == "connectors":
            connectors = list_connectors(args.connectors)
            print(json.dumps({
                "count": len(connectors),
                "connectors": [{
                    "id": c.get("id"), "name": c.get("name"), "category": c.get("category"),
                    "base_url": c.get("base_url"), "spec_url": c.get("spec_url"),
                    "operations": [op.get("id") for op in (c.get("operations") or [])],
                    "read_only": all(str(op.get("method", "GET")).upper() in ("GET", "HEAD") for op in (c.get("operations") or [])),
                } for c in connectors],
            }, indent=1))
            return 0
        if args.cloud_command == "inspect-spec":
            summary = inspect_spec(args.spec)
            if args.out:
                Path(args.out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.out).write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(summary, indent=1))
            return 0
        if args.cloud_command == "sync-all":
            result = run_sync_jobs(args.config, catalog_path=args.connectors,
                                   state_path=args.state, dry_run=args.dry_run)
            print(json.dumps(result, indent=1))
            return 0 if result["errors"] == 0 else 2
        if args.cloud_command in ("plan", "sync"):
            connector = get_connector(args.connector, args.connectors)
            params = _parse_pairs(args.param)
            query = _parse_pairs(args.query)
            variables = _parse_pairs(args.variable)
            if args.cloud_command == "plan":
                print(json.dumps(plan_operation(connector, args.operation, params=params, query=query,
                                                base_url=args.base_url, variables=variables), indent=1))
                return 0
            if args.dry_run:
                print(json.dumps({"dry_run": True, "plan": plan_operation(
                    connector, args.operation, params=params, query=query,
                    base_url=args.base_url, variables=variables)}, indent=1))
                return 0
            result = sync_connector(connector, args.operation, token=None,
                                    params=params, query=query, base_url=args.base_url,
                                    variables=variables, max_pages=args.max_pages,
                                    include_records=args.include_records)
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("w", encoding="utf-8") as fh:
                for ev in result["events"]:
                    fh.write(json.dumps(ev, sort_keys=True) + "\n")
            if args.records_out and result.get("records") is not None:
                Path(args.records_out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.records_out).write_text(json.dumps(result["records"], indent=1) + "\n", encoding="utf-8")
            print(json.dumps({
                "out": str(out_path), "connector": result["connector"], "operation": result["operation"],
                "resource": result["resource"], "requests": result["requests"],
                "record_count": result["record_count"], "events": len(result["events"]),
                "truncated": result["truncated"],
            }, indent=1))
            return 0
        raise ConnectorError(f"unknown cloud command: {args.cloud_command}")
    except ConnectorError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, indent=1))
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="swocts-ngfw", description="SWOCTS NGFW community toolkit (telemetry, policy, staging, reporting)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("catalog", help="show the built-in application/category catalog")
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.set_defaults(func=_cmd_catalog)

    p = sub.add_parser("compile", help="compile a policy to RPZ, pf tables and Suricata rules")
    p.add_argument("--policy", required=True)
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_compile)

    p = sub.add_parser("normalize", help="normalize raw collector JSONL into SWOCTS NGFW events")
    p.add_argument("--eve", action="append", help="Suricata EVE JSONL file (repeatable)")
    p.add_argument("--ntopng", action="append", help="ntopng flow JSONL file (repeatable)")
    p.add_argument("--crowdsec", action="append", help="CrowdSec decision JSONL file (repeatable)")
    p.add_argument("--wazuh", action="append", help="Wazuh alert JSONL file (repeatable)")
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_normalize)

    p = sub.add_parser("evaluate", help="evaluate normalized events against a policy")
    p.add_argument("--policy", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_evaluate)

    p = sub.add_parser("report", help="generate JSON/HTML/CSV report with provenance manifest")
    p.add_argument("--events", required=True)
    p.add_argument("--decisions")
    p.add_argument("--out", required=True)
    p.add_argument("--title", default="SWOCTS NGFW Report")
    p.set_defaults(func=_cmd_report)

    p = sub.add_parser("verify", help="verify a compiled artifact directory against its manifest")
    p.add_argument("--compiled", required=True)
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("diff", help="diff compiled artifacts against the active/staging directory")
    p.add_argument("--compiled", required=True)
    p.add_argument("--active", required=True)
    p.add_argument("--show-diffs", action="store_true")
    p.set_defaults(func=_cmd_diff)

    p = sub.add_parser("approve", help="create a short-lived approval token for a live apply after review")
    p.add_argument("--compiled", required=True)
    p.add_argument("--active", required=True)
    p.add_argument("--output", required=True, help="output directory where approval.json is stored")
    p.add_argument("--ttl", type=int, default=900)
    p.set_defaults(func=_cmd_approve)

    p = sub.add_parser("apply", help="copy verified artifacts to the active staging directory with backup")
    p.add_argument("--compiled", required=True)
    p.add_argument("--active", required=True)
    p.add_argument("--history", required=True)
    p.add_argument("--live", action="store_true", help="approved live apply: run explicit reload commands after staging")
    p.add_argument("--approval-token")
    p.add_argument("--output-dir", help="directory containing approval.json (required with --live)")
    p.add_argument("--reload-command", action="append", help="reload hook command (repeatable, no shell)")
    p.set_defaults(func=_cmd_apply)

    p = sub.add_parser("rollback", help="restore the active staging directory from the latest or given backup")
    p.add_argument("--active", required=True)
    p.add_argument("--history", required=True)
    p.add_argument("--backup-id")
    p.set_defaults(func=_cmd_rollback)

    p = sub.add_parser("backups", help="list staging backups")
    p.add_argument("--history", required=True)
    p.set_defaults(func=_cmd_backups)

    p = sub.add_parser("collect", help="incrementally collect and normalize telemetry sources once")
    p.add_argument("--config", required=True)
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.set_defaults(func=_cmd_collect)

    p = sub.add_parser("synthetic", help="generate synthetic raw telemetry, normalized events and optional decisions")
    p.add_argument("--out", required=True)
    p.add_argument("--count", type=int, default=1000)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--days", type=int, default=1)
    p.add_argument("--policy")
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.set_defaults(func=_cmd_synthetic)

    p = sub.add_parser("reputation", help="check domains against local reputation feeds")
    p.add_argument("--domain", action="append", required=True)
    p.add_argument("--feed", action="append", help="name:path[:weight[:category]] (repeatable)")
    p.add_argument("--allowlist", help="allowlist file (hosts/plain domains)")
    p.add_argument("--malicious-threshold", type=int, default=70)
    p.add_argument("--suspicious-threshold", type=int, default=30)
    p.set_defaults(func=_cmd_reputation)

    p = sub.add_parser("saas", help="discover cloud/SaaS usage (CASB-lite) from normalized events")
    p.add_argument("--events", required=True)
    p.add_argument("--catalog", default=str(default_catalog_path()))
    p.add_argument("--sanctioned", help="comma-separated sanctioned app names (optional)")
    p.add_argument("--out", help="write JSON inventory to this path")
    p.set_defaults(func=_cmd_saas)

    p = sub.add_parser("evidence", help="build (and optionally POST) an OpenGRC evidence snapshot")
    p.add_argument("--events", required=True)
    p.add_argument("--decisions")
    p.add_argument("--title", default="SWOCTS NGFW snapshot")
    p.add_argument("--evidence-type", default="detection-coverage")
    p.add_argument("--asset-identifier", default="swocts-perimeter-test")
    p.add_argument("--control-identifier")
    p.add_argument("--out", help="write the evidence JSON payload to this path")
    p.add_argument("--url", help="OpenGRC base URL or /api/v1/evidence endpoint")
    p.add_argument("--token-file", help="file containing an evidence.write bearer token")
    p.set_defaults(func=_cmd_evidence)

    p = sub.add_parser("cloud", help="OpenAPI-driven read-only cloud/SaaS connectors")
    csub = p.add_subparsers(dest="cloud_command", required=True)

    cp = csub.add_parser("connectors", help="list the curated cloud/SaaS connector catalog")
    cp.add_argument("--connectors", help="override cloud-connectors.json path")
    cp.set_defaults(func=_cmd_cloud)

    cp = csub.add_parser("inspect-spec", help="parse an OpenAPI or Google Discovery description")
    cp.add_argument("--spec", required=True, help="local path or HTTPS URL")
    cp.add_argument("--out", help="write parsed summary JSON to this path")
    cp.set_defaults(func=_cmd_cloud)

    cp = csub.add_parser("plan", help="show a read-only request plan without executing it")
    cp.add_argument("--connector", required=True)
    cp.add_argument("--operation", required=True)
    cp.add_argument("--connectors", help="override cloud-connectors.json path")
    cp.add_argument("--param", action="append", help="path parameter key=value (repeatable)")
    cp.add_argument("--query", action="append", help="query parameter key=value (repeatable)")
    cp.add_argument("--variable", action="append", help="base URL variable key=value (repeatable)")
    cp.add_argument("--base-url", help="override connector base URL")
    cp.set_defaults(func=_cmd_cloud)

    cp = csub.add_parser("sync", help="run a read-only cloud connector operation into normalized events")
    cp.add_argument("--connector", required=True)
    cp.add_argument("--operation", required=True)
    cp.add_argument("--connectors", help="override cloud-connectors.json path")
    cp.add_argument("--param", action="append", help="path parameter key=value (repeatable)")
    cp.add_argument("--query", action="append", help="query parameter key=value (repeatable)")
    cp.add_argument("--variable", action="append", help="base URL variable key=value (repeatable)")
    cp.add_argument("--base-url", help="override connector base URL")
    cp.add_argument("--max-pages", type=int, default=1)
    cp.add_argument("--out", required=True, help="normalized events JSONL output path")
    cp.add_argument("--records-out", help="optional path for raw records (sensitive; only with --include-records)")
    cp.add_argument("--include-records", action="store_true", help="include raw API records in output")
    cp.add_argument("--dry-run", action="store_true", help="print the request plan without calling the API")
    cp.set_defaults(func=_cmd_cloud)

    cp = csub.add_parser("sync-all", help="run all jobs from a cloud sync config and update state")
    cp.add_argument("--config", required=True, help="cloud sync jobs JSON config")
    cp.add_argument("--connectors", help="override cloud-connectors.json path")
    cp.add_argument("--state", help="override state file path (default: config state_file)")
    cp.add_argument("--dry-run", action="store_true", help="plan all jobs without API calls or file writes")
    cp.set_defaults(func=_cmd_cloud)

    p = sub.add_parser("compliance", help="map telemetry to industry/compliance controls and build OpenGRC evidence")
    p.add_argument("--events", help="normalized events JSONL")
    p.add_argument("--decisions", help="optional decisions JSONL")
    p.add_argument("--out", help="output directory (compliance-summary.json + evidence/*.json)")
    p.add_argument("--mapping", help="custom compliance mapping JSON path (overrides --profile)")
    p.add_argument("--profile", default="baseline", help="built-in compliance profile name (e.g. baseline, healthcare-hipaa, finance-pci, government-fedramp, education-ferpa, retail-hardening)")
    p.add_argument("--asset-identifier", default="swocts-perimeter-test")
    p.add_argument("--title", default="SWOCTS Perimeter compliance snapshot")
    p.add_argument("--manifest", help="compiled NGFW manifest.json for CM-3 evidence context")
    p.add_argument("--release-manifest", help="release/signing manifest for SI-7/SR-3/SR-11 evidence context")
    p.add_argument("--backup-file", help="config backup reference for CP-9 evidence context")
    p.add_argument("--ztna-plan", help="zero-trust/ZTNA plan JSON (e.g. zero-trust-plan.json) for AC-3/AC-17/ZTNA context")
    p.add_argument("--platform-events", help="optional platform telemetry events JSONL (from 'platform collect') merged with --events")
    p.add_argument("--context", help="additional JSON context object file")
    p.add_argument("--url", help="OpenGRC base URL or /api/v1/evidence endpoint (with --post)")
    p.add_argument("--token-file", help="OpenGRC evidence.write token file (with --post)")
    p.add_argument("--post", action="store_true", help="POST all control evidence payloads to OpenGRC")
    p.add_argument("--list-profiles", action="store_true", help="list available built-in compliance profiles and exit")
    p.set_defaults(func=_cmd_compliance)

    p = sub.add_parser("platform", help="collect read-only telemetry from Wazuh, PatchMon, OpenGRC, GoPhish, OpenMetadata, Scanopy, monitoring and reporting")
    psub = p.add_subparsers(dest="platform_action", required=True)
    q = psub.add_parser("sources", help="list supported platform connector types and credential reference keys")
    q.set_defaults(func=_cmd_platform)
    q = psub.add_parser("validate", help="validate a platform sources config")
    q.add_argument("--config", required=True)
    q.set_defaults(func=_cmd_platform)
    q = psub.add_parser("inspect", help="show sources and credential references without revealing secret values")
    q.add_argument("--config", required=True)
    q.set_defaults(func=_cmd_platform)
    q = psub.add_parser("collect", help="collect platform telemetry into a normalized events snapshot")
    q.add_argument("--config", required=True)
    q.add_argument("--dry-run", action="store_true", help="validate/plan sources without network calls or file writes")
    q.add_argument("--out-events", help="override output events JSONL path")
    q.add_argument("--now", help="override observed timestamp (ISO-8601, for testing)")
    q.set_defaults(func=_cmd_platform)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
