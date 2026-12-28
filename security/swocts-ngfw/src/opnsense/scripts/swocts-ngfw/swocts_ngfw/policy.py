"""Policy validation, evaluation and compilation for SWOCTS NGFW (Phase 1)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .catalog import Catalog
from .models import Decision, Event
from .waf import compile_waf, validate_waf_policy

VALID_ACTIONS = ("allow", "alert", "block")
VALID_MODES = ("alert", "block")
MATCH_KEYS = ("categories", "apps", "domains", "source_cidrs", "dest_cidrs")
SID_BASE = 1000000


class PolicyError(ValueError):
    """Raised when a policy cannot be validated or compiled."""


def _norm(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [value]


def _network(value: str):
    return ipaddress.ip_network(str(value).strip(), strict=False)


def _domain_match(pattern: str, value: str) -> bool:
    pattern, value = _norm(pattern), _norm(value)
    if not pattern or not value:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return value == base or value.endswith("." + base)
    return value == pattern or value.endswith("." + pattern)


def _ip_in_networks(ip: str, networks: Iterable) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _management_networks(policy: dict) -> list:
    mgmt = policy.get("management") if isinstance(policy.get("management"), dict) else {}
    nets = []
    for cidr in _as_list(mgmt.get("allow_cidrs")):
        try:
            nets.append(_network(cidr))
        except ValueError:
            pass
    return nets


def load_policy(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise PolicyError("policy root must be an object")
    return data


def validate_policy(policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["policy must be an object"]
    if policy.get("version") != 1:
        errors.append("version must be 1")
    mode = policy.get("mode", "alert")
    if mode not in VALID_MODES:
        errors.append(f"mode must be one of {VALID_MODES}")
    mgmt = policy.get("management", {})
    if mgmt is not None and not isinstance(mgmt, dict):
        errors.append("management must be an object")
        mgmt = {}
    mgmt = mgmt or {}
    for key in ("allow_cidrs",):
        for cidr in _as_list(mgmt.get(key)):
            try:
                _network(cidr)
            except ValueError:
                errors.append(f"management.{key}: invalid CIDR {cidr!r}")
    if mode == "block" and not _as_list(mgmt.get("allow_cidrs")):
        errors.append("management.allow_cidrs must contain at least one protected network when mode is block")
    if "waf" in policy:
        errors.extend(validate_waf_policy(policy["waf"]))
    rules = policy.get("rules", [])
    if not isinstance(rules, list):
        errors.append("rules must be a list")
        rules = []
    seen_ids: set[str] = set()
    for idx, rule in enumerate(rules):
        prefix = f"rules[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{prefix} must be an object")
            continue
        rid = str(rule.get("id", "")).strip()
        if not rid:
            errors.append(f"{prefix}.id is required")
        elif rid in seen_ids:
            errors.append(f"{prefix}.id duplicate: {rid}")
        seen_ids.add(rid)
        if not isinstance(rule.get("priority", 100), int):
            errors.append(f"{prefix}.priority must be an integer")
        if rule.get("action") not in VALID_ACTIONS:
            errors.append(f"{prefix}.action must be one of {VALID_ACTIONS}")
        match = rule.get("match")
        if not isinstance(match, dict):
            errors.append(f"{prefix}.match must be an object")
            continue
        if not any(k in match and _as_list(match.get(k)) for k in MATCH_KEYS):
            errors.append(f"{prefix}.match must contain at least one {', '.join(MATCH_KEYS)} entry")
        for k in ("categories", "apps"):
            if k in match and not isinstance(match[k], list):
                errors.append(f"{prefix}.match.{k} must be a list")
        for d in _as_list(match.get("domains")):
            if not isinstance(d, str) or not d.strip() or any(ch.isspace() for ch in d):
                errors.append(f"{prefix}.match.domains invalid entry {d!r}")
        for k in ("source_cidrs", "dest_cidrs"):
            for cidr in _as_list(match.get(k)):
                try:
                    _network(cidr)
                except ValueError:
                    errors.append(f"{prefix}.match.{k}: invalid CIDR {cidr!r}")
    return errors


def _canonical_domain(value: str) -> str:
    d = _norm(value)
    return d[2:] if d.startswith("*.") else d


def _expand_rule_domains(rule: dict, catalog: Catalog) -> list[str]:
    match = rule.get("match", {})
    domains = {_canonical_domain(d) for d in _as_list(match.get("domains")) if _canonical_domain(d)}
    cats = _as_list(match.get("categories"))
    apps = _as_list(match.get("apps"))
    if cats or apps:
        domains.update(catalog.domains_for_categories_and_apps(cats, apps))
    return sorted(domains)


def _rule_matches(event: Event, rule: dict, catalog: Catalog) -> bool:
    if not rule.get("enabled", True):
        return False
    match = rule.get("match", {})
    cats = [_norm(c) for c in _as_list(match.get("categories"))]
    apps = [_norm(a) for a in _as_list(match.get("apps"))]
    domains = [_norm(d) for d in _as_list(match.get("domains"))]
    src_nets = [_network(c) for c in _as_list(match.get("source_cidrs"))]
    dst_nets = [_network(c) for c in _as_list(match.get("dest_cidrs"))]

    if cats:
        event_cat = catalog.canonical_category(event.category) if catalog else _norm(event.category)
        if event_cat not in cats:
            return False
    if apps:
        if _norm(event.app) not in apps:
            return False
    if domains:
        hosts = [_norm(h) for h in (event.domain, event.sni, event.http_host) if h]
        if not any(_domain_match(pattern, host) for pattern in domains for host in hosts):
            return False
    if src_nets and not _ip_in_networks(event.src_ip, src_nets):
        return False
    if dst_nets and not _ip_in_networks(event.dst_ip, dst_nets):
        return False
    return True


def _is_protected(event: Event, policy: dict) -> bool:
    nets = _management_networks(policy)
    if not nets:
        return False
    mgmt = policy.get("management") if isinstance(policy.get("management"), dict) else {}
    if _ip_in_networks(event.src_ip, nets) or _ip_in_networks(event.dst_ip, nets):
        return True
    always_domains = [_norm(d) for d in _as_list(mgmt.get("always_allow_domains"))]
    hosts = [_norm(h) for h in (event.domain, event.sni, event.http_host) if h]
    return any(_domain_match(pattern, host) for pattern in always_domains for host in hosts)


def evaluate(event: Event, policy: dict, catalog: Catalog | None = None) -> Decision:
    """Evaluate a single normalized event against policy. First matching rule wins."""
    if catalog is not None:
        cat, app = catalog.classify(
            app=event.app, category=event.category, domain=event.domain,
            sni=event.sni, http_host=event.http_host,
        )
        if cat:
            event.category = cat
        if app:
            event.app = app
    mode = policy.get("mode", "alert")
    if _is_protected(event, policy):
        return Decision(action="allow", rule_id="management-protection", reason="protected-management-path",
                        mode=mode, requested_action="allow", enforced=False)
    rules = sorted(
        [r for r in policy.get("rules", []) if isinstance(r, dict) and r.get("enabled", True)],
        key=lambda r: (int(r.get("priority", 100)), str(r.get("id", ""))),
    )
    for rule in rules:
        if not _rule_matches(event, rule, catalog):
            continue
        requested = str(rule.get("action", "alert"))
        rid = str(rule.get("id", "rule"))
        if requested == "allow":
            return Decision(action="allow", rule_id=rid, reason="allow-rule", mode=mode,
                            requested_action="allow", enforced=False)
        if requested == "alert":
            return Decision(action="alert", rule_id=rid, reason="alert-rule", mode=mode,
                            requested_action="alert", enforced=False)
        # requested == block
        if mode == "block":
            return Decision(action="block", rule_id=rid, reason="block-rule", mode=mode,
                            requested_action="block", enforced=True)
        return Decision(action="alert", rule_id=rid, reason="block-rule-downgraded-in-alert-mode",
                        mode=mode, requested_action="block", enforced=False)
    return Decision(action="allow", rule_id="default", reason="no-match", mode=mode,
                    requested_action="allow", enforced=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _dedupe_networks(cidrs: Iterable[str], protected: list) -> tuple[list[str], list[str]]:
    kept: list[str] = []
    skipped: list[str] = []
    for cidr in cidrs:
        net = _network(cidr)
        if any(net.overlaps(p) for p in protected):
            skipped.append(str(cidr))
            continue
        if str(net) not in kept:
            kept.append(str(net))
    return kept, skipped


def compile_policy(policy: dict, catalog: Catalog, out_dir: str | Path | None = None) -> dict:
    """Compile policy to RPZ, pf table data, Suricata rules and a manifest.

    Phase 1 never applies generated files to the live system; it only writes
    reviewable artifacts. Alert mode emits alert rules and no blocking tables.
    """
    errors = validate_policy(policy)
    if errors:
        raise PolicyError("; ".join(errors))
    mode = policy.get("mode", "alert")
    enforce = mode == "block"
    mgmt = policy.get("management") if isinstance(policy.get("management"), dict) else {}
    protected_nets = _management_networks(policy)
    always_domains = {_norm(d) for d in _as_list(mgmt.get("always_allow_domains")) if _norm(d)}
    always_ips, _ = _dedupe_networks(_as_list(mgmt.get("always_allow_ips")), [])

    rules = sorted(
        [r for r in policy.get("rules", []) if isinstance(r, dict) and r.get("enabled", True)],
        key=lambda r: (int(r.get("priority", 100)), str(r.get("id", ""))),
    )
    allow_domains: set[str] = set()
    domain_actions: dict[str, tuple[str, str]] = {}
    # First pass: allow rules create exceptions; block/alert rules create candidates.
    for rule in rules:
        action = str(rule.get("action", "alert"))
        rid = str(rule.get("id", "rule"))
        domains = _expand_rule_domains(rule, catalog)
        if action == "allow":
            allow_domains.update(domains)
            continue
        for d in domains:
            if d not in domain_actions:
                domain_actions[d] = (action, rid)
    # Always-allow domains and explicit allow rules override block/alert.
    for d in list(domain_actions):
        if any(_domain_match(pattern, d) for pattern in always_domains) or d in allow_domains:
            domain_actions.pop(d, None)

    # --- RPZ zone (blocking only in block mode) ---
    rpz_lines = [
        "$TTL 60",
        "@ SOA localhost. root.localhost. 1 3600 600 86400 60",
        "@ NS localhost.",
        "; SWOCTS NGFW generated RPZ zone",
        f"; policy mode: {mode}",
    ]
    block_domains = sorted(d for d, (a, _) in domain_actions.items() if a == "block") if enforce else []
    for d in block_domains:
        rpz_lines.append(f"{d} CNAME .")
    for d in sorted(allow_domains | always_domains):
        rpz_lines.append(f"{d} CNAME rpz-passthru.")
    rpz_text = "\n".join(rpz_lines) + "\n"

    # --- pf tables (blocking only in block mode) ---
    dst_v4: list[str] = []; dst_v6: list[str] = []
    src_v4: list[str] = []; src_v6: list[str] = []
    skipped_protected: list[str] = []
    if enforce:
        for rule in rules:
            if rule.get("action") != "block":
                continue
            match = rule.get("match", {})
            for cidr in _as_list(match.get("dest_cidrs")):
                kept, skipped = _dedupe_networks([cidr], protected_nets + [_network(x) for x in always_ips])
                skipped_protected.extend(skipped)
                for item in kept:
                    net = ipaddress.ip_network(item)
                    (dst_v4 if net.version == 4 else dst_v6).append(item)
            for cidr in _as_list(match.get("source_cidrs")):
                kept, skipped = _dedupe_networks([cidr], protected_nets + [_network(x) for x in always_ips])
                skipped_protected.extend(skipped)
                for item in kept:
                    net = ipaddress.ip_network(item)
                    (src_v4 if net.version == 4 else src_v6).append(item)
    pf_tables = {
        "swocts_block_dst_v4": sorted(set(dst_v4)),
        "swocts_block_dst_v6": sorted(set(dst_v6)),
        "swocts_block_src_v4": sorted(set(src_v4)),
        "swocts_block_src_v6": sorted(set(src_v6)),
    }

    # --- Suricata rules (alert in alert mode, drop only for block rules in block mode) ---
    suricata_lines = [
        "# SWOCTS NGFW generated rules — do not hand edit; generated from policy",
        f"# policy mode: {mode}",
    ]
    sid = SID_BASE
    counts = {"alert": 0, "drop": 0}
    for rule in rules:
        action = str(rule.get("action", "alert"))
        rid = str(rule.get("id", "rule"))
        if action not in ("alert", "block"):
            continue
        effective = "drop" if (enforce and action == "block") else "alert"
        domains = _expand_rule_domains(rule, catalog)
        for d in domains:
            if d not in domain_actions:
                continue
            base = d[2:] if d.startswith("*.") else d
            if not base:
                continue
            msg = f"SWOCTS NGFW {rid} {effective} {d}"
            created = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            for proto_keyword, line in (
                ("dns.query", f'{effective} dns $HOME_NET any -> any any (msg:"{msg}"; dns.query; content:"{base}"; nocase; sid:{sid}; rev:1; metadata: created_at {created}, swocts_rule {rid};)'),
                ("tls.sni", f'{effective} tls $HOME_NET any -> any any (msg:"{msg}"; tls.sni; content:"{base}"; nocase; sid:{sid + 1}; rev:1; metadata: created_at {created}, swocts_rule {rid};)'),
                ("http.host", f'{effective} http $HOME_NET any -> any any (msg:"{msg}"; http.host; content:"{base}"; nocase; sid:{sid + 2}; rev:1; metadata: created_at {created}, swocts_rule {rid};)'),
            ):
                suricata_lines.append(line)
                counts[effective] += 1
                sid += 3
    suricata_text = "\n".join(suricata_lines) + "\n"

    files = {
        "rpz.zone": rpz_text,
        "suricata/swocts-ngfw.rules": suricata_text,
        "pf_tables.json": json.dumps(pf_tables, indent=1, sort_keys=True) + "\n",
        "pf_block_dst_v4.txt": "\n".join(pf_tables["swocts_block_dst_v4"]) + ("\n" if pf_tables["swocts_block_dst_v4"] else ""),
        "pf_block_dst_v6.txt": "\n".join(pf_tables["swocts_block_dst_v6"]) + ("\n" if pf_tables["swocts_block_dst_v6"] else ""),
        "pf_block_src_v4.txt": "\n".join(pf_tables["swocts_block_src_v4"]) + ("\n" if pf_tables["swocts_block_src_v4"] else ""),
        "pf_block_src_v6.txt": "\n".join(pf_tables["swocts_block_src_v6"]) + ("\n" if pf_tables["swocts_block_src_v6"] else ""),
    }
    waf_summary = None
    if isinstance(policy.get("waf"), dict):
        waf_result = compile_waf(policy["waf"])
        waf_summary = waf_result["manifest"]
        for name, text in waf_result["files"].items():
            if name != "waf/manifest.json":
                files[name] = text
    manifest = {
        "schema": "swocts-ngfw-manifest-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy_mode": mode,
        "enforced": enforce,
        "rule_count": len(rules),
        "domain_rule_count": len(domain_actions),
        "blocked_domains": block_domains,
        "allow_domains": sorted(allow_domains | always_domains),
        "pf_tables": {k: len(v) for k, v in pf_tables.items()},
        "skipped_protected_cidrs": sorted(set(skipped_protected)),
        "suricata_rules": counts,
        "waf": {k: v for k, v in (waf_summary or {}).items() if k not in ("files", "schema")},
        "files": {name: {"sha256": _sha256_text(text), "bytes": len(text.encode("utf-8"))} for name, text in files.items()},
    }
    if waf_summary is not None:
        manifest["waf"]["enabled"] = True
    else:
        manifest["waf"] = {"enabled": False}
    files["manifest.json"] = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    if out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            target = out / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
    return {"manifest": manifest, "files": files}


def evaluate_events(events: Iterable[Event], policy: dict, catalog: Catalog | None = None) -> list[Decision]:
    return [evaluate(event, policy, catalog) for event in events]
