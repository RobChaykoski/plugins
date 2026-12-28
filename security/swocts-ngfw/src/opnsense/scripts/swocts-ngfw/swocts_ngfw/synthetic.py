"""Deterministic synthetic telemetry generator for SWOCTS NGFW testing.

Generates realistic normalized events plus raw collector-shaped JSONL for
Suricata EVE, ntopng, CrowdSec and Wazuh, so the collector/policy/reporting
paths can be exercised without real traffic or real malware.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .catalog import Catalog
from .models import Event
from .policy import evaluate

INTERNAL_CLIENTS = [
    "172.16.16.29", "172.16.16.50", "172.16.16.51", "172.16.16.52",
    "172.16.16.60", "172.16.16.71", "172.16.16.162",
]
FIREWALL_IP = "172.16.16.99"

SCENARIOS: list[tuple[str, float]] = [
    ("social-media", 0.12),
    ("streaming", 0.08),
    ("cloud-storage", 0.07),
    ("ai-services", 0.07),
    ("remote-access", 0.04),
    ("messaging", 0.07),
    ("email", 0.05),
    ("gaming", 0.04),
    ("adult", 0.02),
    ("malicious", 0.09),
    ("uncategorized", 0.35),
]

SURICATA_SIGNATURES = [
    ("ET MALWARE Cobalt Strike Beacon", "Malware Command and Control Activity Detected", 1, "malicious"),
    ("ET POLICY Observed DNS Query to .test TLD", "Potentially Bad Traffic", 2, "uncategorized"),
    ("ET SCAN Nmap Scripting Engine User-Agent", "Attempted Information Leak", 2, "malicious"),
    ("ET INFO Spotify P2P Client", "Not Suspicious Traffic", 3, "streaming"),
    ("ET POLICY Dropbox Client Traffic", "Potentially Bad Traffic", 2, "cloud-storage"),
    ("ET EXPLOIT Possible SQL Injection Attempt", "Web Application Attack", 1, "malicious"),
    ("ET PHISHING Credential Harvest Landing Page", "Phishing", 1, "malicious"),
    ("ET DNS Query to a *.top domain", "Potentially Bad Traffic", 3, "uncategorized"),
]
WAZUH_RULES = [
    ("100100", "NGFW synthetic test alert", 10, "malicious"),
    ("100101", "Firewall denied outbound connection", 6, "uncategorized"),
    ("100102", "Authentication failure burst", 8, "remote-access"),
    ("100103", "FIM changed /etc/rc.conf", 9, "uncategorized"),
    ("100104", "CrowdSec decision observed", 10, "malicious"),
    ("100105", "WAF CRS anomaly threshold exceeded", 9, "malicious"),
]
CROWDSEC_SCENARIOS = [
    "crowdsecurity/ssh-bf", "crowdsecurity/http-probing", "crowdsecurity/http-bad-user-agent",
    "crowdsecurity/http-crawl-non_statics", "crowdsecurity/scan",
]


def _weighted(rng: random.Random, choices: list[tuple[str, float]]) -> str:
    r = rng.random()
    acc = 0.0
    for value, weight in choices:
        acc += weight
        if r <= acc:
            return value
    return choices[-1][0]


def _pick_domain(catalog: Catalog, category: str, rng: random.Random) -> tuple[str, str]:
    if category == "uncategorized":
        domains = ["example.org", "example.com", "docs.example.net", "updates.example.org", "cdn.example.net"]
        domain = rng.choice(domains)
        return domain, ""
    info = catalog.categories.get(category, {})
    domains = info.get("domains", [])
    if not domains:
        return "example.org", ""
    domain = rng.choice(domains)
    app = catalog.domain_to_app.get(domain, "")
    return domain, app


def _rfc5737_ip(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return f"198.51.100.{rng.randint(2, 250)}"
    return f"203.0.113.{rng.randint(2, 250)}"


def generate_synthetic_events(count: int = 1000, seed: int = 42, days: int = 1,
                               catalog: Catalog | None = None,
                               end: datetime | None = None) -> list[Event]:
    rng = random.Random(seed)
    catalog = catalog or Catalog.load()
    days = max(1, int(days))
    end = end or datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    span = max(1, int((end - start).total_seconds()))
    events: list[Event] = []
    for _ in range(count):
        ts = (start + timedelta(seconds=rng.randint(0, span))).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        source = _weighted(rng, [("suricata", 0.45), ("ntopng", 0.33), ("crowdsec", 0.11), ("wazuh", 0.11)])
        category = _weighted(rng, SCENARIOS)
        domain, app = _pick_domain(catalog, category, rng)
        client = FIREWALL_IP if rng.random() < 0.04 else rng.choice(INTERNAL_CLIENTS)
        server = _rfc5737_ip(rng)
        if category == "malicious" and rng.random() < 0.5:
            server = rng.choice(["198.51.100.30", "198.51.100.66", "203.0.113.7"])
        if source == "suricata":
            kind = _weighted(rng, [("dns", 0.22), ("tls", 0.24), ("http", 0.16), ("alert", 0.22), ("flow", 0.16)])
            proto = "UDP" if kind == "dns" else "TCP"
            dport = 53 if kind == "dns" else rng.choice([80, 443, 8080, 8443])
            ev = Event(ts=ts, source="suricata", kind=kind, src_ip=client, dst_ip=server,
                       src_port=rng.randint(40000, 65000), dst_port=dport, proto=proto,
                       category=category, app=app, action="log")
            if kind == "dns":
                ev.domain = domain
            elif kind == "tls":
                ev.sni = domain
                ev.app = app or ev.app
                ev.metadata = {"ja3": f"{rng.getrandbits(32):08x}", "in_iface": "em0"}
            elif kind == "http":
                ev.http_host = domain
                ev.http_method = rng.choice(["GET", "POST", "HEAD"])
                ev.http_url = rng.choice(["/", "/api/v1/data", "/login", "/upload", "/assets/app.js"])
            elif kind == "alert":
                sig, cat, sev, scen = rng.choice(SURICATA_SIGNATURES)
                ev.signature = sig
                ev.signature_id = str(2000000 + rng.randint(1, 999999))
                ev.severity = str(sev)
                ev.action = rng.choice(["allowed", "blocked"]) if scen == "malicious" else "allowed"
                ev.domain = domain if kind == "alert" and rng.random() < 0.5 else ""
                ev.sni = domain if not ev.domain and rng.random() < 0.5 else ""
                if scen == "malicious":
                    ev.category = "malicious"
                    ev.app = "malware" if rng.random() < 0.5 else app
                else:
                    ev.category = cat
                ev.metadata = {"in_iface": "em0", "flow_id": rng.randint(1, 10**9)}
        elif source == "ntopng":
            ev = Event(ts=ts, source="ntopng", kind="flow", src_ip=client, dst_ip=server,
                       src_port=rng.randint(40000, 65000), dst_port=rng.choice([443, 80, 5222, 8080]),
                       proto="TCP", app=app or rng.choice(["Cloudflare", "Google", "HTTPS", "Unknown"]),
                       category=category, domain=domain, action="log",
                       metadata={"bytes": rng.randint(512, 5_000_000), "packets": rng.randint(4, 4000),
                                 "interface": "em0"})
        elif source == "crowdsec":
            bad_ip = rng.choice(["198.51.100.99", "198.51.100.140", "203.0.113.200", "203.0.113.55"])
            scen = rng.choice(CROWDSEC_SCENARIOS)
            ev = Event(ts=ts, source="crowdsec", kind="decision", src_ip=bad_ip,
                       dst_ip=FIREWALL_IP, proto="TCP", category="malicious",
                       action=rng.choice(["ban", "captcha"]), severity="high",
                       signature=scen, signature_id=str(rng.randint(1, 10000)),
                       metadata={"origin": "crowdsec", "scope": "Ip", "type": "ban", "duration": "4h"})
        else:
            rid, desc, level, cat = rng.choice(WAZUH_RULES)
            ev = Event(ts=ts, source="wazuh", kind="alert", src_ip=client if cat != "malicious" else "198.51.100.99",
                       dst_ip=server if rng.random() < 0.6 else FIREWALL_IP,
                       src_port=rng.randint(30000, 65000), dst_port=rng.choice([22, 443, 80]),
                       proto="TCP", category=cat, domain=domain if rng.random() < 0.4 else "",
                       action="alert", severity=str(level), signature_id=rid, signature=desc,
                       metadata={"agent_name": "swocts-fw-test", "agent_id": "001"})
        events.append(ev)
    events.sort(key=lambda e: e.ts)
    return events


def _to_suricata_eve(e: Event) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "timestamp": e.ts, "event_type": e.kind, "src_ip": e.src_ip, "dest_ip": e.dst_ip,
        "src_port": e.src_port, "dest_port": e.dst_port, "proto": e.proto, "app_proto": e.app,
    }
    if e.kind == "dns":
        obj["dns"] = {"query": [{"rrname": e.domain, "rrtype": "A"}]}
    if e.kind == "tls" or e.sni:
        obj["tls"] = {"sni": e.sni or e.domain}
    if e.kind == "http" or e.http_host:
        obj["http"] = {"hostname": e.http_host or e.domain, "http_method": e.http_method or "GET",
                       "url": e.http_url or "/"}
    if e.kind == "alert":
        obj["alert"] = {"action": e.action or "allowed", "category": e.category,
                        "severity": e.severity or "3", "signature_id": e.signature_id,
                        "signature": e.signature}
    return obj


def _to_ntopng(e: Event) -> dict[str, Any]:
    meta = e.metadata or {}
    return {
        "ts": e.ts, "cli_ip": e.src_ip, "srv_ip": e.dst_ip, "cli_port": e.src_port, "srv_port": e.dst_port,
        "l4_protocol": e.proto, "application": {"name": e.app or "Unknown"},
        "category": {"name": e.category or "Uncategorized"}, "domain": e.domain,
        "bytes": meta.get("bytes", 0), "packets": meta.get("packets", 0),
    }


def _to_crowdsec(e: Event) -> dict[str, Any]:
    return {
        "id": e.signature_id, "created_at": e.ts, "origin": "crowdsec",
        "type": e.action or "ban", "scope": "Ip", "value": e.src_ip,
        "scenario": e.signature, "duration": "4h",
    }


def _to_wazuh(e: Event) -> dict[str, Any]:
    return {
        "timestamp": e.ts,
        "agent": {"name": "swocts-fw-test", "id": "001"},
        "rule": {"id": e.signature_id, "level": int(e.severity or 5), "description": e.signature,
                 "groups": ["swocts", "synthetic"]},
        "data": {"srcip": e.src_ip, "dstip": e.dst_ip, "srcport": str(e.src_port),
                 "dstport": str(e.dst_port), "proto": e.proto, "domain": e.domain},
        "full_log": "synthetic telemetry",
    }


def write_synthetic_dataset(out_dir: str | Path, count: int = 1000, seed: int = 42, days: int = 1,
                           policy: dict | None = None, catalog: Catalog | None = None) -> dict[str, Any]:
    """Write raw collector files, normalized events and optional policy decisions."""
    out = Path(out_dir)
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    catalog = catalog or Catalog.load()
    events = generate_synthetic_events(count=count, seed=seed, days=days, catalog=catalog)
    raw_files = {
        "suricata-eve.jsonl": [], "ntopng.jsonl": [], "crowdsec.jsonl": [], "wazuh.jsonl": [],
    }
    for e in events:
        if e.source == "suricata":
            raw_files["suricata-eve.jsonl"].append(_to_suricata_eve(e))
        elif e.source == "ntopng":
            raw_files["ntopng.jsonl"].append(_to_ntopng(e))
        elif e.source == "crowdsec":
            raw_files["crowdsec.jsonl"].append(_to_crowdsec(e))
        elif e.source == "wazuh":
            raw_files["wazuh.jsonl"].append(_to_wazuh(e))
    counts: dict[str, int] = {}
    for name, rows in raw_files.items():
        path = raw / name
        with path.open("w", encoding="utf-8", newline="\n") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        counts[name] = len(rows)
    events_file = out / "events.jsonl"
    with events_file.open("w", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e.to_dict(), sort_keys=True) + "\n")
    result: dict[str, Any] = {
        "out_dir": str(out), "events": len(events), "raw": counts,
        "by_source": {s: sum(1 for e in events if e.source == s) for s in ("suricata", "ntopng", "crowdsec", "wazuh")},
        "seed": seed, "days": days,
    }
    if policy is not None:
        decisions_file = out / "decisions.jsonl"
        action_counts: dict[str, int] = {}
        with decisions_file.open("w", encoding="utf-8", newline="\n") as fh:
            for e in events:
                dec = evaluate(e, policy, catalog)
                action_counts[dec.action] = action_counts.get(dec.action, 0) + 1
                fh.write(json.dumps({"event": e.to_dict(), "decision": dec.to_dict()}, sort_keys=True) + "\n")
        result["decisions"] = sum(action_counts.values())
        result["actions"] = action_counts
    return result
