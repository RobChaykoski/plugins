"""Normalizers for Suricata EVE, ntopng, CrowdSec and Wazuh records."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator

from .models import Event, safe_int


def iter_json_lines(path: str | Path) -> Iterator[dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield obj


def _first(mapping: dict, *keys, default=""):
    for key in keys:
        if isinstance(mapping, dict) and mapping.get(key) not in (None, ""):
            return mapping[key]
    return default


def normalize_suricata_eve(obj: dict[str, Any]) -> Event:
    kind = str(obj.get("event_type", "") or "")
    alert = obj.get("alert") if isinstance(obj.get("alert"), dict) else {}
    tls = obj.get("tls") if isinstance(obj.get("tls"), dict) else {}
    http = obj.get("http") if isinstance(obj.get("http"), dict) else {}
    dns = obj.get("dns") if isinstance(obj.get("dns"), dict) else {}
    flow = obj.get("flow") if isinstance(obj.get("flow"), dict) else {}
    domain = ""
    queries = dns.get("query") if isinstance(dns.get("query"), list) else []
    if queries and isinstance(queries[0], dict):
        domain = str(queries[0].get("rrname", "") or "")
    event = Event(
        ts=str(obj.get("timestamp", "") or ""),
        source="suricata",
        kind=kind or "event",
        src_ip=str(obj.get("src_ip", "") or ""),
        dst_ip=str(obj.get("dest_ip", obj.get("dst_ip", "")) or ""),
        src_port=safe_int(obj.get("src_port")),
        dst_port=safe_int(obj.get("dest_port", obj.get("dst_port"))),
        proto=str(obj.get("proto", "") or ""),
        app=str(obj.get("app_proto", "") or ""),
        domain=domain,
        sni=str(tls.get("sni", "") or ""),
        http_host=str(http.get("hostname", http.get("host", "")) or ""),
        http_method=str(http.get("http_method", http.get("method", "")) or ""),
        http_url=str(http.get("url", "") or ""),
        metadata={
            "in_iface": obj.get("in_iface", ""),
            "flow_id": obj.get("flow_id", ""),
            "bytes_toserver": flow.get("bytes_toserver"),
            "bytes_toclient": flow.get("bytes_toclient"),
            "ja3": tls.get("ja3", {}).get("hash") if isinstance(tls.get("ja3"), dict) else "",
            "ja4": tls.get("ja4", "") if isinstance(tls.get("ja4"), str) else "",
        },
    )
    if kind == "alert":
        event.action = str(alert.get("action", "alert") or "alert")
        event.category = str(alert.get("category", "") or "")
        event.severity = str(alert.get("severity", "") or "")
        event.signature_id = str(alert.get("signature_id", "") or "")
        event.signature = str(alert.get("signature", "") or "")
    elif kind in ("dns", "http", "tls", "flow", "ssh", "alert"):
        event.action = "log"
    return event


def _ntopng_nested(obj: dict, *path, default=""):
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
    return cur if cur not in (None, "") else default


def normalize_ntopng_flow(obj: dict[str, Any]) -> Event:
    flow = obj.get("flow") if isinstance(obj.get("flow"), dict) else obj
    app = str(_first(flow, "app", "application", "app_name", "proto", default=""))
    if isinstance(flow.get("application"), dict):
        app = str(_ntopng_nested(flow, "application", "name", default=app))
    if isinstance(flow.get("ndpi"), dict):
        app = str(_ntopng_nested(flow, "ndpi", "app_name", default=app))
    cat = str(_first(flow, "category", "category_name", default=""))
    if isinstance(flow.get("category"), dict):
        cat = str(_ntopng_nested(flow, "category", "name", default=cat))
    if isinstance(flow.get("ndpi"), dict):
        cat = str(_ntopng_nested(flow, "ndpi", "category", default=cat))
    domain = str(_first(flow, "domain", "host", "server_name", default=""))
    if not domain and isinstance(flow.get("dns"), dict):
        domain = str(_ntopng_nested(flow, "dns", "query", default=""))
    event = Event(
        ts=str(_first(flow, "ts", "timestamp", "first_seen", default="")),
        source="ntopng",
        kind="flow",
        src_ip=str(_first(flow, "cli_ip", "src_ip", "client_ip", default="")),
        dst_ip=str(_first(flow, "srv_ip", "dst_ip", "server_ip", default="")),
        src_port=safe_int(_first(flow, "cli_port", "src_port", default=None)),
        dst_port=safe_int(_first(flow, "srv_port", "dst_port", default=None)),
        proto=str(_first(flow, "l4_protocol", "proto", "protocol", default="")),
        app=app,
        category=cat,
        domain=domain,
        sni=str(_first(flow, "sni", "tls_sni", default="")),
        http_host=str(_first(flow, "http_host", default="")),
        action="log",
        metadata={
            "bytes": safe_int(_first(flow, "bytes", "total_bytes", default=None)),
            "packets": safe_int(_first(flow, "packets", "total_packets", default=None)),
            "interface": _first(flow, "interface", "ifname", default=""),
        },
    )
    return event


def normalize_tls_inspection_event(obj: dict[str, Any]) -> Event:
    """Normalize metadata-only decrypted-flow events from the TLS inspection lab."""
    return Event(
        ts=str(_first(obj, "ts", "timestamp", default="")),
        source="tls-inspection",
        kind="http",
        src_ip=str(_first(obj, "client_ip", "src_ip", default="")),
        http_host=str(_first(obj, "http_host", "host", default="")),
        http_method=str(_first(obj, "http_method", "method", default="")).upper(),
        http_url=str(_first(obj, "http_path", "path", default="")),
        domain=str(_first(obj, "http_host", "host", default="")),
        action="log",
        category="web",
        metadata={
            "status": safe_int(_first(obj, "status", "status_code", default=None)),
            "bytes": safe_int(_first(obj, "bytes", "content_length", default=None)),
            "tls_inspected": bool(obj.get("tls_inspected", True)),
            "collector": str(_first(obj, "source", default="mitmproxy")),
        },
    )


def normalize_crowdsec_decision(obj: dict[str, Any]) -> Event:
    value = str(_first(obj, "ip", "value", "scope_value", default=""))
    scope = str(_first(obj, "scope", default="Ip"))
    kind = str(_first(obj, "type", default="ban"))
    scenario = str(_first(obj, "scenario", "reason", default=""))
    return Event(
        ts=str(_first(obj, "created_at", "timestamp", default="")),
        source="crowdsec",
        kind="decision",
        src_ip=value if scope.lower() in ("ip", "range", "ipv4", "ipv6") else "",
        proto="",
        app="",
        category="malicious",
        action=kind,
        severity="high" if kind in ("ban", "captcha", "drop") else "medium",
        signature=scenario,
        signature_id=str(_first(obj, "id", default="")),
        metadata={
            "scope": scope,
            "origin": _first(obj, "origin", default=""),
            "duration": _first(obj, "duration", default=""),
            "until": _first(obj, "until", default=""),
            "type": kind,
            "source": "crowdsec-lapi",
        },
    )


def normalize_wazuh_alert(obj: dict[str, Any]) -> Event:
    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
    return Event(
        ts=str(_first(obj, "timestamp", "@timestamp", default="")),
        source="wazuh",
        kind="alert",
        src_ip=str(_first(data, "srcip", "src_ip", "id", default="")),
        dst_ip=str(_first(data, "dstip", "dst_ip", default="")),
        src_port=safe_int(_first(data, "srcport", "src_port", default=None)),
        dst_port=safe_int(_first(data, "dstport", "dst_port", default=None)),
        proto=str(_first(data, "proto", "protocol", default="")),
        category=str(_first(data, "category", "app", default="")),
        domain=str(_first(data, "domain", "url", default="")),
        http_url=str(_first(data, "url", default="")),
        action="alert",
        severity=str(_first(rule, "level", default="")),
        signature_id=str(_first(rule, "id", default="")),
        signature=str(_first(rule, "description", default="")),
        metadata={
            "agent_name": _first(agent, "name", default=""),
            "agent_id": _first(agent, "id", default=""),
            "groups": rule.get("groups") if isinstance(rule.get("groups"), list) else [],
            "full_log": str(_first(obj, "full_log", default=""))[:2000],
        },
    )


def normalize_waf_event(obj: dict[str, Any]) -> Event:
    """Normalize Coraza/ModSecurity-style JSON WAF events (flexible shapes)."""
    request = obj.get("request") if isinstance(obj.get("request"), dict) else {}
    transaction = obj.get("transaction") if isinstance(obj.get("transaction"), dict) else {}
    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    rule_id = str(_first(obj, "rule_id", "id", default="") or _first(rule, "id", default=""))
    message = str(_first(obj, "message", "msg", "description", default="") or _first(rule, "message", "msg", default=""))
    uri = str(_first(obj, "uri", "url", default="") or _first(request, "uri", "url", default=""))
    method = str(_first(obj, "method", default="") or _first(request, "method", default=""))
    host = str(_first(obj, "host", "http_host", default="") or _first(headers, "Host", "host", default="") or _first(request, "host", default=""))
    src_ip = str(_first(obj, "client_ip", "src_ip", "remote_addr", default="") or _first(transaction, "client_ip", "remote_addr", default="") or _first(request, "remote_addr", default=""))
    action = str(_first(obj, "action", "disruption", default="") or _first(rule, "action", default=""))
    if not action and obj.get("interrupted") is True:
        action = "deny"
    return Event(
        ts=str(_first(obj, "timestamp", "ts", "time", default="")),
        source="waf",
        kind="alert",
        src_ip=src_ip,
        dst_ip=str(_first(obj, "server_ip", "dst_ip", default="")),
        src_port=safe_int(_first(obj, "src_port", default=None)),
        dst_port=safe_int(_first(obj, "dst_port", "port", default=None)),
        proto="TCP",
        app="http",
        category="web-attack",
        domain=host,
        http_host=host,
        http_method=method,
        http_url=uri,
        action=action or "alert",
        severity=str(_first(obj, "severity", default="") or _first(rule, "severity", default="")),
        signature_id=rule_id,
        signature=message,
        metadata={
            "transaction_id": _first(transaction, "id", default="") or _first(obj, "transaction_id", "id", default=""),
            "status": _first(obj, "status", "response_status", default=""),
            "engine": "coraza",
            "raw": json.dumps(obj, sort_keys=True)[:2000],
        },
    )


def normalize_records(records: Iterable[dict[str, Any]], source: str) -> list[Event]:
    normalizers = {
        "suricata": normalize_suricata_eve,
        "eve": normalize_suricata_eve,
        "ntopng": normalize_ntopng_flow,
        "crowdsec": normalize_crowdsec_decision,
        "wazuh": normalize_wazuh_alert,
        "waf": normalize_waf_event,
        "waf_json": normalize_waf_event,
    }
    fn = normalizers.get(source.lower())
    if not fn:
        raise ValueError(f"unsupported source: {source}")
    return [fn(rec) for rec in records if isinstance(rec, dict)]


def normalize_waf_records(records: Iterable[dict[str, Any]]) -> list[Event]:
    return [normalize_waf_event(r) for r in records if isinstance(r, dict)]


def normalize_file(path: str | Path, source: str) -> list[Event]:
    return normalize_records(iter_json_lines(path), source)
