"""Next-generation reporting skeleton: summary analytics, HTML/CSV/JSON + provenance."""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import Event


def _events_as_dicts(events: Iterable[Event | dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for e in events:
        if isinstance(e, Event):
            out.append(e.to_dict())
        elif isinstance(e, dict):
            out.append(e)
    return out


def _decisions_as_dicts(decisions: Iterable[Any] | None) -> list[dict[str, Any]]:
    out = []
    for d in decisions or []:
        if hasattr(d, "to_dict"):
            out.append(d.to_dict())
        elif isinstance(d, dict):
            out.append(d)
    return out


def _top(counter: Counter, limit: int = 10) -> list[dict[str, Any]]:
    return [{"name": str(k), "count": int(v)} for k, v in counter.most_common(limit) if str(k)]


def summarize(events: Iterable[Event | dict[str, Any]], decisions: Iterable[Any] | None = None) -> dict[str, Any]:
    evs = _events_as_dicts(events)
    decs = _decisions_as_dicts(decisions)

    by_source: Counter = Counter()
    by_kind: Counter = Counter()
    by_category: Counter = Counter()
    by_action: Counter = Counter()
    by_app: Counter = Counter()
    by_domain: Counter = Counter()
    by_src: Counter = Counter()
    by_dst: Counter = Counter()
    by_signature: Counter = Counter()
    by_severity: Counter = Counter()
    bytes_by_src: dict[str, int] = defaultdict(int)
    for e in evs:
        by_source[str(e.get("source") or "unknown")] += 1
        by_kind[str(e.get("kind") or "unknown")] += 1
        if e.get("category"):
            by_category[str(e["category"])] += 1
        if e.get("action"):
            by_action[str(e["action"])] += 1
        if e.get("app"):
            by_app[str(e["app"]).lower()] += 1
        host = e.get("domain") or e.get("sni") or e.get("http_host")
        if host:
            by_domain[str(host).lower().rstrip(".")] += 1
        if e.get("src_ip"):
            by_src[str(e["src_ip"])] += 1
            meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
            try:
                bytes_by_src[str(e["src_ip"])] += int(meta.get("bytes") or meta.get("bytes_toserver") or 0)
            except (TypeError, ValueError):
                pass
        if e.get("dst_ip"):
            by_dst[str(e["dst_ip"])] += 1
        if e.get("signature"):
            by_signature[str(e["signature"])] += 1
        if e.get("severity"):
            by_severity[str(e["severity"])] += 1

    decision_actions: Counter = Counter()
    decision_rules: Counter = Counter()
    decision_reasons: Counter = Counter()
    for d in decs:
        decision_actions[str(d.get("action") or "unknown")] += 1
        decision_rules[str(d.get("rule_id") or "default")] += 1
        decision_reasons[str(d.get("reason") or "")] += 1

    timestamps = sorted(str(e.get("ts")) for e in evs if e.get("ts"))
    return {
        "schema": "swocts-ngfw-report-summary-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "time_range": {"first": timestamps[0] if timestamps else "", "last": timestamps[-1] if timestamps else ""},
        "total_events": len(evs),
        "total_decisions": len(decs),
        "by_source": _top(by_source, 20),
        "by_kind": _top(by_kind, 20),
        "by_category": _top(by_category, 20),
        "by_action": _top(by_action, 20),
        "top_apps": _top(by_app, 10),
        "top_domains": _top(by_domain, 10),
        "top_sources": _top(by_src, 10),
        "top_destinations": _top(by_dst, 10),
        "bytes_by_source": [{"name": k, "bytes": v} for k, v in sorted(bytes_by_src.items(), key=lambda kv: kv[1], reverse=True)[:10]],
        "top_signatures": _top(by_signature, 10),
        "by_severity": _top(by_severity, 10),
        "decisions": {
            "by_action": _top(decision_actions, 10),
            "by_rule": _top(decision_rules, 20),
            "by_reason": _top(decision_reasons, 20),
            "enforced_or_blocked": sum(1 for d in decs if d.get("action") == "block" and d.get("enforced")),
            "would_block_in_alert_mode": sum(1 for d in decs if d.get("action") == "alert" and d.get("requested_action") == "block"),
        },
    }


def _cards(summary: dict[str, Any]) -> str:
    items = [
        ("Events", summary.get("total_events", 0)),
        ("Decisions", summary.get("total_decisions", 0)),
        ("Blocked", summary.get("decisions", {}).get("enforced_or_blocked", 0)),
        ("Alert-mode block candidates", summary.get("decisions", {}).get("would_block_in_alert_mode", 0)),
    ]
    return "".join(
        f'<div class="card"><div class="label">{html.escape(str(label))}</div><div class="value">{html.escape(str(value))}</div></div>'
        for label, value in items
    )


def _table(title: str, rows: list[dict[str, Any]], key_name: str = "name", value_name: str = "count") -> str:
    if not rows:
        return f"<section><h2>{html.escape(title)}</h2><p class='muted'>No data</p></section>"
    body = "".join(
        f"<tr><td>{html.escape(str(r.get(key_name, '')))}</td><td>{html.escape(str(r.get(value_name, '')))}</td></tr>"
        for r in rows
    )
    return (
        f"<section><h2>{html.escape(title)}</h2><table><thead><tr><th>{html.escape(key_name)}</th>"
        f"<th>{html.escape(value_name)}</th></tr></thead><tbody>{body}</tbody></table></section>"
    )


def render_html(summary: dict[str, Any], title: str = "SWOCTS NGFW Report") -> str:
    sections = [
        _table("Events by source", summary.get("by_source", [])),
        _table("Top categories", summary.get("by_category", [])),
        _table("Top applications", summary.get("top_apps", [])),
        _table("Top domains", summary.get("top_domains", [])),
        _table("Top source IPs", summary.get("top_sources", [])),
        _table("Top destinations", summary.get("top_destinations", [])),
        _table("Top signatures", summary.get("top_signatures", [])),
        _table("Policy actions", summary.get("decisions", {}).get("by_action", []), "name", "count"),
        _table("Policy rules hit", summary.get("decisions", {}).get("by_rule", [])),
        _table("Bytes by source", summary.get("bytes_by_source", []), "name", "bytes"),
    ]
    tr = summary.get("time_range", {})
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#0b1020; color:#e6edf7; }}
header {{ padding:28px 32px; background:linear-gradient(120deg,#0f172a,#1e1b4b 55%,#4c0519); border-bottom:1px solid #24304a; }}
h1 {{ margin:0 0 6px; font-size:1.6rem; }} h2 {{ font-size:1rem; margin:0 0 10px; color:#c7d2fe; }}
.meta {{ color:#94a3b8; font-size:.85rem; }}
main {{ padding:24px 32px; display:grid; gap:20px; max-width:1400px; margin:0 auto; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:14px; }}
.card {{ background:#121a2f; border:1px solid #26324d; border-radius:12px; padding:16px; }}
.label {{ color:#94a3b8; font-size:.8rem; text-transform:uppercase; letter-spacing:.06em; }}
.value {{ font-size:1.8rem; font-weight:700; margin-top:6px; }}
section {{ background:#121a2f; border:1px solid #26324d; border-radius:12px; padding:16px; min-width:0; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:18px; }}
table {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
th,td {{ text-align:left; padding:7px 8px; border-bottom:1px solid #22304a; overflow-wrap:anywhere; }}
th {{ color:#94a3b8; font-weight:600; }} .muted {{ color:#64748b; }}
footer {{ padding:20px 32px; color:#64748b; font-size:.8rem; }}
</style></head><body>
<header><h1>{html.escape(title)}</h1><div class="meta">Generated {html.escape(str(summary.get("generated_at", "")))} · Events {html.escape(str(summary.get("total_events", 0)))}</div></header>
<main>
<div class="cards">{_cards(summary)}</div>
<div class="grid">{''.join(sections[:4])}</div>
<div class="grid">{''.join(sections[4:8])}</div>
<div class="grid">{''.join(sections[8:])}</div>
</main>
<footer>SWOCTS Perimeter community edition · free/open-source NGFW reporting skeleton</footer>
</body></html>
"""


def render_csv(events: Iterable[Event | dict[str, Any]]) -> str:
    evs = _events_as_dicts(events)
    columns = ["ts", "source", "kind", "src_ip", "dst_ip", "src_port", "dst_port", "proto", "app", "category",
               "domain", "sni", "http_host", "http_url", "action", "severity", "signature_id", "signature"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for e in evs:
        writer.writerow({k: e.get(k, "") for k in columns})
    return buf.getvalue()


def _hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_report(events: Iterable[Event | dict[str, Any]], out_dir: str | Path,
                 title: str = "SWOCTS NGFW Report", decisions: Iterable[Any] | None = None) -> dict[str, Any]:
    evs = list(events)
    summary = summarize(evs, decisions)
    files = {
        "summary.json": json.dumps(summary, indent=1, sort_keys=True) + "\n",
        "report.html": render_html(summary, title),
        "events.csv": render_csv(evs),
    }
    manifest = {
        "schema": "swocts-ngfw-report-manifest-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "title": title,
        "files": {},
    }
    for name, text in files.items():
        data = text.encode("utf-8")
        manifest["files"][name] = {"sha256": _hash_bytes(data), "bytes": len(data)}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_bytes(text.encode("utf-8"))
    manifest_bytes = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode("utf-8")
    manifest["files"]["manifest.json"] = {
        "sha256": _hash_bytes(manifest_bytes),
        "bytes": len(manifest_bytes),
    }
    (out / "manifest.json").write_bytes((json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    return manifest
