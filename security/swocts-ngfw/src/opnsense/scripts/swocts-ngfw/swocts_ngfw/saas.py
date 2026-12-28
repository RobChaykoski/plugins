"""Cloud/SaaS discovery and usage analytics (CASB-lite) from normalized events."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from .catalog import Catalog
from .models import Event

SAAS_CATEGORIES = {
    "social-media", "streaming", "cloud-storage", "ai-services", "remote-access",
    "messaging", "email", "gaming",
    # cloud/SaaS control-plane categories (OpenAPI-driven connectors)
    "code-hosting", "identity", "cloud-infrastructure", "productivity",
}
DEFAULT_SANCTIONED = {
    "microsoft", "teams", "outlook", "sharepoint", "onedrive", "zoom", "slack", "google-drive",
}


def _dicts(events: Iterable[Event | dict[str, Any]]) -> list[dict[str, Any]]:
    return [e.to_dict() if isinstance(e, Event) else e for e in events]


def discover_saas(events: Iterable[Event | dict[str, Any]], catalog: Catalog,
                  sanctioned: Iterable[str] | None = None) -> dict[str, Any]:
    """Summarize observed SaaS/cloud apps with category/risk and policy outcome."""
    sanctioned_set = {s.strip().lower() for s in (sanctioned if sanctioned is not None else DEFAULT_SANCTIONED) if s and s.strip()}
    apps: dict[str, dict[str, Any]] = {}
    total = 0
    for e in _dicts(events):
        domain = str(e.get("domain") or e.get("sni") or e.get("http_host") or "").strip().lower().rstrip(".")
        app = str(e.get("app") or "").strip().lower()
        cat, cat_app = catalog.classify(app=app, category=str(e.get("category") or ""), domain=domain,
                                        sni=str(e.get("sni") or ""), http_host=str(e.get("http_host") or ""))
        if not app:
            app = cat_app
        if cat not in SAAS_CATEGORIES or not (app or domain):
            continue
        key = app or domain
        if not key:
            continue
        info = apps.setdefault(key, {
            "app": key, "category": cat,
            "risk": catalog.categories.get(cat, {}).get("risk", "unknown"),
            "domains": Counter(), "events": 0, "bytes": 0,
            "sanctioned": key in sanctioned_set or any(key == x or x in key for x in sanctioned_set),
            "actions": Counter(), "sources": Counter(),
        })
        info["events"] += 1
        if domain:
            info["domains"][domain] += 1
        info["actions"][str(e.get("action") or "log")] += 1
        info["sources"][str(e.get("source") or "unknown")] += 1
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        try:
            info["bytes"] += int(meta.get("bytes") or 0)
        except (TypeError, ValueError):
            pass
        total += 1
    rows = []
    for key, info in apps.items():
        rows.append({
            "app": info["app"], "category": info["category"], "risk": info["risk"],
            "sanctioned": bool(info["sanctioned"]), "shadow_it": not bool(info["sanctioned"]),
            "events": info["events"], "bytes": info["bytes"],
            "top_domains": [{"name": d, "count": c} for d, c in info["domains"].most_common(5)],
            "actions": [{"name": a, "count": c} for a, c in info["actions"].most_common()],
            "sources": [{"name": s, "count": c} for s, c in info["sources"].most_common()],
        })
    rows.sort(key=lambda r: (-r["events"], r["app"]))
    return {
        "schema": "swocts-ngfw-saas-inventory-v1",
        "total_saas_events": total,
        "distinct_apps": len(rows),
        "shadow_it_apps": sorted(r["app"] for r in rows if r["shadow_it"]),
        "by_category": [{"name": c, "count": n} for c, n in Counter(
            x["category"] for x in rows for _ in range(x["events"])).most_common()],
        "apps": rows,
    }
