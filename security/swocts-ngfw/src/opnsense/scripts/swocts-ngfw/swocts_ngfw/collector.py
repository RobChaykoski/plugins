"""Incremental telemetry collector for SWOCTS NGFW (Phase 2)."""
from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .catalog import Catalog
from .models import Event
from .normalize import (
    normalize_crowdsec_decision,
    normalize_ntopng_flow,
    normalize_suricata_eve,
    normalize_tls_inspection_event,
    normalize_waf_event,
    normalize_wazuh_alert,
)

NORMALIZERS = {
    "suricata_eve": normalize_suricata_eve,
    "wazuh_alerts": normalize_wazuh_alert,
    "ntopng_api": normalize_ntopng_flow,
    "crowdsec_lapi": normalize_crowdsec_decision,
    "waf_json": normalize_waf_event,
    "inspection_json": normalize_tls_inspection_event,
}


@dataclass
class Source:
    name: str
    type: str
    path: str = ""
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    timeout: int = 10


def load_sources(config_path: str | Path) -> tuple[list[Source], Path, Path]:
    cfg_path = Path(config_path)
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    base = cfg_path.parent
    state_file = Path(cfg.get("state_file", "collector-state.json"))
    events_file = Path(cfg.get("events_file", "events.jsonl"))
    if not state_file.is_absolute():
        state_file = base / state_file
    if not events_file.is_absolute():
        events_file = base / events_file
    sources = []
    for raw in cfg.get("sources", []):
        source = Source(
            name=str(raw.get("name") or raw.get("type") or "source"),
            type=str(raw.get("type") or ""),
            path=str(raw.get("path") or ""),
            url=str(raw.get("url") or ""),
            headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
            enabled=bool(raw.get("enabled", True)),
            timeout=int(raw.get("timeout", 10)),
        )
        sources.append(source)
    return sources, state_file, events_file


def fetch_json(url: str, headers: dict[str, str] | None = None, timeout: int = 10) -> Any:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    if not raw.strip():
        return None
    return json.loads(raw)


def _extract_records(payload: Any, source_type: str) -> list[dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        # ntopng v2 REST style: {"rsp": {"data": [...]}}
        rsp = payload.get("rsp")
        if isinstance(rsp, dict) and isinstance(rsp.get("data"), list):
            return [x for x in rsp["data"] if isinstance(x, dict)]
        for key in ("data", "decisions", "alerts", "flows", "records", "results"):
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if source_type == "ntopng_api":
            return [payload]
    return []


class Collector:
    def __init__(self, state_file: str | Path, events_file: str | Path,
                 catalog: Catalog | None = None):
        self.state_file = Path(state_file)
        self.events_file = Path(events_file)
        self.catalog = catalog
        self.state = self._load_state()

    def _load_state(self) -> dict[str, Any]:
        if self.state_file.exists():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {"sources": {}}

    def _save_state(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_name(self.state_file.name + ".tmp")
        tmp.write_text(json.dumps(self.state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.state_file)

    def _emit(self, events: list[Event]) -> None:
        if not events:
            return
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        with self.events_file.open("a", encoding="utf-8") as fh:
            for ev in events:
                if self.catalog is not None:
                    cat, app = self.catalog.classify(app=ev.app, category=ev.category, domain=ev.domain,
                                                     sni=ev.sni, http_host=ev.http_host)
                    if cat:
                        ev.category = cat
                    if app and not ev.app:
                        ev.app = app
                fh.write(json.dumps(ev.to_dict(), sort_keys=True) + "\n")

    def _tail_source(self, source: Source) -> tuple[list[Event], dict[str, Any]]:
        path = Path(source.path)
        if not path.exists():
            return [], {}
        normalizer = NORMALIZERS[source.type]
        src_state = self.state.setdefault("sources", {}).get(source.name, {})
        try:
            offset = int(src_state.get("offset", 0))
        except (TypeError, ValueError):
            offset = 0
        size = path.stat().st_size
        if offset > size:
            offset = 0  # rotated/truncated file
        events: list[Event] = []
        with path.open("rb") as fh:
            fh.seek(offset)
            for raw in fh:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    events.append(normalizer(obj))
            new_offset = fh.tell()
        return events, {"offset": new_offset, "size": size, "updated_at": time.time()}

    def _poll_source(self, source: Source) -> tuple[list[Event], dict[str, Any]]:
        normalizer = NORMALIZERS[source.type]
        payload = fetch_json(source.url, source.headers, source.timeout)
        records = _extract_records(payload, source.type)
        events = [normalizer(rec) for rec in records]
        return events, {"last_poll": time.time(), "last_count": len(events)}

    def run_once(self, sources: list[Source]) -> dict[str, Any]:
        result: dict[str, Any] = {"sources": {}, "events": 0, "errors": []}
        for source in sources:
            if not source.enabled:
                continue
            if source.type not in NORMALIZERS:
                result["errors"].append({"source": source.name, "error": f"unsupported type {source.type}"})
                continue
            try:
                if source.type in ("suricata_eve", "wazuh_alerts", "waf_json", "inspection_json"):
                    if not source.path:
                        raise ValueError("path is required for file source")
                    events, state = self._tail_source(source)
                else:
                    if not source.url:
                        raise ValueError("url is required for API source")
                    events, state = self._poll_source(source)
                self._emit(events)
                self.state.setdefault("sources", {})[source.name] = {
                    **self.state.get("sources", {}).get(source.name, {}), **state, "type": source.type,
                }
                result["sources"][source.name] = len(events)
                result["events"] += len(events)
            except Exception as exc:
                result["errors"].append({"source": source.name, "error": str(exc)})
        result["collected_at"] = time.time()
        self._save_state()
        return result
