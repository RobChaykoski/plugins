"""Shared data model for normalized SWOCTS NGFW events."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


EVENT_FIELDS = (
    "ts", "source", "kind", "src_ip", "dst_ip", "src_port", "dst_port",
    "proto", "app", "category", "domain", "sni", "http_host", "http_method",
    "http_url", "action", "severity", "signature_id", "signature",
)


@dataclass
class Event:
    ts: str = ""
    source: str = ""
    kind: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    proto: str = ""
    app: str = ""
    category: str = ""
    domain: str = ""
    sni: str = ""
    http_host: str = ""
    http_method: str = ""
    http_url: str = ""
    action: str = ""
    severity: str = ""
    signature_id: str = ""
    signature: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        if not out.get("metadata"):
            out.pop("metadata", None)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        known = {k: data.get(k) for k in EVENT_FIELDS if k in data}
        for port in ("src_port", "dst_port"):
            val = known.get(port)
            if val in ("", None):
                known.pop(port, None)
            else:
                try:
                    known[port] = int(val)
                except (TypeError, ValueError):
                    known.pop(port, None)
        meta = data.get("metadata")
        return cls(**known, metadata=dict(meta) if isinstance(meta, dict) else {})


@dataclass
class Decision:
    action: str
    rule_id: str = "default"
    reason: str = "no-match"
    mode: str = "alert"
    requested_action: str = ""
    enforced: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def safe_int(value: Any) -> int | None:
    try:
        if value in (None, ""):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None
