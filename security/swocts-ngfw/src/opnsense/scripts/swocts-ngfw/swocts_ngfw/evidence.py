"""OpenGRC evidence snapshot builder/uploader for SWOCTS NGFW reports."""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import Event
from .reporting import summarize


def canonical_json_bytes(data: Any) -> bytes:
    """Same canonical form used by OpenGRC evidence ingestion: sorted keys, compact, UTF-8, unescaped slashes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_canonical(data: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(data)).hexdigest()


def build_evidence(events: Iterable[Event | dict[str, Any]], decisions: Iterable[Any] | None = None,
                   title: str = "SWOCTS NGFW snapshot", evidence_type: str = "detection-coverage",
                   asset_identifier: str | None = None, control_identifier: str | None = None,
                   extra: dict[str, Any] | None = None) -> dict[str, Any]:
    summary = summarize(events, decisions)
    evidence: dict[str, Any] = {
        "schema": "swocts.ngfw.evidence/v1",
        "title": title,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "controls": [
            {"control": "malware/waf/dns/application-control", "status": "measured",
             "source": "swocts-ngfw", "summaryKeys": ["total_events", "decisions"]},
        ],
    }
    if extra:
        evidence["extra"] = extra
    digest = sha256_canonical(evidence)
    payload: dict[str, Any] = {
        "id": f"swocts-ngfw-{digest[:24]}",
        "sha256": digest,
        "evidenceType": evidence_type,
        "capturedAt": evidence["generatedAt"],
        "assetIdentifier": asset_identifier or "swocts-perimeter-test",
        "evidence": evidence,
    }
    if control_identifier:
        payload["controlIdentifier"] = control_identifier
    return payload


def post_evidence(url: str, token: str, payload: dict[str, Any], timeout: int = 15) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return {"status": resp.status, "body": json.loads(raw) if raw else None}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return {"status": exc.code, "body": raw[:2000]}


def write_evidence(payload: dict[str, Any], out: str | Path) -> Path:
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(payload, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    return path
