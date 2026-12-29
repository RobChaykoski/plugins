"""Read-only platform telemetry connectors for SWOCTS compliance evidence.

The SWOCTS perimeter does not live alone: the lab/production ecosystem also
runs Wazuh, PatchMon, OpenGRC, GoPhish, OpenMetadata, Scanopy, Prometheus /
lab-status monitoring and RCCMS Reporting.  This module collects *read-only*
metadata from those platforms and normalizes it into the same ``Event`` model
used by the NGFW compliance engine, so one control mapping and one OpenGRC
evidence pipeline can cover all of them.

Design rules
------------
* GET requests only (Wazuh's ``/security/user/authenticate`` token exchange is
  the single auth-only POST; no state-changing calls exist here).
* Credentials are referenced via environment variables or files only
  (``token_env`` / ``token_file`` / ``username_env`` / ``password_env`` /
  ``basic_env`` ...).  Plaintext secrets in config are rejected.
* Auth headers are only sent to the source's own origin (never to an external
  ``runs_url`` or redirect target).
* Events contain metadata/counts only; raw secrets, alert payloads and data
  samples are never copied into events or evidence.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .models import Event

PLATFORM_SCHEMA = "swocts-platform-sources-v1"
STATE_SCHEMA = "swocts-platform-state-v1"

SUPPORTED_TYPES = (
    "wazuh",
    "patchmon",
    "opengrc",
    "gophish",
    "openmetadata",
    "scanopy",
    "prometheus",
    "lab_status",
    "reporting",
    "waf",
    "octelium",
)

# Direct secret keys that must never appear in platform config/auth objects.
SECRET_KEYS = {
    "token", "password", "secret", "api_key", "apikey", "key", "passphrase",
    "client_secret", "private_key", "authorization", "basic",
}
ALLOWED_AUTH_KEYS = {
    "mode",
    "username", "username_env", "username_file",
    "password_env", "password_file",
    "token_env", "token_file", "bearer_env", "bearer_file",
    "key_env", "key_file", "secret_env", "secret_file",
    "basic_env", "basic_file",
}
AUTH_REQUIRED_TYPES = {"wazuh", "patchmon", "opengrc", "gophish", "openmetadata", "scanopy"}

Transport = Callable[[str, str, dict[str, str], Any, int, bool], tuple[int, Any]]


class PlatformError(ValueError):
    """Raised for invalid platform connector config or failed read-only calls."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_text(value: Any, limit: int = 200) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).split())
    return text[:limit]


def _first(mapping: Any, *keys: str, default: Any = "") -> Any:
    if not isinstance(mapping, dict):
        return default
    for key in keys:
        value = mapping.get(key)
        if value not in (None, ""):
            return value
    return default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if value in (None, ""):
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _parse_iso(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _age_hours(*timestamps: Any) -> float | None:
    latest: datetime | None = None
    for value in timestamps:
        dt = _parse_iso(value)
        if dt is not None and (latest is None or dt > latest):
            latest = dt
    if latest is None:
        return None
    return round(max(0.0, (datetime.now(timezone.utc) - latest).total_seconds() / 3600.0), 2)


def _same_origin(base: str, url: str) -> bool:
    if not base or not (url.startswith("http://") or url.startswith("https://")):
        return True
    b = urllib.parse.urlparse(base)
    u = urllib.parse.urlparse(url)
    return (b.scheme, b.netloc) == (u.scheme, u.netloc)


def _extract_items(payload: Any, keys: tuple[str, ...] = ("data", "hosts", "results", "records", "items", "rows")) -> list[dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        # Wazuh: {"data": {"affected_items": [...]}}
        data = payload.get("data")
        if isinstance(data, dict) and isinstance(data.get("affected_items"), list):
            return [x for x in data["affected_items"] if isinstance(x, dict)]
        for key in keys:
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
    return []


def _extract_total(payload: Any, items: list[Any] | None = None) -> int:
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            if data.get("total_affected_items") is not None:
                return _to_int(data.get("total_affected_items"))
            if data.get("total") is not None:
                return _to_int(data.get("total"))
        for key in ("total", "count", "totalCount"):
            if payload.get(key) is not None:
                return _to_int(payload.get(key))
        for container in ("meta", "paging", "pagination"):
            sub = payload.get(container)
            if isinstance(sub, dict):
                for key in ("total", "totalRecords", "count"):
                    if sub.get(key) is not None:
                        return _to_int(sub.get(key))
    if isinstance(payload, list):
        return len(payload)
    return len(items or [])


# ---------------------------------------------------------------------------
# Credential references (never store secrets in config)
# ---------------------------------------------------------------------------

def _read_ref(spec: dict[str, Any], prefix: str) -> tuple[str, str]:
    env_key = f"{prefix}_env"
    file_key = f"{prefix}_file"
    if env_key in spec and str(spec.get(env_key) or "").strip():
        name = str(spec[env_key]).strip()
        return os.environ.get(name, ""), f"env:{name}"
    if file_key in spec and str(spec.get(file_key) or "").strip():
        path_text = str(spec[file_key]).strip()
        path = Path(os.path.expanduser(path_text))
        try:
            return path.read_text(encoding="utf-8").strip(), f"file:{path_text}"
        except OSError:
            return "", f"file:{path_text}"
    return "", ""


def _first_ref(spec: dict[str, Any], prefixes: tuple[str, ...]) -> tuple[str, str]:
    for prefix in prefixes:
        value, ref = _read_ref(spec, prefix)
        if value:
            return value, ref
        if ref:
            # referenced but missing: remember the first missing reference
            return "", ref
    return "", ""


def _basic_from_raw(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.lower().startswith("basic "):
        return "Basic " + text.split(None, 1)[1].strip()
    if ":" in text:
        return "Basic " + base64.b64encode(text.encode("utf-8")).decode("ascii")
    try:
        decoded = base64.b64decode(text, validate=True).decode("utf-8")
    except Exception:
        return ""
    if ":" in decoded:
        return "Basic " + text
    return ""


def resolve_auth(source: dict[str, Any]) -> dict[str, Any]:
    """Resolve auth references without raising; returns refs/missing metadata too."""
    auth = source.get("auth") if isinstance(source.get("auth"), dict) else {}
    mode = str(auth.get("mode") or "").strip().lower()
    result: dict[str, Any] = {
        "mode": "none", "token": "", "username": "", "password": "",
        "headers": {}, "refs": [], "missing": [], "configured": True,
    }

    token, token_ref = _first_ref(auth, ("token", "bearer"))
    if token_ref:
        result["refs"].append(token_ref)
        if token:
            result.update({"mode": "bearer", "token": token, "headers": {"Authorization": f"Bearer {token}"}})
            return result
        result["missing"].append(token_ref)

    # basic_env/basic_file: "key:secret", "Basic ...", base64("key:secret")
    basic_raw, basic_ref = _first_ref(auth, ("basic",))
    if basic_ref:
        result["refs"].append(basic_ref)
        header = _basic_from_raw(basic_raw) if basic_raw else ""
        if header:
            result.update({"mode": "basic", "headers": {"Authorization": header}})
            # keep raw username/password empty for basic_env; not needed for exchange
            return result
        result["missing"].append(basic_ref)

    username = str(auth.get("username") or "").strip()
    if not username:
        username, uref = _read_ref(auth, "username")
        if uref:
            result["refs"].append(uref)
            if not username:
                result["missing"].append(uref)
    key, kref = _first_ref(auth, ("key",))
    if kref:
        result["refs"].append(kref)
        if key and not username:
            username = key
        elif not key:
            result["missing"].append(kref)
    password, pref = _first_ref(auth, ("password", "secret"))
    if pref:
        result["refs"].append(pref)
        if password:
            if not username:
                username = password  # secret-only token style (unlikely)
            else:
                result.update({"mode": "basic", "username": username, "password": password})
                raw = f"{username}:{password}"
                result["headers"] = {"Authorization": "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")}
                return result
        else:
            result["missing"].append(pref)

    if username and not password:
        result.update({"mode": "basic", "username": username, "password": ""})
        return result

    if mode in ("bearer", "basic") and not result["headers"]:
        result["configured"] = False
    if not result["refs"] and not username:
        result["configured"] = False
    return result


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

def default_transport(method: str, url: str, headers: dict[str, str], data: Any,
                      timeout: int, verify_tls: bool) -> tuple[int, Any]:
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx = ssl._create_unverified_context()
    payload_bytes = data
    if isinstance(data, (dict, list)):
        payload_bytes = json.dumps(data).encode("utf-8")
        headers = {**headers, "Content-Type": "application/json"}
    elif isinstance(data, str):
        payload_bytes = data.encode("utf-8")
    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, raw[:2000]
    try:
        return status, json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError:
        return status, raw


class PlatformHttp:
    """Thin read-only client with origin-scoped auth headers."""

    def __init__(self, source: dict[str, Any], transport: Transport | None = None):
        self.source = source
        self.type = str(source.get("type") or "")
        self.base = str(source.get("url") or "").rstrip("/")
        self.timeout = int(source.get("timeout") or 10)
        self.verify_tls = bool(source.get("verify_tls", True))
        self.transport = transport or default_transport
        self.auth = resolve_auth(source)
        self.requests = 0

    def require_auth(self) -> dict[str, Any]:
        if self.auth.get("missing"):
            raise PlatformError("missing credential reference: " + ", ".join(self.auth["missing"]))
        if not self.auth.get("configured") or self.auth.get("mode") == "none":
            raise PlatformError("credentials are not configured (use *_env/*_file references)")
        return self.auth

    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not self.base:
            raise PlatformError("source URL is not configured")
        return self.base + (path if path.startswith("/") else "/" + path)

    def request(self, method: str, path: str, headers: dict[str, str] | None = None,
                data: Any = None, auth: bool = True) -> Any:
        url = self.url(path)
        request_headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "swocts-platform/1.0"}
        if headers:
            request_headers.update(headers)
        if auth and _same_origin(self.base, url):
            request_headers.update(self.auth.get("headers") or {})
        self.requests += 1
        try:
            status, payload = self.transport(method, url, request_headers, data, self.timeout, self.verify_tls)
        except Exception as exc:  # noqa: BLE001 - never leak credential headers
            label = urllib.parse.urlparse(url).path or path
            raise PlatformError(f"request failed for {label}: {type(exc).__name__}") from exc
        if status is None or status < 200 or status >= 300:
            label = urllib.parse.urlparse(url).path or path
            raise PlatformError(f"HTTP {status} for {label}")
        return payload

    def get_json(self, path: str, headers: dict[str, str] | None = None, auth: bool = True) -> Any:
        payload = self.request("GET", path, headers=headers, auth=auth)
        if payload is None:
            raise PlatformError(f"empty response for {urllib.parse.urlparse(self.url(path)).path}")
        if not isinstance(payload, (dict, list)):
            raise PlatformError(f"non-JSON response for {urllib.parse.urlparse(self.url(path)).path}")
        return payload

    def get_text(self, path: str, headers: dict[str, str] | None = None, auth: bool = True) -> str:
        payload = self.request("GET", path, headers=headers, auth=auth)
        if isinstance(payload, (dict, list)):
            return json.dumps(payload, sort_keys=True)
        return "" if payload is None else str(payload)


def _try_get(client: PlatformHttp, path: str, headers: dict[str, str] | None = None,
             auth: bool = True, text: bool = False) -> tuple[Any, str]:
    try:
        payload = client.get_text(path, headers=headers, auth=auth) if text else client.get_json(path, headers=headers, auth=auth)
        return payload, ""
    except Exception as exc:  # noqa: BLE001
        return None, _safe_text(exc, 240)


def _event(**kwargs: Any) -> Event:
    metadata = kwargs.get("metadata") if isinstance(kwargs.get("metadata"), dict) else {}
    event = Event(
        ts=str(kwargs.get("ts") or ""),
        source=str(kwargs.get("source") or ""),
        kind=str(kwargs.get("kind") or ""),
        category=str(kwargs.get("category") or ""),
        action=str(kwargs.get("action") or ""),
        severity=str(kwargs.get("severity") or ""),
        signature=_safe_text(kwargs.get("signature"), 200),
        signature_id=_safe_text(kwargs.get("signature_id"), 120),
        app=_safe_text(kwargs.get("app"), 80),
        domain=_safe_text(kwargs.get("domain"), 160),
        http_host=_safe_text(kwargs.get("http_host"), 160),
        http_method=_safe_text(kwargs.get("http_method"), 20),
        http_url=_safe_text(kwargs.get("http_url"), 300),
        src_ip=_safe_text(kwargs.get("src_ip"), 80),
        dst_ip=_safe_text(kwargs.get("dst_ip"), 80),
        metadata=metadata,
    )
    return event


# ---------------------------------------------------------------------------
# Source fetchers: each returns (events, warnings)
# ---------------------------------------------------------------------------

def _wazuh_auth_headers(client: PlatformHttp) -> dict[str, str]:
    auth = client.require_auth()
    if auth.get("mode") == "bearer" and auth.get("token"):
        return {"Authorization": f"Bearer {auth['token']}"}
    if auth.get("mode") == "basic" and auth.get("username") and auth.get("password"):
        raw = f"{auth['username']}:{auth['password']}"
        basic = "Basic " + base64.b64encode(raw.encode("utf-8")).decode("ascii")
        path = str((client.source.get("options") or {}).get("auth_path") or "/security/user/authenticate")
        payload = client.request("POST", path, headers={"Authorization": basic}, data=b"", auth=False)
        token = ""
        if isinstance(payload, dict):
            data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
            token = str(data.get("token") or payload.get("token") or "")
        if not token:
            raise PlatformError("wazuh authentication did not return a token")
        return {"Authorization": f"Bearer {token}"}
    raise PlatformError("wazuh requires bearer token or username/password credentials")


def _wazuh_category(obj: dict[str, Any], existing: str) -> str:
    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    groups = " ".join(str(g) for g in rule.get("groups") or [] if isinstance(g, (str, int)))
    text = " ".join([groups, str(rule.get("description") or ""), str(obj.get("location") or "")]).lower()
    if any(tok in text for tok in ("vulnerability", "cve-", "vuln-detector", "vulnerability-detector")):
        return "vulnerability"
    if any(tok in text for tok in ("sca-", "security configuration", "compliance", "policy")):
        return "compliance"
    if any(tok in text for tok in ("malware", "rootcheck", "virus", "trojan", "ransomware", "intrusion", "attack", "exploit", "brute force", "authentication failure")):
        return "malicious"
    return existing or "security-alert"


def fetch_wazuh(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    headers = _wazuh_auth_headers(client)
    alerts_path = str(opts.get("alerts_path") or "").strip()
    agents_path = str(opts.get("agents_path") or "/agents?limit=500")
    alerts: list[dict[str, Any]] = []
    if alerts_path:
        # Wazuh Manager API v4 does not expose /alerts (alerts live in the
        # Wazuh indexer or alerts.json). Only call an explicit override path;
        # the default path is empty so normal collection only uses /agents.
        alerts_payload, err = _try_get(client, alerts_path, headers=headers, auth=False)
        if err:
            warnings.append(f"alerts: {err}")
        elif alerts_payload is not None:
            try:
                from .normalize import normalize_wazuh_alert
                alerts = _extract_items(alerts_payload)
                for obj in alerts:
                    base = normalize_wazuh_alert(obj)
                    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
                    agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
                    events.append(_event(
                        ts=base.ts or now, source="wazuh", kind="alert",
                        category=_wazuh_category(obj, base.category),
                        action=base.action or "alert", severity=base.severity,
                        signature=base.signature or _safe_text(rule.get("description"), 200),
                        signature_id=base.signature_id, app=base.app,
                        metadata={
                            "platform": "wazuh-api",
                            "agent_name": _safe_text(_first(agent, "name")),
                            "agent_id": _safe_text(_first(agent, "id")),
                            "groups": [str(g) for g in (rule.get("groups") or [])[:8]],
                            "rule_level": _safe_text(_first(rule, "level")),
                            "location": _safe_text(obj.get("location")),
                        },
                    ))
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"alerts normalization: {type(exc).__name__}")
    agents_payload, err = _try_get(client, agents_path, headers=headers, auth=False)
    agents: list[dict[str, Any]] = []
    if err:
        warnings.append(f"agents: {err}")
    elif agents_payload is not None:
        agents = _extract_items(agents_payload)
        active = 0
        for agent in agents:
            status = str(agent.get("status") or "").lower()
            is_active = status == "active"
            active += 1 if is_active else 0
            os_info = agent.get("os") if isinstance(agent.get("os"), dict) else {}
            events.append(_event(
                ts=str(_first(agent, "lastKeepAlive", "last_keep_alive", default=now)), source="wazuh", kind="endpoint",
                category="inventory",
                action="active" if is_active else ("pending" if status == "pending" else "disconnected"),
                severity="info" if is_active else "warning",
                signature=_safe_text(_first(agent, "name", "id")),
                signature_id=_safe_text(_first(agent, "id")),
                metadata={
                    "platform": "wazuh-api", "status": status or "unknown",
                    "ip": _safe_text(_first(agent, "ip", "registerIP", "register_ip")),
                    "os": _safe_text(_first(os_info, "name", "platform")),
                    "os_version": _safe_text(_first(os_info, "version")),
                    "agent_version": _safe_text(_first(agent, "version")),
                    "groups": [str(g) for g in (agent.get("group") or [])[:6]] if isinstance(agent.get("group"), list) else [],
                    "node": _safe_text(_first(agent, "node_name")),
                },
            ))
        events.append(_event(
            ts=now, source="wazuh", kind="wazuh-health", category="monitoring",
            action="healthy" if agents and active == len(agents) else ("degraded" if agents else "empty"),
            severity="info" if agents and active == len(agents) else "warning",
            signature="Wazuh agent health",
            metadata={
                "platform": "wazuh-api", "agents_total": len(agents), "agents_active": active,
                "agents_disconnected": len(agents) - active, "alerts_observed": len(alerts),
            },
        ))
    if not events and warnings:
        raise PlatformError("; ".join(warnings))
    if not events:
        warnings.append("no Wazuh alerts or agents returned")
    return events, warnings


def fetch_patchmon(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    client.require_auth()
    stats_path = str(opts.get("stats_path") or "/api/v1/gethomepage/stats")
    payload, err = _try_get(client, stats_path)
    if err:
        warnings.append(f"stats: {err}")
    elif isinstance(payload, dict):
        security = _to_int(_first(payload, "security_updates", default=0))
        needing = _to_int(_first(payload, "hosts_needing_updates", default=0))
        awaiting = _to_int(_first(payload, "awaiting_data_hosts", default=0))
        # Zero-trust patch posture is about pending *security* updates (and
        # stale/awaiting hosts). Routine package updates (e.g. a rolling
        # workstation distro) stay visible in metadata but do not keep a
        # security posture control in gap forever.
        under = security > 0 or awaiting > 0
        events.append(_event(
            ts=now, source="patchmon", kind="patch-summary", category="patch",
            action="updates-pending" if under else "current",
            severity="high" if security > 0 else ("medium" if awaiting > 0 else "info"),
            signature="PatchMon fleet patch posture",
            metadata={
                "platform": "patchmon",
                "total_hosts": _to_int(_first(payload, "total_hosts", default=0)),
                "hosts_needing_updates": needing,
                "security_updates": security,
                "up_to_date_hosts": _to_int(_first(payload, "up_to_date_hosts", default=0)),
                "total_outdated_packages": _to_int(_first(payload, "total_outdated_packages", default=0)),
                "hosts_with_security_updates": _to_int(_first(payload, "hosts_with_security_updates", default=0)),
                "awaiting_data_hosts": awaiting,
                "last_updated": _safe_text(_first(payload, "last_updated")),
            },
        ))

    hosts_path = opts.get("hosts_path", "/api/v1/api/hosts")
    if hosts_path:
        hosts_payload, err = _try_get(client, str(hosts_path))
        if err:
            warnings.append(f"hosts: {err}")
        elif hosts_payload is not None:
            for host in _extract_items(hosts_payload, ("hosts", "data", "results", "items")):
                name = _safe_text(_first(host, "hostname", "name", "fqdn", "id", default="unknown"), 120)
                sec = _to_int(_first(host, "security_updates", "security_updates_available", "security", default=0))
                upd = _to_int(_first(host, "updates_available", "updates", "outdated_packages", "packages_outdated", default=0))
                needs = bool(_first(host, "needs_updates", "needs_update", default=False)) or sec > 0 or upd > 0
                events.append(_event(
                    ts=str(_first(host, "last_updated", "last_seen", "updated_at", default=now))[:32] or now,
                    source="patchmon", kind="patch-host", category="patch",
                    action="updates-pending" if needs else "current",
                    severity="high" if sec > 0 else ("medium" if needs else "info"),
                    signature=name, signature_id=_safe_text(_first(host, "id")),
                    metadata={
                        "platform": "patchmon", "hostname": name,
                        "os": _safe_text(_first(host, "os", "os_type", "operating_system")),
                        "os_version": _safe_text(_first(host, "os_version")),
                        "security_updates": sec, "updates_available": upd,
                        "needs_updates": needs,
                    },
                ))

    runs_url = str(opts.get("runs_url") or "").strip()
    if runs_url:
        runs_payload, err = _try_get(client, runs_url, auth=False)
        if err:
            warnings.append(f"runs: {err}")
        elif isinstance(runs_payload, dict) and runs_payload.get("available") is not False:
            failed = _to_int(runs_payload.get("failed_24h"))
            awaiting = _to_int(runs_payload.get("awaiting_approval"))
            running = _to_int(runs_payload.get("running"))
            completed = _to_int(runs_payload.get("completed_24h"))
            if failed:
                action, sev = "failed", "high"
            elif awaiting:
                action, sev = "awaiting-approval", "medium"
            elif running:
                action, sev = "running", "info"
            elif completed:
                action, sev = "completed", "info"
            else:
                action, sev = "idle", "info"
            events.append(_event(
                ts=now, source="patchmon", kind="patch-run", category="patch",
                action=action, severity=sev, signature="PatchMon patch runs",
                metadata={
                    "platform": "patchmon", "running": running, "awaiting_approval": awaiting,
                    "failed_24h": failed, "completed_24h": completed,
                    "last": _safe_text(runs_payload.get("last")),
                    "last_status": _safe_text(runs_payload.get("last_status")),
                },
            ))
    if not events and warnings:
        raise PlatformError("; ".join(warnings))
    return events, warnings


def fetch_opengrc(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    client.require_auth()
    resources = opts.get("resources") or ["standards", "controls", "applications", "assets", "risks", "policies", "audits", "vendors"]
    per_page = max(1, min(int(opts.get("per_page", 100)), 200))
    counts: dict[str, int] = {}
    asset_items: list[dict[str, Any]] = []
    first_asset_payload: Any = None
    for resource in resources:
        path = f"/api/{resource}?per_page={per_page}&page=1"
        payload, err = _try_get(client, path)
        if err:
            warnings.append(f"{resource}: {err}")
            continue
        items = _extract_items(payload)
        total = _extract_total(payload, items)
        counts[str(resource)] = total
        if resource == "assets" and payload is not None:
            asset_items = items
            first_asset_payload = payload
    if not counts and warnings:
        raise PlatformError("; ".join(warnings))
    governed = counts.get("controls", 0) > 0 or counts.get("assets", 0) > 0 or counts.get("standards", 0) > 0
    events.append(_event(
        ts=now, source="opengrc", kind="governance-summary", category="governance",
        action="governed" if governed else "available", severity="info",
        signature="OpenGRC governance register",
        metadata={"platform": "opengrc", "counts": counts},
    ))
    if asset_items:
        for asset in asset_items:
            name = _safe_text(_first(asset, "name", "asset_tag", "hostname", "id", default="asset"), 160)
            active = asset.get("is_active", True) not in (False, 0, "0", "false")
            events.append(_event(
                ts=str(_first(asset, "updated_at", "created_at", default=now))[:32] or now,
                source="opengrc", kind="governance-asset", category="asset-register",
                action="registered" if active else "retired",
                severity="info", signature=name,
                signature_id=_safe_text(_first(asset, "id")),
                metadata={
                    "platform": "opengrc",
                    "asset_tag": _safe_text(_first(asset, "asset_tag")),
                    "hostname": _safe_text(_first(asset, "hostname")),
                    "ip_address": _safe_text(_first(asset, "ip_address")),
                    "asset_type": _safe_text(_first(asset, "asset_type")),
                    "operating_system": _safe_text(_first(asset, "operating_system")),
                    "is_active": active,
                },
            ))
    elif first_asset_payload is not None and counts.get("assets", 0) == 0:
        warnings.append("assets: register is empty")
    return events, warnings


def fetch_gophish(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    client.require_auth()
    counts: dict[str, int] = {}
    campaigns: list[dict[str, Any]] = []
    for key, path in (("campaigns", "/api/campaigns/"), ("groups", "/api/groups/"),
                      ("templates", "/api/templates/"), ("pages", "/api/pages/")):
        payload, err = _try_get(client, path)
        if err:
            warnings.append(f"{key}: {err}")
            continue
        items = _extract_items(payload)
        counts[key] = _extract_total(payload, items)
        if key == "campaigns":
            campaigns = items
    if not counts and warnings:
        raise PlatformError("; ".join(warnings))
    def _nonzero_date(value: Any) -> str:
        text = _safe_text(value, 40)
        return "" if text.startswith("0001-01-01") else text

    for camp in campaigns:
        status = _safe_text(_first(camp, "status"), 80)
        low = status.lower()
        if "complete" in low:
            action = "completed"
        elif "progress" in low or "email sent" in low or "sending" in low:
            action = "active"
        elif "schedul" in low or "queue" in low:
            action = "scheduled"
        else:
            action = "draft"
        template = camp.get("template") if isinstance(camp.get("template"), dict) else {}
        page = camp.get("page") if isinstance(camp.get("page"), dict) else {}
        groups = camp.get("groups") if isinstance(camp.get("groups"), list) else []
        created = _nonzero_date(_first(camp, "created_date"))
        launched = _nonzero_date(_first(camp, "launch_date"))
        completed = _nonzero_date(_first(camp, "completed_date"))
        events.append(_event(
            ts=completed or launched or created or now,
            source="gophish", kind="phishing-campaign", category="phishing",
            action=action, severity="info",
            signature=_safe_text(_first(camp, "name", default="campaign")),
            signature_id=_safe_text(_first(camp, "id")),
            metadata={
                "platform": "gophish", "status": status,
                "created_date": created,
                "launch_date": launched,
                "completed_date": completed,
                "template": _safe_text(_first(template, "name")),
                "page": _safe_text(_first(page, "name")),
                "group_count": len(groups),
            },
        ))
    events.append(_event(
        ts=now, source="gophish", kind="phishing-summary", category="phishing-program",
        action="configured", severity="info", signature="GoPhish awareness programme",
        metadata={"platform": "gophish", "counts": counts},
    ))
    return events, warnings


def fetch_openmetadata(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    client.require_auth()
    limit = max(1, min(int(opts.get("limit", 100)), 500))
    endpoints = opts.get("endpoints") if isinstance(opts.get("endpoints"), dict) else {}
    defaults = {
        "tables": f"/api/v1/tables?limit={limit}",
        "databases": f"/api/v1/databases?limit={limit}",
        "schemas": f"/api/v1/databaseSchemas?limit={limit}",
        "services": f"/api/v1/services/databaseServices?limit={limit}",
        "glossary_terms": f"/api/v1/glossaryTerms?limit={limit}",
        "classifications": f"/api/v1/classifications?limit={limit}",
    }
    counts: dict[str, int] = {}
    tables: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    for key, default_path in defaults.items():
        path = endpoints.get(key, default_path)
        if path in (None, False, ""):
            continue
        payload, err = _try_get(client, str(path))
        if err:
            warnings.append(f"{key}: {err}")
            continue
        items = _extract_items(payload)
        counts[key] = _extract_total(payload, items)
        if key == "tables":
            tables = items
        elif key == "services":
            services = items
    if not counts and warnings:
        raise PlatformError("; ".join(warnings))
    for table in tables:
        tags = []
        for tag in table.get("tags") or []:
            if isinstance(tag, dict):
                label = _first(tag.get("tagLabel") if isinstance(tag.get("tagLabel"), dict) else {}, "name", default="")
                if label:
                    tags.append(_safe_text(label, 80))
        owners = []
        for owner in table.get("owners") or []:
            if isinstance(owner, dict):
                label = _first(owner, "name", "displayName", "email", default="")
                if label:
                    owners.append(_safe_text(label, 80))
        fqn = _safe_text(_first(table, "fullyQualifiedName", "name", "displayName", default="table"), 200)
        db = table.get("database") if isinstance(table.get("database"), dict) else {}
        schema = table.get("databaseSchema") if isinstance(table.get("databaseSchema"), dict) else {}
        service = table.get("service") if isinstance(table.get("service"), dict) else {}
        events.append(_event(
            ts=str(_first(table, "updatedAt", "updated_at", default=now))[:32] or now,
            source="openmetadata", kind="data-asset", category="data-governance",
            action="cataloged", severity="info", signature=fqn,
            signature_id=_safe_text(_first(table, "id")),
            metadata={
                "platform": "openmetadata", "name": _safe_text(_first(table, "name")),
                "service": _safe_text(_first(service, "name")),
                "database": _safe_text(_first(db, "name")),
                "schema": _safe_text(_first(schema, "name")),
                "columns": len(table.get("columns") or []) if isinstance(table.get("columns"), list) else 0,
                "tags": tags[:8], "owners": owners[:4],
            },
        ))
    for svc in services:
        events.append(_event(
            ts=str(_first(svc, "updatedAt", "updated_at", default=now))[:32] or now,
            source="openmetadata", kind="data-service", category="data-governance",
            action="cataloged", severity="info",
            signature=_safe_text(_first(svc, "fullyQualifiedName", "name", default="service"), 200),
            signature_id=_safe_text(_first(svc, "id")),
            metadata={
                "platform": "openmetadata",
                "name": _safe_text(_first(svc, "name")),
                "service_type": _safe_text(_first(svc, "serviceType")),
                "owners": len(svc.get("owners") or []) if isinstance(svc.get("owners"), list) else 0,
            },
        ))
    has_assets = counts.get("tables", 0) > 0 or counts.get("services", 0) > 0 or counts.get("databases", 0) > 0
    events.append(_event(
        ts=now, source="openmetadata", kind="data-catalog-summary", category="data-governance",
        action="cataloged" if has_assets else "empty", severity="info",
        signature="OpenMetadata data catalog",
        metadata={"platform": "openmetadata", "counts": counts},
    ))
    return events, warnings


def _scanopy_os_name(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("name", "distribution", "os", "family"):
            raw = value.get(key)
            if isinstance(raw, str) and raw.strip():
                raw = raw.strip()
                return {"FreeBsd": "FreeBSD", "MacOs": "macOS", "Linux": "Linux", "Windows": "Windows"}.get(raw, raw)
        return ""
    return value.strip() if isinstance(value, str) else ""


def fetch_scanopy(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    client.require_auth()
    hosts_payload, err = _try_get(client, "/api/v1/hosts?limit=500")
    hosts: list[dict[str, Any]] = []
    if err:
        warnings.append(f"hosts: {err}")
    else:
        def unwrap(payload: Any) -> list[dict[str, Any]]:
            if isinstance(payload, dict) and payload.get("success") is False:
                raise PlatformError("scanopy API returned success=false")
            data = payload.get("data") if isinstance(payload, dict) and "data" in payload else payload
            return [x for x in (data if isinstance(data, list) else []) if isinstance(x, dict)]
        try:
            hosts = unwrap(hosts_payload)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"hosts: {_safe_text(exc)}")
    host_events: list[Event] = []
    for host in hosts:
        if host.get("hidden") or host.get("dismissed_at"):
            continue
        services = []
        for svc in host.get("services") or []:
            if isinstance(svc, dict):
                name = _safe_text(_first(svc, "name", "service_definition"), 80)
                if name and name.lower() not in ("unclaimed open ports", "unclaimed open port") and name not in services:
                    services.append(name)
        ips = []
        for entry in host.get("ip_addresses") or []:
            if isinstance(entry, dict) and entry.get("ip_address"):
                ips.append(_safe_text(entry.get("ip_address"), 64))
        macs = [str(i.get("mac_address")) for i in (host.get("interfaces") or []) if isinstance(i, dict) and i.get("mac_address")]
        ports = len([p for p in (host.get("ports") or []) if isinstance(p, dict)])
        virt = host.get("virtualization_metadata") if isinstance(host.get("virtualization_metadata"), dict) else {}
        details = virt.get("details") if isinstance(virt.get("details"), dict) else {}
        label = _safe_text(_first(host, "display_name", "name", "hostname", default=(ips[0] if ips else "host")), 120)
        os_name = _scanopy_os_name(host.get("os"))
        host_events.append(_event(
            ts=str(host.get("last_seen_at") or now)[:32] or now,
            source="scanopy", kind="network-host", category="inventory",
            action="discovered", severity="info", signature=label,
            signature_id=_safe_text(_first(host, "id")),
            metadata={
                "platform": "scanopy", "hostname": _safe_text(_first(host, "hostname")),
                "ip": ips[0] if ips else "", "ip_addresses": ips[:6], "mac": macs[0] if macs else "",
                "os": _safe_text(os_name), "device_type": _safe_text(_first(host, "device_type")),
                "services": sorted(services, key=str.lower)[:12], "open_ports": ports,
                "tags": [str(t) for t in (host.get("tags") or [])[:8]],
                "virtualization_guest": _safe_text(_first(virt, "type")),
                "virtualization_parent_id": _safe_text(_first(host, "virtualization_parent_host_id")),
                "vmid": _safe_text(_first(details, "vm_id")),
            },
        ))
    events.extend(host_events)

    # Discovery freshness + daemon health.
    discoveries_payload, err = _try_get(client, "/api/v1/discoveries?limit=20")
    if err:
        warnings.append(f"discoveries: {err}")
    elif discoveries_payload is not None:
        items = discoveries_payload.get("data") if isinstance(discoveries_payload, dict) and "data" in discoveries_payload else discoveries_payload
        items = items if isinstance(items, list) else []
        latest: tuple[float, dict[str, Any], dict[str, Any]] | None = None
        for item in items:
            if not isinstance(item, dict):
                continue
            run_type = item.get("run_type") if isinstance(item.get("run_type"), dict) else {}
            if run_type.get("type") != "Historical":
                continue
            results = run_type.get("results") if isinstance(run_type.get("results"), dict) else {}
            finished = _parse_iso(results.get("finished_at"))
            created = _parse_iso(item.get("created_at"))
            key = (finished or created or datetime.min.replace(tzinfo=timezone.utc)).timestamp()
            if latest is None or key > latest[0]:
                latest = (key, item, results)
        if latest is not None:
            _, item, results = latest
            phase = str(results.get("phase") or "unknown")
            max_age = float(opts.get("max_scan_age_hours", 36))
            age = _age_hours(results.get("finished_at"))
            fresh = phase.lower() in ("complete", "completed") and (age is not None and age <= max_age)
            events.append(_event(
                ts=str(results.get("finished_at") or results.get("started_at") or now)[:32] or now,
                source="scanopy", kind="discovery-scan", category="inventory",
                action="completed" if fresh else "stale",
                severity="info" if fresh else "warning",
                signature="Scanopy network discovery",
                signature_id=_safe_text(_first(item, "id")),
                metadata={
                    "platform": "scanopy", "phase": phase,
                    "started_at": _safe_text(results.get("started_at")),
                    "finished_at": _safe_text(results.get("finished_at")),
                    "hosts_discovered": _to_int(results.get("hosts_discovered")),
                    "warnings": len(results.get("warnings") or []) if isinstance(results.get("warnings"), list) else 0,
                    "age_hours": age, "max_age_hours": max_age,
                    "hosts_total": len(host_events),
                },
            ))
        else:
            events.append(_event(
                ts=now, source="scanopy", kind="discovery-scan", category="inventory",
                action="stale", severity="warning", signature="Scanopy network discovery",
                metadata={"platform": "scanopy", "phase": "never", "hosts_total": len(host_events)},
            ))
    daemons_payload, err = _try_get(client, "/api/v1/daemons")
    if err:
        warnings.append(f"daemons: {err}")
    elif daemons_payload is not None:
        data = daemons_payload.get("data") if isinstance(daemons_payload, dict) and "data" in daemons_payload else daemons_payload
        daemons = [d for d in (data if isinstance(data, list) else []) if isinstance(d, dict)]
        healthy = 0
        for d in daemons:
            health = str(d.get("health") or "").lower()
            if health in ("healthy", "ok", "up") and not d.get("is_unreachable"):
                healthy += 1
        events.append(_event(
            ts=now, source="scanopy", kind="discovery-daemons", category="monitoring",
            action="healthy" if daemons and healthy == len(daemons) else ("degraded" if daemons else "empty"),
            severity="info" if daemons and healthy == len(daemons) else "warning",
            signature="Scanopy daemon health",
            metadata={"platform": "scanopy", "daemons_total": len(daemons), "daemons_healthy": healthy},
        ))
    if not events and warnings:
        raise PlatformError("; ".join(warnings))
    return events, warnings


def fetch_prometheus(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    alerts_payload, err = _try_get(client, "/api/v1/alerts")
    alerts: list[dict[str, Any]] = []
    if err:
        warnings.append(f"alerts: {err}")
    elif isinstance(alerts_payload, dict):
        alerts = ((alerts_payload.get("data") or {}).get("alerts") or []) if isinstance(alerts_payload.get("data"), dict) else []
    targets_payload, err = _try_get(client, "/api/v1/targets?state=active")
    targets: list[dict[str, Any]] = []
    if err:
        warnings.append(f"targets: {err}")
    elif isinstance(targets_payload, dict):
        targets = ((targets_payload.get("data") or {}).get("activeTargets") or []) if isinstance(targets_payload.get("data"), dict) else []
    rules_payload, err = _try_get(client, "/api/v1/rules?type=alert")
    groups: list[dict[str, Any]] = []
    if err:
        warnings.append(f"rules: {err}")
    elif isinstance(rules_payload, dict):
        groups = ((rules_payload.get("data") or {}).get("groups") or []) if isinstance(rules_payload.get("data"), dict) else []
    rule_count = sum(len(g.get("rules") or []) for g in groups if isinstance(g, dict))
    firing = 0
    pending = 0
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        labels = alert.get("labels") if isinstance(alert.get("labels"), dict) else {}
        annotations = alert.get("annotations") if isinstance(alert.get("annotations"), dict) else {}
        state = str(alert.get("state") or "firing").lower()
        if state == "firing":
            firing += 1
        else:
            pending += 1
        events.append(_event(
            ts=str(alert.get("activeAt") or now)[:32] or now,
            source="monitoring", kind="alert", category="monitoring", action=state,
            severity=_safe_text(_first(labels, "severity", default="warning")),
            signature=_safe_text(_first(labels, "alertname", default="alert")),
            metadata={
                "platform": "prometheus", "instance": _safe_text(_first(labels, "instance")),
                "job": _safe_text(_first(labels, "job")), "namespace": _safe_text(_first(labels, "namespace")),
                "summary": _safe_text(_first(annotations, "summary"), 160),
                "active_at": _safe_text(alert.get("activeAt")),
            },
        ))
    up = 0
    down = 0
    for target in targets:
        if not isinstance(target, dict):
            continue
        labels = target.get("labels") if isinstance(target.get("labels"), dict) else {}
        health = str(target.get("health") or "unknown").lower()
        if health == "up":
            up += 1
        else:
            down += 1
            events.append(_event(
                ts=str(target.get("lastScrape") or now)[:32] or now,
                source="monitoring", kind="target", category="monitoring", action="down",
                severity="warning",
                signature=_safe_text(f"{_first(labels, 'job', default='target')} / {_first(labels, 'instance', default='')}".strip(" /")),
                metadata={
                    "platform": "prometheus", "job": _safe_text(_first(labels, "job")),
                    "instance": _safe_text(_first(labels, "instance")),
                    "health": health, "last_error": _safe_text(target.get("lastError"), 160),
                    "last_scrape": _safe_text(target.get("lastScrape")),
                },
            ))
    active = bool(targets) and bool(groups) and up > 0
    events.append(_event(
        ts=now, source="monitoring", kind="monitoring-summary", category="monitoring",
        action="active" if active else "degraded",
        severity="info" if active else "warning",
        signature="Prometheus monitoring posture",
        metadata={
            "platform": "prometheus", "targets_total": len(targets), "targets_up": up,
            "targets_down": down, "rule_groups": len(groups), "rules": rule_count,
            "alerts_firing": firing, "alerts_pending": pending,
        },
    ))
    if not events and warnings:
        raise PlatformError("; ".join(warnings))
    return events, warnings


def _parse_prometheus_metrics(text: str) -> dict[str, float]:
    metrics: dict[str, float] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # accept unlabeled samples only for the summary metrics we consume
        name = line.split(" ", 1)[0].split("{", 1)[0]
        parts = line.rsplit(" ", 1)
        if len(parts) != 2:
            continue
        try:
            metrics[name] = float(parts[1])
        except ValueError:
            continue
    return metrics


def fetch_lab_status(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    path = str(opts.get("metrics_path") or "/metrics")
    text, err = _try_get(client, path, text=True)
    if err:
        raise PlatformError(f"metrics: {err}")
    metrics = _parse_prometheus_metrics(str(text or ""))
    if not metrics:
        raise PlatformError("no metrics returned")
    level = int(metrics.get("lab_health_level", 0))
    issues = int(metrics.get("lab_health_issues", 0))
    action = "healthy" if level <= 0 else ("warning" if level == 1 else "critical")
    severity = "info" if level <= 0 else ("warning" if level == 1 else "high")
    wanted = {
        "lab_health_level": level, "lab_health_issues": issues,
        "lab_backups_covered": int(metrics.get("lab_backups_covered", 0)),
        "lab_backups_total": int(metrics.get("lab_backups_total", 0)),
        "lab_patchmon_security_updates": int(metrics.get("lab_patchmon_security_updates", 0)),
        "lab_patchmon_hosts_needing_updates": int(metrics.get("lab_patchmon_hosts_needing_updates", 0)),
        "lab_patchmon_hosts_awaiting_data": int(metrics.get("lab_patchmon_hosts_awaiting_data", 0)),
        "lab_patchmon_runs_failed_24h": int(metrics.get("lab_patchmon_runs_failed_24h", 0)),
        "lab_scanopy_available": int(metrics.get("lab_scanopy_available", 0)),
        "lab_scanopy_hosts_total": int(metrics.get("lab_scanopy_hosts_total", 0)),
        "lab_scanopy_scan_age_seconds": metrics.get("lab_scanopy_scan_age_seconds"),
        "lab_opengrc_configured": int(metrics.get("lab_opengrc_configured", 0)),
        "lab_secondary_backup_ok": int(metrics.get("lab_secondary_backup_ok", 0)),
    }
    events.append(_event(
        ts=now, source="monitoring", kind="lab-health", category="monitoring",
        action=action, severity=severity, signature="Lab status aggregate health",
        metadata={"platform": "lab-status", **wanted},
    ))
    return events, warnings


def _report_manifest_event(report_dir: Path, verify_files: bool) -> Event:
    manifest_path = report_dir / "manifest.json"
    sha_path = report_dir / "manifest.sha256"
    manifest: dict[str, Any] = {}
    try:
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw.decode("utf-8", "replace")) if raw.strip() else {}
    except (OSError, json.JSONDecodeError):
        manifest = {}
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path.is_file() else ""
    expected = ""
    if sha_path.is_file():
        try:
            expected = sha_path.read_text(encoding="utf-8").strip().split()[0]
        except (OSError, IndexError):
            expected = ""
    manifest_ok = bool(manifest_sha and expected and manifest_sha == expected)
    files = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    files_present = 0
    files_verified = 0
    for entry in files:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("filename") or "")
        if not name or "/" in name or "\\" in name or ".." in name:
            continue
        path = report_dir / name
        if not path.is_file():
            continue
        files_present += 1
        if verify_files:
            expected_file = str(entry.get("sha256") or "")
            try:
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                actual = ""
            if expected_file and actual == expected_file:
                files_verified += 1
    ok = manifest_ok and bool(manifest) and (not verify_files or files_verified == len([f for f in files if isinstance(f, dict)]))
    report_id = str(manifest.get("report_id") or report_dir.name)
    title = str(manifest.get("report_title") or report_id)
    severity = str(manifest.get("severity") or "info")
    ts = str(manifest.get("generated_at_utc") or "")
    return _event(
        ts=ts, source="reporting", kind="report", category="reporting",
        action="verified" if ok else "tampered",
        severity="info" if ok else "high", signature=title, signature_id=report_id,
        metadata={
            "platform": "reporting-archive",
            "report_type": _safe_text(manifest.get("report_type")),
            "generated_at_utc": _safe_text(ts),
            "generated_by": _safe_text(manifest.get("generated_by")),
            "severity_label": _safe_text(severity, 40),
            "export_count": len(files), "files_present": files_present,
            "files_verified": files_verified if verify_files else None,
            "verify_files": bool(verify_files),
            "manifest_sha256_matches": manifest_ok,
            "manifest_sha256": manifest_sha,
        },
    )


def fetch_reporting(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    warnings: list[str] = []
    events: list[Event] = []
    # 1) Health endpoint (no auth required for /api/health).
    if client.base:
        payload, err = _try_get(client, str(opts.get("health_path") or "/api/health"), auth=False)
        if err:
            warnings.append(f"health: {err}")
        elif isinstance(payload, dict):
            healthy = str(payload.get("status") or "").lower() == "ok"
            events.append(_event(
                ts=str(payload.get("checked_at_utc") or now), source="reporting",
                kind="reporting-health", category="reporting",
                action="healthy" if healthy else "degraded",
                severity="info" if healthy else "warning",
                signature=_safe_text(payload.get("service") or "RCCMS Reporting"),
                metadata={
                    "platform": "reporting-health",
                    "service": _safe_text(payload.get("service")),
                    "version": _safe_text(payload.get("version")),
                    "oidc_configured": bool(payload.get("oidc_configured")),
                    "scanopy_configured": bool(payload.get("scanopy_configured")),
                    "checked_at_utc": _safe_text(payload.get("checked_at_utc")),
                },
            ))
    # 2) Report archive manifests (local directory or mounted volume).
    archive_raw = str(opts.get("archive_path") or source.get("path") or "").strip()
    if archive_raw:
        archive = Path(os.path.expanduser(archive_raw))
        if not archive.is_dir():
            warnings.append(f"archive_path not accessible: {archive_raw}")
        else:
            max_reports = max(1, int(opts.get("max_reports", 50)))
            verify_files = bool(opts.get("verify_files", False))
            dirs = [d for d in archive.iterdir() if d.is_dir() and (d / "manifest.json").is_file()]
            dirs.sort(key=lambda d: (d / "manifest.json").stat().st_mtime, reverse=True)
            for d in dirs[:max_reports]:
                try:
                    events.append(_report_manifest_event(d, verify_files))
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"report {d.name}: {type(exc).__name__}")
            if not dirs:
                warnings.append("archive contains no report manifests")
    if not events and warnings:
        raise PlatformError("; ".join(warnings))
    return events, warnings


def _waf_severity(raw: str) -> str:
    value = str(raw or "").strip().lower()
    if value in ("critical", "high", "error"):
        return "high"
    if value in ("warning", "warn", "medium"):
        return "medium"
    return "low"


_WAF_PAIR_RE = re.compile(r'\[(client|file|line|id|rev|msg|data|severity|ver|maturity|accuracy|hostname|uri|unique_id) "((?:[^"\\]|\\.)*)"\]')
_WAF_TAG_RE = re.compile(r'\[tag "([^"]*)"\]')


def fetch_waf(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    """Parse Caddy/Coraza JSON log lines (logger http.handlers.waf) into WAF events."""
    raw_path = str(opts.get("log_path") or opts.get("path") or source.get("path") or "").strip()
    if not raw_path:
        raise PlatformError("waf requires path or options.log_path")
    path = Path(os.path.expanduser(raw_path))
    if not path.is_file():
        raise PlatformError(f"waf log not found: {raw_path}")
    events: list[Event] = []
    warnings: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise PlatformError(f"cannot read waf log: {type(exc).__name__}") from exc
    # Bound work on large logs: keep the most recent lines.
    max_lines = max(1, int(opts.get("max_lines", 5000)))
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    for raw in lines:
        line = raw.strip()
        if not line or '"http.handlers.waf"' not in line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("logger") != "http.handlers.waf":
            continue
        msg_text = str(obj.get("msg") or "")
        if "Coraza:" not in msg_text:
            continue
        pairs = {m.group(1): m.group(2) for m in _WAF_PAIR_RE.finditer(msg_text)}
        rule_id = str(pairs.get("id") or "").strip()
        if not rule_id:
            continue
        action = "block" if any(tok in msg_text.lower() for tok in ("access denied", "blocked", "request blocked")) else "alert"
        ts = ""
        try:
            ts = datetime.fromtimestamp(float(obj.get("ts")), timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except (TypeError, ValueError, OSError):
            ts = now
        tags = _WAF_TAG_RE.findall(msg_text)
        uri = _safe_text(pairs.get("uri"), 300)
        rule_msg = _safe_text(pairs.get("msg"), 200)
        events.append(_event(
            ts=ts, source="waf", kind="alert", category="web-attack",
            action=action, severity=_waf_severity(pairs.get("severity", "")),
            signature=rule_msg or f"Coraza rule {rule_id}", signature_id=rule_id,
            app="http", http_url=uri, domain=_safe_text(pairs.get("hostname"), 160),
            metadata={
                "platform": "swocts-edge-coraza",
                "rule_id": rule_id,
                "rule_file": _safe_text(pairs.get("file"), 200),
                "rule_line": _safe_text(pairs.get("line"), 20),
                "severity_raw": _safe_text(pairs.get("severity"), 40),
                "client": _safe_text(pairs.get("client"), 80),
                "uri": uri,
                "matched_data": _safe_text(pairs.get("data"), 200),
                "unique_id": _safe_text(pairs.get("unique_id"), 80),
                "tags": [_safe_text(t, 80) for t in tags[:12]],
                "log_level": _safe_text(obj.get("level"), 20),
            },
        ))
    if not events:
        warnings.append("no Coraza WAF rule events found in log")
    return events, warnings


_OCTELIUM_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$")


def _octelium_ts(value: Any, fallback: str) -> str:
    text = str(value or "").strip()
    match = _OCTELIUM_TS_RE.match(text)
    if not match:
        return fallback
    tz = "+00:00" if match.group(3) == "Z" else match.group(3)
    try:
        dt = datetime.fromisoformat(f"{match.group(1)}{tz}").astimezone(timezone.utc).replace(microsecond=0)
        return dt.isoformat().replace("+00:00", "Z")
    except ValueError:
        return fallback


def fetch_octelium(client: PlatformHttp, source: dict[str, Any], opts: dict[str, Any], now: str) -> tuple[list[Event], list[str]]:
    """Parse normalized Octelium OTel AccessLog JSONL into ZTNA audit events."""
    raw_path = str(opts.get("log_path") or opts.get("path") or source.get("path") or "").strip()
    if not raw_path:
        raise PlatformError("octelium requires path or options.log_path")
    path = Path(os.path.expanduser(raw_path))
    if not path.is_file():
        raise PlatformError(f"octelium log not found: {raw_path}")
    events: list[Event] = []
    warnings: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise PlatformError(f"cannot read octelium log: {type(exc).__name__}") from exc
    max_lines = max(1, int(opts.get("max_lines", 5000)))
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        octo = obj.get("octelium") if isinstance(obj.get("octelium"), dict) else None
        if not octo or octo.get("kind") != "AccessLog":
            continue
        status = str(octo.get("status") or "").upper()
        action = "allowed" if status == "ALLOWED" else ("denied" if status == "DENIED" else "unknown")
        http = octo.get("http") if isinstance(octo.get("http"), dict) else {}
        network = octo.get("network") if isinstance(octo.get("network"), dict) else {}
        downstream = network.get("downstream") if isinstance(network.get("downstream"), dict) else {}
        code = _to_int(http.get("code", 0))
        severity = "medium" if action == "denied" or code >= 500 else "info"
        mode = _safe_text(octo.get("mode"), 24)
        service = _safe_text(octo.get("service"), 160)
        ts = _octelium_ts(
            _first(octo, "createdAt", "endedAt", "startedAt", default=""),
            now,
        )
        signature = f"Octelium ZTNA {action}" + (f" ({mode})" if mode else "")
        events.append(_event(
            ts=ts, source="octelium", kind="ztna-access", category="ztna-access",
            action=action, severity=severity,
            signature=signature,
            signature_id=_safe_text(_first(octo, "id", "serviceName", default=""), 120),
            app=mode.lower(), domain=service,
            http_method=_safe_text(http.get("method"), 20),
            http_url=_safe_text(http.get("path") or http.get("uri"), 300),
            http_host=_safe_text(octo.get("serviceName") or service, 160),
            src_ip=_safe_text(_first(downstream, "ip", default="") or network.get("forwardedClientIP", ""), 80),
            metadata={
                "platform": "octelium",
                "mode": mode,
                "service": service,
                "service_name": _safe_text(octo.get("serviceName"), 120),
                "namespace": _safe_text(octo.get("namespace"), 80),
                "user": _safe_text(octo.get("user"), 120),
                "is_anonymous": bool(octo.get("isAnonymous", False)),
                "is_public": bool(octo.get("isPublic", False)),
                "reason": _safe_text(octo.get("reason"), 80),
                "policy": _safe_text(octo.get("policy"), 120),
                "http_code": code,
                "duration_ms": _to_int(octo.get("durationMs", 0)),
                "component": _safe_text(octo.get("component"), 60),
            },
        ))
    if not events:
        warnings.append("no Octelium AccessLog events found in log")
    return events, warnings


FETCHERS: dict[str, Callable[[PlatformHttp, dict[str, Any], dict[str, Any], str], tuple[list[Event], list[str]]]] = {
    "wazuh": fetch_wazuh,
    "patchmon": fetch_patchmon,
    "opengrc": fetch_opengrc,
    "gophish": fetch_gophish,
    "openmetadata": fetch_openmetadata,
    "scanopy": fetch_scanopy,
    "prometheus": fetch_prometheus,
    "lab_status": fetch_lab_status,
    "reporting": fetch_reporting,
    "waf": fetch_waf,
    "octelium": fetch_octelium,
}


# ---------------------------------------------------------------------------
# Config validation / inspection / collection
# ---------------------------------------------------------------------------

def _walk_secret_keys(obj: Any, path: str, errors: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k)
            sub = f"{path}.{key}" if path else key
            if key.lower() in SECRET_KEYS and isinstance(v, str) and v.strip():
                errors.append(f"embedded secret not allowed at {sub}; use an *_env or *_file reference")
            else:
                _walk_secret_keys(v, sub, errors)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _walk_secret_keys(v, f"{path}[{i}]", errors)


def validate_config(config: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(config, dict):
        return ["platform config must be a JSON object"]
    if config.get("schema") != PLATFORM_SCHEMA:
        errors.append(f"schema must be {PLATFORM_SCHEMA}")
    sources = config.get("sources")
    if not isinstance(sources, list):
        errors.append("sources must be a list")
        return errors
    seen: set[str] = set()
    for i, src in enumerate(sources):
        label = f"sources[{i}]"
        if not isinstance(src, dict):
            errors.append(f"{label} must be an object")
            continue
        name = str(src.get("name") or "").strip()
        if not name:
            errors.append(f"{label}.name is required")
        elif name in seen:
            errors.append(f"duplicate source name: {name}")
        else:
            seen.add(name)
        stype = str(src.get("type") or "").strip()
        if stype not in SUPPORTED_TYPES:
            errors.append(f"{label}.type must be one of {list(SUPPORTED_TYPES)}")
        url = str(src.get("url") or "").strip()
        if url:
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                errors.append(f"{label}.url must be an http(s) URL")
        options = src.get("options")
        if options is not None and not isinstance(options, dict):
            errors.append(f"{label}.options must be an object")
            options = {}
        options = options if isinstance(options, dict) else {}
        if stype == "reporting":
            archive = options.get("archive_path") or src.get("path")
            if not url and not archive:
                errors.append(f"{label}: reporting requires url (health endpoint) or options.archive_path")
        elif stype == "waf":
            if not (options.get("log_path") or options.get("path") or src.get("path")):
                errors.append(f"{label}: waf requires path or options.log_path")
        elif stype == "octelium":
            if not (options.get("log_path") or options.get("path") or src.get("path")):
                errors.append(f"{label}: octelium requires path or options.log_path")
        elif not url:
            errors.append(f"{label}.url is required for type {stype}")
        if "verify_tls" in src and not isinstance(src.get("verify_tls"), bool):
            errors.append(f"{label}.verify_tls must be a boolean")
        if "timeout" in src:
            try:
                if int(src.get("timeout")) <= 0:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"{label}.timeout must be a positive integer")
        auth = src.get("auth")
        if auth is not None:
            if not isinstance(auth, dict):
                errors.append(f"{label}.auth must be an object")
            else:
                bad = set(auth) - ALLOWED_AUTH_KEYS
                if bad:
                    errors.append(f"{label}.auth has unsupported keys: {sorted(bad)}")
                for k in auth:
                    if k not in ALLOWED_AUTH_KEYS:
                        continue
                    val = auth.get(k)
                    if k == "mode":
                        if val not in (None, "", "bearer", "basic"):
                            errors.append(f"{label}.auth.mode must be bearer or basic")
                    elif not isinstance(val, str) or not val.strip():
                        errors.append(f"{label}.auth.{k} must be a non-empty string")
        elif stype in AUTH_REQUIRED_TYPES:
            errors.append(f"{label}.auth is required for type {stype}")
        if "headers" in src:
            errors.append(f"{label}.headers is not allowed; use auth references")
    _walk_secret_keys(config, "", errors)
    return errors


def load_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlatformError(f"cannot load platform config {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise PlatformError("platform config must be a JSON object")
    return data


def _resolve_path(base: Path, value: str | Path) -> Path:
    p = Path(value)
    return p if p.is_absolute() else (base / p)


def inspect_config(config: dict[str, Any]) -> dict[str, Any]:
    """Return a secret-free description of configured sources and credential refs."""
    errors = validate_config(config)
    out_sources = []
    for src in config.get("sources") or []:
        if not isinstance(src, dict):
            continue
        auth = resolve_auth(src)
        options = src.get("options") if isinstance(src.get("options"), dict) else {}
        out_sources.append({
            "name": src.get("name"), "type": src.get("type"), "url": src.get("url", ""),
            "enabled": bool(src.get("enabled", True)), "verify_tls": bool(src.get("verify_tls", True)),
            "auth_mode": auth.get("mode"), "credential_refs": auth.get("refs", []),
            "missing_refs": auth.get("missing", []), "configured": bool(auth.get("configured")),
            "options": sorted(options.keys()),
        })
    return {"schema": PLATFORM_SCHEMA, "valid": not errors, "errors": errors, "sources": out_sources}


def list_supported() -> dict[str, Any]:
    return {
        "schema": PLATFORM_SCHEMA,
        "types": [
            {"type": "wazuh", "reads": ["agents", "optional alerts override path (Manager API v4 has no /alerts by default; alerts live in the indexer or alerts.json)"], "auth": "bearer token or username/password (token exchange)"},
            {"type": "patchmon", "reads": ["fleet stats", "hosts", "patch runs"], "auth": "basic (key:secret)"},
            {"type": "opengrc", "reads": ["standards/controls/applications/assets/risks/policies/audits/vendors", "assets"], "auth": "bearer token"},
            {"type": "gophish", "reads": ["campaigns", "groups", "templates", "pages"], "auth": "bearer API key"},
            {"type": "openmetadata", "reads": ["tables", "databases", "schemas", "services", "glossary terms", "classifications"], "auth": "bearer token or basic"},
            {"type": "scanopy", "reads": ["hosts", "discoveries", "daemons"], "auth": "bearer API key"},
            {"type": "prometheus", "reads": ["alerts", "targets", "rules"], "auth": "none (optional bearer if exposed)"},
            {"type": "lab_status", "reads": ["/metrics aggregate health"], "auth": "none"},
            {"type": "reporting", "reads": ["/api/health", "report archive manifests"], "auth": "none (health/archive only)"},
            {"type": "waf", "reads": ["Caddy/Coraza JSON log lines (logger http.handlers.waf)"], "auth": "none (local log file path/log_path)"},
            {"type": "octelium", "reads": ["normalized Octelium OTel AccessLog JSONL (octelium.kind=AccessLog)"], "auth": "none (local log file path/log_path)"},
        ],
        "auth_reference_keys": sorted(ALLOWED_AUTH_KEYS - {"mode"}),
        "secret_keys_rejected": sorted(SECRET_KEYS),
    }


def _load_state(path: Path) -> dict[str, Any]:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("sources"), dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {"schema": STATE_SCHEMA, "sources": {}}


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def collect_platform(config_path: str | Path, transport: Transport | None = None,
                     dry_run: bool = False, out_events: str | Path | None = None,
                     now: str | None = None) -> dict[str, Any]:
    """Collect read-only telemetry from all enabled platform sources.

    Writes a fresh snapshot events JSONL (overwritten each run) and updates the
    state file. Source failures are isolated and reported per source.
    """
    cfg_path = Path(config_path)
    config = load_config(cfg_path)
    errors = validate_config(config)
    if errors:
        raise PlatformError("; ".join(errors))
    base = cfg_path.parent
    state_file = _resolve_path(base, str(config.get("state_file") or "platform-state.json"))
    events_file = _resolve_path(base, str(out_events or config.get("events_file") or "platform-events.jsonl"))
    observed_at = now or _utc_now()
    if dry_run:
        planned = []
        for src in config.get("sources") or []:
            planned.append({
                "name": src.get("name"), "type": src.get("type"),
                "enabled": bool(src.get("enabled", True)), "url": src.get("url", ""),
                "state": "planned" if src.get("enabled", True) else "disabled",
            })
        return {
            "schema": "swocts-platform-collect-v1", "config": str(cfg_path),
            "state_file": str(state_file), "events_file": str(events_file),
            "dry_run": True, "status": "planned", "ok": len([p for p in planned if p["state"] == "planned"]),
            "errors": 0, "total_events": 0, "sources": planned,
        }
    state = _load_state(state_file)
    all_events: list[dict[str, Any]] = []
    source_results: list[dict[str, Any]] = []
    error_count = 0
    for src in config.get("sources") or []:
        name = str(src.get("name") or src.get("type") or "source")
        stype = str(src.get("type") or "")
        if not src.get("enabled", True):
            source_results.append({"name": name, "type": stype, "status": "disabled", "events": 0})
            continue
        src_run = json.loads(json.dumps(src))
        if isinstance(src_run.get("path"), str) and src_run["path"] and not Path(src_run["path"]).is_absolute():
            src_run["path"] = str(_resolve_path(base, src_run["path"]).resolve())
        opts = src_run.get("options") if isinstance(src_run.get("options"), dict) else {}
        for key in ("log_path", "path", "archive_path"):
            value = opts.get(key)
            if isinstance(value, str) and value and not Path(value).is_absolute():
                opts[key] = str(_resolve_path(base, value).resolve())
        client = PlatformHttp(src_run, transport=transport)
        try:
            fetcher = FETCHERS[stype]
            events, warnings = fetcher(client, src_run, opts, observed_at)
            all_events.extend(ev.to_dict() for ev in events)
            status = "partial" if warnings else "ok"
            entry = {
                "name": name, "type": stype, "status": status, "events": len(events),
                "requests": client.requests, "warnings": warnings[:10],
            }
            if warnings:
                error_count += 0
        except Exception as exc:  # noqa: BLE001 - isolate source failures, never leak credentials
            error_count += 1
            entry = {
                "name": name, "type": stype, "status": "error", "events": 0,
                "requests": client.requests, "error": _safe_text(exc, 300),
            }
        source_results.append(entry)
        prev = state.setdefault("sources", {}).get(name, {})
        state["sources"][name] = {
            **prev, "name": name, "type": stype,
            "status": entry["status"], "events": entry["events"],
            "requests": client.requests, "last_run": observed_at,
            "warnings": entry.get("warnings", []), "error": entry.get("error", ""),
            "runs": int(prev.get("runs", 0)) + 1,
        }
    events_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = events_file.with_name(events_file.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        for ev in all_events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
    tmp.replace(events_file)
    state["updated_at"] = observed_at
    state["events_file"] = str(events_file)
    state["total_events"] = len(all_events)
    _save_state(state_file, state)
    active = [s for s in source_results if s.get("status") != "disabled"]
    ok_count = len([s for s in active if s.get("status") in ("ok", "partial")])
    status = "ok" if error_count == 0 else ("error" if ok_count == 0 else "partial")
    return {
        "schema": "swocts-platform-collect-v1", "config": str(cfg_path),
        "state_file": str(state_file), "events_file": str(events_file),
        "dry_run": False, "status": status, "ok": ok_count, "errors": error_count,
        "total_events": len(all_events), "sources": source_results,
    }
