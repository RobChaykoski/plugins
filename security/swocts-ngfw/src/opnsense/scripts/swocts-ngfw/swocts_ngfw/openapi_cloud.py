"""OpenAPI-driven cloud/SaaS connectors and read-only sync planner.

The connector catalog uses public OpenAPI descriptions (and one Google
Discovery document) for cloud/SaaS control planes.  Cloud APIs are useful for
CASB/DSPM visibility, but they are also powerful: this module therefore only
plans and executes GET/HEAD operations, never logs tokens, rejects cross-origin
pagination links, and emits metadata-only SWOCTS events by default.

Tooling ideas for validating/mocking/diffing/scanning these OpenAPI descriptions
come from https://openapi.tools/ (parsers, schema validators, security, mock
servers, breaking-change and MCP categories).  The provider descriptions
themselves come from the vendor repositories listed in data/cloud-connectors.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .models import Event

DEFAULT_CONNECTORS_PATH = Path(__file__).resolve().parent.parent / "data" / "cloud-connectors.json"
SAFE_METHODS = ("GET", "HEAD")
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MAX_SPEC_BYTES = 32 * 1024 * 1024
_PATH_PARAM_RE = re.compile(r"\{([A-Za-z0-9_.\-]+)\}")


class ConnectorError(ValueError):
    """Base error for connector catalog/spec/sync operations."""


class UnsafeOperationError(ConnectorError):
    """Raised when an operation is not a read-only GET/HEAD call."""


# ---------------------------------------------------------------------------
# Connector catalog
# ---------------------------------------------------------------------------


def load_connector_catalog(path: str | Path | None = None) -> dict[str, Any]:
    cfg_path = Path(path) if path else DEFAULT_CONNECTORS_PATH
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConnectorError(f"cannot load connector catalog {cfg_path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("connectors"), list):
        raise ConnectorError(f"invalid connector catalog: {cfg_path}")
    return data


def list_connectors(path: str | Path | None = None) -> list[dict[str, Any]]:
    return list(load_connector_catalog(path).get("connectors") or [])


def get_connector(connector_id: str, path: str | Path | None = None) -> dict[str, Any]:
    for connector in list_connectors(path):
        if str(connector.get("id", "")).lower() == str(connector_id).strip().lower():
            return connector
    raise ConnectorError(f"unknown connector: {connector_id}")


def _get_operation(connector: dict[str, Any], operation_id: str) -> dict[str, Any]:
    for op in connector.get("operations") or []:
        if str(op.get("id", "")).lower() == str(operation_id).strip().lower():
            return op
    raise ConnectorError(f"unknown operation '{operation_id}' for connector '{connector.get('id')}'")


# ---------------------------------------------------------------------------
# OpenAPI / Google Discovery parsing
# ---------------------------------------------------------------------------


def _resolve_ref(doc: dict[str, Any], obj: Any) -> Any:
    if not isinstance(obj, dict) or "$ref" not in obj:
        return obj
    ref = str(obj.get("$ref", ""))
    if not ref.startswith("#/"):
        return obj
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict) or part not in cur:
            return obj
        cur = cur[part]
    return cur


def _parse_parameters(doc: dict[str, Any], params: Iterable[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in params or []:
        p = _resolve_ref(doc, raw)
        if not isinstance(p, dict):
            continue
        schema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
        out.append({
            "name": str(p.get("name", "")),
            "in": str(p.get("in", "query")),
            "required": bool(p.get("required", False)),
            "description": str(p.get("description", ""))[:240],
            "type": schema.get("type", p.get("type", "")),
        })
    return out


def _load_document(source: str | Path | dict[str, Any], timeout: int = 30) -> dict[str, Any] | list:
    if isinstance(source, (dict, list)):
        return source
    text: str
    if isinstance(source, str) and source.lower().startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(source)
        if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ConnectorError("OpenAPI descriptions must be fetched over HTTPS")
        req = urllib.request.Request(source, headers={"User-Agent": "swocts-ngfw-openapi/1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_SPEC_BYTES + 1)
        except (urllib.error.URLError, OSError) as exc:
            raise ConnectorError(f"cannot fetch OpenAPI description: {exc}") from exc
        if len(raw) > MAX_SPEC_BYTES:
            raise ConnectorError("OpenAPI description exceeds maximum size")
        text = raw.decode("utf-8", "replace")
    else:
        p = Path(source)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConnectorError(f"cannot read OpenAPI description {p}: {exc}") from exc
    stripped = text.lstrip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    try:
        import yaml  # type: ignore
    except Exception as exc:  # pragma: no cover - optional dependency
        raise ConnectorError("YAML OpenAPI descriptions require PyYAML") from exc
    try:
        doc = yaml.safe_load(text)
    except Exception as exc:
        raise ConnectorError(f"invalid OpenAPI description: {exc}") from exc
    if not isinstance(doc, (dict, list)):
        raise ConnectorError("OpenAPI description must be a mapping")
    return doc


def parse_openapi_spec(source: str | Path | dict[str, Any] | list) -> dict[str, Any]:
    """Parse an OpenAPI 2/3 or Google Discovery document into safe operation metadata."""
    doc = _load_document(source)
    if not isinstance(doc, dict):
        raise ConnectorError("OpenAPI description must be a mapping")
    if "kind" in doc and str(doc.get("kind", "")).startswith("discovery#restDescription") or "discoveryVersion" in doc:
        return _parse_discovery(doc)
    if "openapi" not in doc and "swagger" not in doc:
        raise ConnectorError("not an OpenAPI or Google Discovery description")
    servers: list[str] = []
    for server in doc.get("servers") or []:
        if isinstance(server, dict) and server.get("url"):
            servers.append(str(server["url"]))
    if not servers and isinstance(doc.get("host"), str):
        scheme = (doc.get("schemes") or ["https"])[0]
        servers.append(f"{scheme}://{doc['host']}{doc.get('basePath', '')}")
    operations: list[dict[str, Any]] = []
    for path, raw_item in (doc.get("paths") or {}).items():
        if not isinstance(path, str) or path.startswith("x-"):
            continue
        item = _resolve_ref(doc, raw_item)
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters") or []
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = _parse_parameters(doc, list(shared_params) + list(op.get("parameters") or []))
            operation_id = str(op.get("operationId") or f"{method}:{path}")
            upper = method.upper()
            operations.append({
                "operation_id": operation_id,
                "method": upper,
                "path": path,
                "summary": str(op.get("summary") or op.get("description") or "")[:240],
                "tags": [str(t) for t in (op.get("tags") or [])],
                "read_only": upper in SAFE_METHODS,
                "deprecated": bool(op.get("deprecated", False)),
                "parameters": params,
            })
    return {
        "format": "openapi",
        "title": str((doc.get("info") or {}).get("title", "")),
        "version": str((doc.get("info") or {}).get("version", "")),
        "openapi": str(doc.get("openapi") or doc.get("swagger") or ""),
        "servers": servers,
        "operations": operations,
        "operation_count": len(operations),
        "read_only_operations": [op for op in operations if op["read_only"]],
    }


def _parse_discovery(doc: dict[str, Any]) -> dict[str, Any]:
    """Parse Google Discovery (used by Google Workspace Admin SDK)."""
    root = str(doc.get("rootUrl", "https://admin.googleapis.com/"))
    service_path = str(doc.get("servicePath", ""))
    base = (root.rstrip("/") + "/" + service_path.lstrip("/")).rstrip("/") if service_path else root.rstrip("/")
    operations: list[dict[str, Any]] = []

    def walk(resources: dict[str, Any], prefix: str) -> None:
        for rname, resource in resources.items():
            if not isinstance(resource, dict):
                continue
            for mname, method in (resource.get("methods") or {}).items():
                if not isinstance(method, dict):
                    continue
                upper = str(method.get("httpMethod") or "GET").upper()
                path = str(method.get("path") or "")
                if prefix and not path.startswith(prefix):
                    path = prefix.rstrip("/") + "/" + path.lstrip("/")
                operations.append({
                    "operation_id": str(method.get("id") or f"{rname}.{mname}"),
                    "method": upper,
                    "path": "/" + path.lstrip("/"),
                    "summary": str(method.get("description") or "")[:240],
                    "tags": [rname],
                    "read_only": upper in SAFE_METHODS,
                    "deprecated": bool(method.get("deprecated", False)),
                    "parameters": [
                        {"name": str(pname), "in": "query", "required": bool((p or {}).get("required", False)),
                         "description": str((p or {}).get("description", ""))[:240],
                         "type": str((p or {}).get("type", ""))}
                        for pname, p in (method.get("parameters") or {}).items()
                    ],
                })
            walk(resource.get("resources") or {}, prefix)

    walk(doc.get("resources") or {}, "")
    return {
        "format": "google-discovery",
        "title": str(doc.get("title", "")),
        "version": str(doc.get("version", "")),
        "openapi": str(doc.get("discoveryVersion", "")),
        "servers": [base],
        "operations": operations,
        "operation_count": len(operations),
        "read_only_operations": [op for op in operations if op["read_only"]],
    }


def inspect_spec(source: str | Path | dict[str, Any], max_operations: int = 50) -> dict[str, Any]:
    parsed = parse_openapi_spec(source)
    return {
        "format": parsed["format"],
        "title": parsed["title"],
        "version": parsed["version"],
        "servers": parsed["servers"],
        "operation_count": parsed["operation_count"],
        "read_only_operation_count": len(parsed["read_only_operations"]),
        "read_only_operations": [
            {"operation_id": op["operation_id"], "method": op["method"], "path": op["path"],
             "summary": op["summary"]}
            for op in parsed["read_only_operations"][:max_operations]
        ],
    }


# ---------------------------------------------------------------------------
# Safe planning
# ---------------------------------------------------------------------------


def _is_local_host(host: str | None) -> bool:
    return (host or "").lower() in ("localhost", "127.0.0.1", "::1")


def validate_url(url: str, allow_http: bool = False) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ConnectorError("only http(s) URLs are supported")
    if parsed.scheme != "https" and not allow_http and not _is_local_host(parsed.hostname):
        raise ConnectorError("cloud connector URLs must use HTTPS")
    if not parsed.hostname:
        raise ConnectorError("URL is missing a hostname")


def _substitute(template: str, values: dict[str, Any], label: str) -> str:
    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in values or values[key] in (None, ""):
            raise ConnectorError(f"missing {label} value '{key}'")
        return urllib.parse.quote(str(values[key]), safe="")

    return _PATH_PARAM_RE.sub(repl, template)


def plan_operation(connector: dict[str, Any], operation_id: str,
                   params: dict[str, Any] | None = None,
                   query: dict[str, Any] | None = None,
                   base_url: str | None = None,
                   variables: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a read-only request plan without performing any network call or exposing tokens."""
    op = _get_operation(connector, operation_id)
    method = str(op.get("method", "GET")).upper()
    if method not in SAFE_METHODS:
        raise UnsafeOperationError(f"operation '{operation_id}' uses {method}; only GET/HEAD are allowed")
    var_values = {str(k): v for k, v in (variables or {}).items()}
    base = str(base_url or connector.get("base_url") or "")
    if not base:
        raise ConnectorError(f"connector '{connector.get('id')}' has no base_url")
    base = _substitute(base, var_values, "variable").rstrip("/")
    path = _substitute(str(op.get("path", "")), {str(k): v for k, v in (params or {}).items()}, "path parameter")
    if not path.startswith("/"):
        path = "/" + path
    merged_query: dict[str, Any] = {}
    merged_query.update(op.get("default_query") or {})
    merged_query.update({str(k): v for k, v in (query or {}).items() if v is not None})
    qs = urllib.parse.urlencode({k: v for k, v in merged_query.items() if v is not None}, doseq=True)
    url = base + path + (("?" + qs) if qs else "")
    validate_url(url, allow_http=bool(connector.get("allow_http", False)))
    auth = connector.get("auth") if isinstance(connector.get("auth"), dict) else {}
    auth_headers: dict[str, str] = {}
    env_name = str(auth.get("env", "") or "")
    placeholder = "${" + env_name + "}" if env_name else ""
    auth_type = str(auth.get("type", "") or "")
    if auth_type == "bearer":
        auth_headers["Authorization"] = f"Bearer {placeholder}"
    elif auth_type == "ssws":
        auth_headers["Authorization"] = f"SSWS {placeholder}"
    elif auth_type == "api_key_header":
        auth_headers[str(auth.get("header") or "X-API-Key")] = placeholder
    elif auth_type == "basic":
        auth_headers["Authorization"] = f"Basic {placeholder}"
    headers = {str(k): str(v) for k, v in (op.get("headers") or {}).items()}
    headers.update(auth_headers)
    return {
        "connector": str(connector.get("id", "")),
        "operation": str(op.get("id", "")),
        "resource": str(op.get("resource", "")),
        "method": method,
        "url": url,
        "headers": headers,
        "read_only": True,
        "summary": str(op.get("summary", "")),
    }


def auth_headers(connector: dict[str, Any], token: str | None = None) -> dict[str, str]:
    auth = connector.get("auth") if isinstance(connector.get("auth"), dict) else {}
    auth_type = str(auth.get("type", "") or "")
    if auth_type in ("", "none"):
        return {}
    if token is None:
        env_name = str(auth.get("env", "") or "")
        token = os.environ.get(env_name) if env_name else None
    if not token:
        env_name = str(auth.get("env", "") or "<unset>")
        raise ConnectorError(f"missing credential; set environment variable {env_name}")
    if auth_type == "bearer":
        return {"Authorization": f"Bearer {token}"}
    if auth_type == "ssws":
        return {"Authorization": f"SSWS {token}"}
    if auth_type == "api_key_header":
        return {str(auth.get("header") or "X-API-Key"): token}
    if auth_type == "basic":
        return {"Authorization": f"Basic {token}"}
    raise ConnectorError(f"unsupported auth type: {auth_type}")


# ---------------------------------------------------------------------------
# Sync (GET only) and normalization
# ---------------------------------------------------------------------------


def _default_transport(url: str, headers: dict[str, str], timeout: int) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "swocts-ngfw-openapi/1", **headers}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read() if exc.fp else b""
    except (urllib.error.URLError, OSError) as exc:
        raise ConnectorError(f"request failed: {exc}") from exc


def _decode_json(body: Any) -> Any:
    if isinstance(body, (dict, list)):
        return body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if not body:
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise ConnectorError(f"response was not JSON: {exc}") from exc


def _extract_records(payload: Any, op: dict[str, Any]) -> list[dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []
    keys = []
    if op.get("response_key"):
        keys.append(str(op["response_key"]))
    keys += ["value", "items", "data", "results", "records", "users", "groups", "projects",
             "domains", "applications", "devices", "members", "accounts", "zones", "events", "resources"]
    for key in keys:
        val = payload.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        if isinstance(val, dict):
            nested = _extract_records(val, op)
            if nested:
                return nested
    if "ocs" in payload and isinstance(payload["ocs"], dict):
        data = payload["ocs"].get("data")
        if isinstance(data, dict):
            for val in data.values():
                if isinstance(val, list):
                    return [x for x in val if isinstance(x, dict)]
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
    # Single-object response (e.g. an inventory detail endpoint): keep it as one record.
    if any(k in payload for k in ("id", "uuid", "login", "name", "displayName", "userPrincipalName", "email")):
        return [payload]
    return []


def _next_link(payload: Any, headers: dict[str, str]) -> str | None:
    if isinstance(payload, dict):
        for key in ("@odata.nextLink", "nextLink", "nextPageToken", "next"):
            val = payload.get(key)
            if isinstance(val, str) and val.startswith(("http://", "https://")):
                return val
        links = payload.get("links")
        if isinstance(links, dict) and isinstance(links.get("next"), str) and links["next"].startswith(("http://", "https://")):
            return links["next"]
        paging = payload.get("paging")
        if isinstance(paging, dict):
            nxt = paging.get("next")
            if isinstance(nxt, str) and nxt.startswith(("http://", "https://")):
                return nxt
    link_header = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "link":
            link_header = str(v)
            break
    for part in link_header.split(","):
        bits = part.split(";")
        if len(bits) >= 2 and 'rel="next"' in bits[1] and bits[0].strip().startswith("<"):
            url = bits[0].strip()[1:-1]
            if url.startswith(("http://", "https://")):
                return url
    return None


def _same_origin(url: str, base_url: str) -> bool:
    a, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(base_url)
    if (a.hostname or "").lower() != (b.hostname or "").lower():
        return False
    if (a.port or None) != (b.port or None):
        return False
    if a.scheme != b.scheme:
        return False
    return True


def _record_summary(record: dict[str, Any]) -> dict[str, Any]:
    label = ""
    for key in ("login", "userPrincipalName", "primaryEmail", "email", "mail", "username",
                "displayName", "full_name", "name", "path_with_namespace", "slug", "title", "id"):
        val = record.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            label = str(val).strip()[:160]
            break
    object_id = record.get("id", record.get("uuid", record.get("login", "")))
    return {
        "label": label,
        "object_id": str(object_id)[:160] if object_id not in (None, "") else "",
        "record_sha256": hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        "fields": sorted(str(k) for k in record.keys())[:20],
    }


def events_from_records(connector: dict[str, Any], operation: dict[str, Any],
                        records: list[dict[str, Any]], observed_at: str | None = None) -> list[Event]:
    ts = observed_at or datetime.now(timezone.utc).isoformat()
    events: list[Event] = []
    for record in records:
        summary = _record_summary(record)
        events.append(Event(
            ts=ts,
            source=f"cloud:{connector.get('id', 'unknown')}",
            kind=f"cloud-{operation.get('resource', 'inventory')}",
            app=str(connector.get("app") or connector.get("id") or ""),
            category=str(connector.get("category") or ""),
            domain=str(connector.get("domain") or ""),
            action="sync",
            severity=str(connector.get("risk") or "medium"),
            signature=f"{connector.get('id')}:{operation.get('id')}",
            metadata={
                "connector": str(connector.get("id", "")),
                "operation": str(operation.get("id", "")),
                "resource": str(operation.get("resource", "")),
                "label": summary["label"],
                "object_id": summary["object_id"],
                "record_sha256": summary["record_sha256"],
                "record_fields": summary["fields"],
            },
        ))
    return events


def sync_connector(connector: dict[str, Any], operation_id: str, token: str | None = None,
                   transport: Callable[[str, dict[str, str], int], tuple[int, dict[str, str], Any]] | None = None,
                   params: dict[str, Any] | None = None,
                   query: dict[str, Any] | None = None,
                   base_url: str | None = None,
                   variables: dict[str, Any] | None = None,
                   max_pages: int = 1,
                   max_records: int = 5000,
                   timeout: int = 20,
                   include_records: bool = False,
                   observed_at: str | None = None) -> dict[str, Any]:
    """Execute a read-only connector operation (GET/HEAD only), with bounded pagination."""
    if max_pages < 1:
        raise ConnectorError("max_pages must be >= 1")
    if max_records < 1:
        raise ConnectorError("max_records must be >= 1")
    plan = plan_operation(connector, operation_id, params=params, query=query, base_url=base_url, variables=variables)
    op = _get_operation(connector, operation_id)
    url = plan["url"]
    headers = dict(plan["headers"])
    auth = connector.get("auth") if isinstance(connector.get("auth"), dict) else {}
    if str(auth.get("type", "") or "") not in ("", "none"):
        # Replace placeholder headers with real values, keeping operation headers.
        for k in ("Authorization", str(auth.get("header") or "X-API-Key")):
            headers.pop(k, None)
        headers.update(auth_headers(connector, token=token))
    do_request = transport or _default_transport
    pages = 0
    records: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    truncated = False
    current = url
    while current and pages < max_pages:
        if current in seen_urls:
            raise ConnectorError("pagination loop detected")
        seen_urls.add(current)
        validate_url(current, allow_http=bool(connector.get("allow_http", False)))
        status, resp_headers, body = do_request(current, dict(headers), timeout)
        pages += 1
        if status < 200 or status >= 300:
            raise ConnectorError(f"connector API returned HTTP {status}")
        payload = _decode_json(body)
        page_records = _extract_records(payload, op)
        for rec in page_records:
            if len(records) >= max_records:
                truncated = True
                break
            records.append(rec)
        if truncated:
            break
        next_url = _next_link(payload, resp_headers or {})
        if not next_url:
            break
        if not _same_origin(next_url, plan["url"]):
            raise ConnectorError("cross-origin pagination link rejected")
        validate_url(next_url, allow_http=bool(connector.get("allow_http", False)))
        current = next_url
    events = events_from_records(connector, op, records, observed_at=observed_at)
    return {
        "schema": "swocts-ngfw-cloud-sync-v1",
        "connector": str(connector.get("id", "")),
        "operation": str(operation_id),
        "resource": str(op.get("resource", "")),
        "requests": pages,
        "record_count": len(records),
        "truncated": truncated,
        "events": [ev.to_dict() for ev in events],
        "records": records if include_records else None,
    }


# ---------------------------------------------------------------------------
# Scheduled multi-connector sync (config + state)
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_path(base: Path, value: str | Path) -> Path:
    p = Path(value)
    return p if p.is_absolute() else (base / p)


def load_sync_state(path: Path) -> dict[str, Any]:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("jobs"), dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {"schema": "swocts-ngfw-cloud-sync-state-v1", "jobs": {}}


def save_sync_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def run_sync_jobs(config_path: str | Path, catalog_path: str | Path | None = None,
                  state_path: str | Path | None = None,
                  transport: Callable[[str, dict[str, str], int], tuple[int, dict[str, str], Any]] | None = None,
                  dry_run: bool = False) -> dict[str, Any]:
    """Run all enabled jobs from a cloud sync config, update state, write event JSONL files.

    Jobs are isolated: a failure in one job is recorded in state/result and does
    not prevent the remaining jobs from running. Dry-run needs no credentials
    and does not modify files or state.
    """
    cfg_path = Path(config_path)
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConnectorError(f"cannot load cloud sync config {cfg_path}: {exc}") from exc
    if not isinstance(cfg, dict) or not isinstance(cfg.get("jobs"), list):
        raise ConnectorError("cloud sync config must contain a jobs list")
    base = cfg_path.parent
    catalog = catalog_path or cfg.get("connectors") or None
    if catalog:
        catalog = _resolve_path(base, str(catalog))
    state_file = _resolve_path(base, str(state_path or cfg.get("state_file") or "cloud-sync-state.json"))
    state = load_sync_state(state_file)
    results: list[dict[str, Any]] = []
    errors = 0
    for idx, raw_job in enumerate(cfg.get("jobs") or []):
        if not isinstance(raw_job, dict):
            results.append({"status": "error", "name": f"job-{idx}", "error": "job must be an object"})
            errors += 1
            continue
        name = str(raw_job.get("name") or f"{raw_job.get('connector', 'job')}-{raw_job.get('operation', idx)}")
        if not raw_job.get("enabled", True):
            results.append({"status": "disabled", "name": name})
            continue
        try:
            connector = get_connector(str(raw_job.get("connector", "")), catalog)
            operation = str(raw_job.get("operation", ""))
            params = raw_job.get("params") if isinstance(raw_job.get("params"), dict) else {}
            query = raw_job.get("query") if isinstance(raw_job.get("query"), dict) else {}
            variables = raw_job.get("variables") if isinstance(raw_job.get("variables"), dict) else {}
            base_url = raw_job.get("base_url") or None
            if dry_run:
                plan = plan_operation(connector, operation, params=params, query=query,
                                      base_url=base_url, variables=variables)
                results.append({"status": "planned", "name": name, "plan": plan})
                continue
            out_raw = raw_job.get("out")
            if not out_raw:
                raise ConnectorError("job requires 'out' path")
            out_path = _resolve_path(base, str(out_raw))
            result = sync_connector(
                connector, operation, token=None, transport=transport, params=params, query=query,
                base_url=base_url, variables=variables,
                max_pages=int(raw_job.get("max_pages", 1)),
                max_records=int(raw_job.get("max_records", 5000)),
                timeout=int(raw_job.get("timeout", 20)),
                include_records=bool(raw_job.get("include_records", False)),
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("w", encoding="utf-8") as fh:
                for ev in result["events"]:
                    fh.write(json.dumps(ev, sort_keys=True) + "\n")
            records_out = raw_job.get("records_out")
            if records_out and result.get("records") is not None:
                rpath = _resolve_path(base, str(records_out))
                rpath.parent.mkdir(parents=True, exist_ok=True)
                rpath.write_text(json.dumps(result["records"], indent=1) + "\n", encoding="utf-8")
            summary = {
                "status": "ok", "name": name, "connector": result["connector"],
                "operation": result["operation"], "resource": result["resource"],
                "out": str(out_path), "requests": result["requests"],
                "record_count": result["record_count"], "events": len(result["events"]),
                "truncated": result["truncated"],
            }
            results.append(summary)
            prev = state.setdefault("jobs", {}).get(name, {})
            state["jobs"][name] = {
                "name": name, "connector": result["connector"], "operation": result["operation"],
                "out": str(out_path), "last_run": _utc_now(), "ok": True,
                "requests": result["requests"], "record_count": result["record_count"],
                "events": len(result["events"]), "truncated": result["truncated"],
                "error": "", "runs": int(prev.get("runs", 0)) + 1,
            }
        except Exception as exc:
            errors += 1
            message = str(exc) or exc.__class__.__name__
            results.append({"status": "error", "name": name, "error": message})
            if not dry_run:
                prev = state.setdefault("jobs", {}).get(name, {})
                state["jobs"][name] = {
                    **prev, "name": name, "last_run": _utc_now(), "ok": False,
                    "error": message, "runs": int(prev.get("runs", 0)) + 1,
                }
    if not dry_run:
        state["updated_at"] = _utc_now()
        save_sync_state(state_file, state)
    return {
        "schema": "swocts-ngfw-cloud-sync-all-v1",
        "config": str(cfg_path), "state_file": str(state_file), "dry_run": bool(dry_run),
        "status": "ok" if errors == 0 else ("error" if errors == len(results) else "partial"),
        "ok": sum(1 for r in results if r.get("status") in ("ok", "planned")),
        "errors": errors, "jobs": results,
    }
