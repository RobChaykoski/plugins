"""SWOCTS WAF — free/open-source WAF policy validation and compiler (Coraza/CRS).

Generates reviewable Coraza/OWASP CRS configuration and Suricata WAF rules from
a declarative policy. Enforcement stays alert-first until an operator explicitly
switches mode to block; the generated files are staged like other NGFW artifacts.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

VALID_MODES = ("alert", "block")
DEFAULT_METHODS = ["GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"]
WAF_SID_BASE = 2100000


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [value]


def validate_waf_policy(waf: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(waf, dict):
        return ["waf must be an object"]
    if waf.get("version", 1) != 1:
        errors.append("waf.version must be 1")
    if waf.get("mode", "alert") not in VALID_MODES:
        errors.append(f"waf.mode must be one of {VALID_MODES}")
    pl = waf.get("paranoia_level", 1)
    if not isinstance(pl, int) or pl < 1 or pl > 4:
        errors.append("waf.paranoia_level must be an integer 1..4")
    for key in ("inbound_anomaly_threshold", "outbound_anomaly_threshold", "max_body_bytes", "rate_limit_rpm"):
        if key in waf and (not isinstance(waf[key], int) or waf[key] < 1):
            errors.append(f"waf.{key} must be a positive integer")
    exclusions = waf.get("exclusions", [])
    if not isinstance(exclusions, list):
        errors.append("waf.exclusions must be a list")
    else:
        for i, ex in enumerate(exclusions):
            if not isinstance(ex, dict) or not str(ex.get("rule_id", "")).strip():
                errors.append(f"waf.exclusions[{i}].rule_id is required")
            elif not str(ex["rule_id"]).replace(",", "").strip().isdigit():
                errors.append(f"waf.exclusions[{i}].rule_id must be numeric")
    for i, ua in enumerate(_as_list(waf.get("block_user_agents"))):
        if not isinstance(ua, str) or not ua.strip():
            errors.append(f"waf.block_user_agents[{i}] is invalid")
    return errors


def compile_waf(waf: dict[str, Any], out_dir: str | Path | None = None) -> dict[str, Any]:
    errors = validate_waf_policy(waf)
    if errors:
        raise ValueError("; ".join(errors))
    mode = waf.get("mode", "alert")
    enforce = mode == "block"
    action = "deny" if enforce else "pass"
    pl = int(waf.get("paranoia_level", 1))
    methods = _as_list(waf.get("allowed_methods")) or DEFAULT_METHODS
    methods_re = "|".join(str(m).strip().upper() for m in methods if str(m).strip())
    max_body = int(waf.get("max_body_bytes", 10 * 1024 * 1024))
    inbound_threshold = int(waf.get("inbound_anomaly_threshold", 5 if pl <= 2 else 3))
    outbound_threshold = int(waf.get("outbound_anomaly_threshold", 4))
    exclusions = [str(e["rule_id"]).strip() for e in waf.get("exclusions", []) if isinstance(e, dict) and e.get("rule_id")]
    excluded_ids = {int(x) for x in exclusions if x.isdigit()}
    block_uas = _as_list(waf.get("block_user_agents"))
    bad_ua_re = "|".join(str(u).replace("|", "").strip() for u in block_uas if str(u).strip()) or "sqlmap|nikto|nmap|masscan|acunetix|nessus|zgrab|python-requests"

    lines = [
        "# SWOCTS WAF generated configuration — Coraza + OWASP CRS",
        f"# policy mode: {mode} (enforced={str(enforce).lower()})",
        f"SecRuleEngine {'On' if enforce else 'DetectionOnly'}",
        "SecRequestBodyAccess On",
        "SecResponseBodyAccess Off",
        f"SecRequestBodyLimit {max_body}",
        f"SecRequestBodyNoFilesLimit {max(131072, max_body // 4)}",
        f"SecRequestBodyInMemoryLimit {min(131072, max_body)}",
        "SecPcreMatchLimit 100000",
        "SecPcreMatchLimitRecursion 100000",
        "SecAuditEngine RelevantOnly",
        "SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"",
        "SecAuditLogParts ABIJDEFHZ",
        "SecAuditLogType Serial",
        "SecAuditLog /var/log/swocts-waf/audit.log",
        "SecDefaultAction \"phase:1,log,auditlog,pass\"",
        "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\""
        % (pl, pl, inbound_threshold, outbound_threshold),
        "",
        "# OWASP Core Rule Set include paths (install CRS under /etc/coraza/crs)",
        "Include /etc/coraza/crs/crs-setup.conf",
        "Include /etc/coraza/crs/rules/*.conf",
        "",
        "# Policy exclusions (documented rule IDs, reviewed before apply)",
    ]
    if exclusions:
        for rid in exclusions:
            lines.append(f"SecRuleRemoveById {rid}")
    else:
        lines.append("# (none)")
    lines += [
        "",
        "# Custom SWOCTS WAF protections",
        f"SecRule REQUEST_METHOD \"!@rx ^(?:{methods_re})$\" \"id:910100,phase:1,{action},status:405,log,msg:'SWOCTS WAF method not allowed'\"",
        f"SecRule REQUEST_HEADERS:User-Agent \"@rx (?i)({bad_ua_re})\" \"id:910101,phase:1,{action},status:403,log,msg:'SWOCTS WAF scanner or blocked user-agent'\"",
        f"SecRule REQUEST_URI \"@rx (?i)(\\.\\./|%2e%2e%2f|/etc/passwd|windows/win\\.ini)\" \"id:910102,phase:1,{action},status:403,log,msg:'SWOCTS WAF path traversal'\"",
        f"SecRule ARGS \"@rx (?i)(union[[:space:]]+select|select[[:space:]]+.*[[:space:]]+from|<script|javascript:)\" \"id:910103,phase:2,{action},status:403,log,msg:'SWOCTS WAF injection pattern'\"",
        "SecRule REQUEST_BODY \"@rx (?i)(powershell\\.exe|cmd\\.exe|/bin/sh|wget[[:space:]]+http|curl[[:space:]]+http)\" \"id:910104,phase:2,pass,log,msg:'SWOCTS WAF suspicious command string'\"",
        "SecAction \"id:910105,phase:1,pass,nolog,setvar:tx.swocts_request_limit=1\"",
        "",
        "# Rate limiting is enforced by the reverse proxy/CrowdSec AppSec layer.",
        "# Example Caddy/Coraza deployment notes: see waf/README.txt",
        "",
    ]
    coraza_text = "\n".join(lines)

    # Suricata WAF companion rules (diagnostic/defence in depth at L7)
    suricata = [
        "# SWOCTS WAF companion Suricata rules — generated from WAF policy",
        f"# policy mode: {mode}",
    ]
    sid = WAF_SID_BASE
    waf_action = "drop" if enforce else "alert"
    patterns = [
        ("http.uri", r"(?i)(union[^\\n]{0,40}select|select[^\\n]{0,40}from|sleep\\(|benchmark\\()", "SQL injection pattern"),
        ("http.uri", r"(?i)(<script|javascript:|onerror=|onload=)", "XSS pattern"),
        ("http.uri", r"(?i)(\\.\\./|%2e%2e%2f|/etc/passwd|windows/win\\.ini)", "path traversal"),
        ("http.user_agent", r"(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|zgrab)", "scanner user-agent"),
    ]
    for buffer_name, regex, label in patterns:
        if sid in excluded_ids:
            sid += 1
            continue
        suricata.append(
            f'{waf_action} http $HOME_NET any -> $EXTERNAL_NET any (msg:"SWOCTS WAF {label}"; '
            f'{buffer_name}; pcre:"/{regex}/"; flow:established,to_server; sid:{sid}; rev:1; '
            f'metadata: swocts_waf, created_at 2026-12-28;)'
        )
        sid += 1
    if enforce:
        suricata.append(
            f'drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"SWOCTS WAF bad method"; '
            f'http.method; content:"TRACE"; flow:established,to_server; sid:{sid}; rev:1; metadata: swocts_waf;)'
        )
        sid += 1
    suricata_text = "\n".join(suricata) + "\n"

    readme = f"""SWOCTS WAF integration notes (policy mode: {mode})

- Deploy Coraza + OWASP CRS on a reverse proxy/edge host in front of published web apps:
  Caddy with coraza-caddy, or Nginx with ModSecurity/Coraza.
- Load coraza.conf, install OWASP CRS (crs-setup.conf + rules/*.conf) and keep the
  generated Include paths aligned with your proxy container.
- In alert mode SecRuleEngine is DetectionOnly and Suricata rules are alert-only.
- In block mode keep monitoring; tune exclusions with rule IDs and documented reasons.
- Feed Coraza/ModSecurity audit logs and Suricata WAF alerts to Wazuh/OpenSearch;
  normalize them with normalize_waf_event() and include in SWOCTS reporting.
- CrowdSec AppSec can reuse the same CRS rules and add IP reputation decisions.
- Never expose the OPNsense management GUI through an untested WAF route.
"""
    files = {
        "waf/coraza.conf": coraza_text,
        "waf/suricata/swocts-ngfw-waf.rules": suricata_text,
        "waf/README.txt": readme,
    }
    manifest = {
        "schema": "swocts-ngfw-waf-manifest-v1",
        "mode": mode,
        "enforced": enforce,
        "paranoia_level": pl,
        "exclusions": exclusions,
        "suricata_rules": len([line for line in suricata if line.startswith(("alert ", "drop "))]),
        "files": {name: {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                         "bytes": len(text.encode("utf-8"))} for name, text in files.items()},
    }
    files["waf/manifest.json"] = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    if out_dir is not None:
        out = Path(out_dir)
        for name, text in files.items():
            target = out / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
    return {"manifest": manifest, "files": files}
