#!/usr/local/bin/python3.13
"""configd helper for the os-swocts-ngfw plugin (Phase 1).

Reads plugin settings from /conf/config.xml when present and compiles the
configured policy into reviewable artifacts under the configured output_dir.
It never modifies live firewall, DNS or Suricata configuration in Phase 1.
"""
from __future__ import annotations

import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from swocts_ngfw.apply import (
    ApplyError,
    apply_compiled,
    create_approval,
    diff_compiled,
    list_backups,
    rollback_apply,
    verify_compiled,
)
from swocts_ngfw.catalog import Catalog, default_catalog_path
from swocts_ngfw.policy import compile_policy, load_policy, validate_policy

CONFIG_XML = Path(os.environ.get("SWOCTS_NGFW_CONFIG", "/conf/config.xml"))
DEFAULTS = {
    "enabled": os.environ.get("SWOCTS_NGFW_ENABLED", "0"),
    "mode": os.environ.get("SWOCTS_NGFW_MODE", "alert"),
    "policy_file": os.environ.get("SWOCTS_NGFW_POLICY", "/usr/local/etc/swocts-ngfw/policy.json"),
    "output_dir": os.environ.get("SWOCTS_NGFW_OUT", "/var/db/swocts-ngfw"),
    "catalog_file": os.environ.get("SWOCTS_NGFW_CATALOG", str(default_catalog_path())),
    "apply_enabled": os.environ.get("SWOCTS_NGFW_APPLY_ENABLED", "0"),
    "apply_dir": os.environ.get("SWOCTS_NGFW_APPLY_DIR", "/var/db/swocts-ngfw/active"),
    "live_apply_enabled": os.environ.get("SWOCTS_NGFW_LIVE_APPLY_ENABLED", "0"),
    "reload_commands": os.environ.get("SWOCTS_NGFW_RELOAD_COMMANDS", ""),
    "management_allow": "172.16.16.99/32",
    "telemetry_interval": "300",
}


def read_settings() -> dict[str, str]:
    settings = dict(DEFAULTS)
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except Exception:
        return settings
    node = root.find("./OPNsense/SwoctsNgfw/general")
    if node is None:
        return settings
    for child in node:
        if child.tag in settings or child.tag in ("controller_url", "controller_token", "rpz_apply", "ids_rules"):
            text = (child.text or "").strip()
            if text != "":
                settings[child.tag] = text
    return settings


def load_configured_policy(settings: dict[str, str]) -> dict:
    policy = load_policy(settings["policy_file"])
    mgmt = policy.setdefault("management", {})
    if not mgmt.get("allow_cidrs"):
        allow = [x.strip() for x in settings.get("management_allow", "").split(",") if x.strip()]
        if allow:
            mgmt["allow_cidrs"] = allow
    return policy


def cmd_status(_args: list[str]) -> int:
    settings = read_settings()
    out_dir = Path(settings["output_dir"])
    manifest_file = out_dir / "manifest.json"
    result = {
        "status": "ok",
        "service_enabled": settings.get("enabled") == "1",
        "mode": settings.get("mode", "alert"),
        "policy_file": settings.get("policy_file", ""),
        "output_dir": str(out_dir),
        "compiled": manifest_file.exists(),
        "apply_enabled": settings.get("apply_enabled", "0") == "1",
        "apply_dir": settings.get("apply_dir", ""),
        "live_apply_enabled": settings.get("live_apply_enabled", "0") == "1",
        "backups": len(list_backups(out_dir / "history")),
        "approval_pending": (out_dir / "approval.json").exists(),
    }
    if manifest_file.exists():
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            result["manifest"] = {
                "generated_at": manifest.get("generated_at"),
                "policy_mode": manifest.get("policy_mode"),
                "enforced": manifest.get("enforced"),
                "rule_count": manifest.get("rule_count"),
                "domain_rule_count": manifest.get("domain_rule_count"),
                "blocked_domains": len(manifest.get("blocked_domains", [])),
                "pf_tables": manifest.get("pf_tables"),
                "suricata_rules": manifest.get("suricata_rules"),
            }
        except Exception as exc:
            result["status"] = "error"
            result["error"] = f"manifest unreadable: {exc}"
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "ok" else 1


def cmd_compile(_args: list[str]) -> int:
    settings = read_settings()
    try:
        policy = load_configured_policy(settings)
        errors = validate_policy(policy)
        if errors:
            print(json.dumps({"status": "error", "errors": errors}, sort_keys=True))
            return 2
        catalog = Catalog.load(settings.get("catalog_file") or default_catalog_path())
        result = compile_policy(policy, catalog, settings["output_dir"])
        m = result["manifest"]
        print(json.dumps({
            "status": "ok",
            "output_dir": settings["output_dir"],
            "mode": m["policy_mode"],
            "enforced": m["enforced"],
            "rule_count": m["rule_count"],
            "domain_rule_count": m["domain_rule_count"],
            "blocked_domains": len(m["blocked_domains"]),
            "pf_tables": m["pf_tables"],
            "suricata_rules": m["suricata_rules"],
            "skipped_protected_cidrs": m["skipped_protected_cidrs"],
        }, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 1


def _paths(settings: dict[str, str]) -> tuple[Path, Path, Path]:
    out_dir = Path(settings["output_dir"])
    apply_dir = Path(settings.get("apply_dir") or (out_dir / "active"))
    history_dir = out_dir / "history"
    return out_dir, apply_dir, history_dir


def cmd_diff(_args: list[str]) -> int:
    settings = read_settings()
    out_dir, apply_dir, _ = _paths(settings)
    try:
        result = diff_compiled(out_dir, apply_dir)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps({"status": "ok", "compiled_dir": str(out_dir), "active_dir": str(apply_dir),
                      "added": result["added"], "changed": result["changed"],
                      "removed": result["removed"], "unchanged": result["unchanged"]}, sort_keys=True))
    return 0


def cmd_apply(_args: list[str]) -> int:
    settings = read_settings()
    if settings.get("apply_enabled", "0") != "1":
        print(json.dumps({"status": "error", "message": "staged apply is disabled (enable apply_enabled after review)"}, sort_keys=True))
        return 2
    out_dir, apply_dir, history_dir = _paths(settings)
    try:
        result = apply_compiled(out_dir, apply_dir, history_dir)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps({"status": result["status"], "backup_id": result["backup_id"],
                      "active_dir": result["active_dir"], "diff": result["diff"],
                      "files": result["files"], "live_reload": result["live_reload"]}, sort_keys=True))
    return 0


def cmd_rollback(args: list[str]) -> int:
    settings = read_settings()
    if settings.get("apply_enabled", "0") != "1":
        print(json.dumps({"status": "error", "message": "staged rollback is disabled"}, sort_keys=True))
        return 2
    _, apply_dir, history_dir = _paths(settings)
    backup_id = args[0] if args else None
    try:
        result = rollback_apply(apply_dir, history_dir, backup_id)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


def cmd_approve(args: list[str]) -> int:
    settings = read_settings()
    out_dir, apply_dir, _ = _paths(settings)
    ttl = 900
    if args:
        try:
            ttl = int(args[0])
        except ValueError:
            pass
    try:
        approval = create_approval(out_dir, apply_dir, out_dir, ttl_seconds=ttl)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps({"status": "ok", "approval_token": approval["token"],
                      "expires_at": approval["expires_at"], "fingerprint": approval["fingerprint"],
                      "diff": approval["diff_summary"], "policy_mode": approval["policy_mode"],
                      "enforced": approval["enforced"]}, sort_keys=True))
    return 0


def cmd_applylive(args: list[str]) -> int:
    settings = read_settings()
    if settings.get("live_apply_enabled", "0") != "1" or settings.get("apply_enabled", "0") != "1":
        print(json.dumps({"status": "error", "message": "live apply is disabled (enable apply_enabled and live_apply_enabled after review)"}, sort_keys=True))
        return 2
    token = args[0] if args else ""
    if not token:
        print(json.dumps({"status": "error", "message": "approval token required"}, sort_keys=True))
        return 2
    out_dir, apply_dir, history_dir = _paths(settings)
    commands = [c.strip() for c in str(settings.get("reload_commands", "")).split("|") if c.strip()]
    try:
        result = apply_compiled(out_dir, apply_dir, history_dir, approval_token=token,
                                output_dir=out_dir, live=True, reload_commands=commands)
    except ApplyError as exc:
        print(json.dumps({"status": "error", "message": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("status") == "applied" else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "status"
    if cmd == "status":
        return cmd_status(argv[1:])
    if cmd == "compile":
        return cmd_compile(argv[1:])
    if cmd == "diff":
        return cmd_diff(argv[1:])
    if cmd == "approve":
        return cmd_approve(argv[1:])
    if cmd == "apply":
        return cmd_apply(argv[1:])
    if cmd == "applylive":
        return cmd_applylive(argv[1:])
    if cmd == "rollback":
        return cmd_rollback(argv[1:])
    print(json.dumps({"status": "error", "message": f"unknown command: {cmd}"}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
