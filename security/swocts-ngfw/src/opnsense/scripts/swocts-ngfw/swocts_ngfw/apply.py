"""Staged deploy, diff, backup and rollback for compiled SWOCTS NGFW artifacts (Phase 2)."""
from __future__ import annotations

import difflib
import hashlib
import json
import secrets
import shlex
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

STATE_FILE = ".swocts-ngfw-state.json"
BACKUP_META = "backup.json"
APPROVAL_FILE = "approval.json"


class ApplyError(ValueError):
    """Raised when compiled artifacts cannot be verified, applied or rolled back."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(path: str) -> Path:
    rel = Path(path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ApplyError(f"unsafe relative path: {path!r}")
    return rel


def verify_compiled(compiled_dir: str | Path) -> dict[str, Any]:
    """Verify every file listed in manifest.json by size and SHA-256."""
    root = Path(compiled_dir)
    manifest_file = root / "manifest.json"
    if not manifest_file.exists():
        raise ApplyError(f"manifest.json not found in {root}")
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ApplyError(f"manifest.json is not valid JSON: {exc}") from exc
    if manifest.get("schema") != "swocts-ngfw-manifest-v1":
        raise ApplyError("unsupported manifest schema")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ApplyError("manifest has no files")
    for rel, info in files.items():
        rel_path = _safe_rel(rel)
        target = root / rel_path
        if not target.exists():
            raise ApplyError(f"compiled file missing: {rel}")
        data = target.read_bytes()
        if len(data) != info.get("bytes") or _sha256_bytes(data) != info.get("sha256"):
            raise ApplyError(f"compiled file failed integrity check: {rel}")
    return manifest


def _managed_files(compiled_dir: Path) -> list[str]:
    """All deployable artifacts (manifest.json is the deployment manifest, not a target)."""
    names = []
    for p in sorted(compiled_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(compiled_dir).as_posix()
        if rel in ("manifest.json", STATE_FILE):
            continue
        names.append(rel)
    return names


def diff_compiled(compiled_dir: str | Path, active_dir: str | Path) -> dict[str, Any]:
    compiled = Path(compiled_dir)
    active = Path(active_dir)
    manifest = verify_compiled(compiled)
    result: dict[str, Any] = {"added": [], "changed": [], "removed": [], "unchanged": [], "diffs": {}}
    compiled_files = set(_managed_files(compiled))
    active_files: set[str] = set()
    state: dict[str, Any] = {}
    state_file = active / STATE_FILE
    if state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            state = {}
        if isinstance(state.get("files"), list):
            active_files.update(str(x) for x in state["files"])
    for rel in sorted(compiled_files):
        src = compiled / rel
        dst = active / rel
        data = src.read_bytes()
        if not dst.exists():
            result["added"].append(rel)
            old = ""
        else:
            old_bytes = dst.read_bytes()
            if old_bytes == data:
                result["unchanged"].append(rel)
                continue
            result["changed"].append(rel)
            old = old_bytes.decode("utf-8", "replace")
        new = data.decode("utf-8", "replace")
        if rel not in result["unchanged"]:
            diff = "".join(difflib.unified_diff(
                old.splitlines(keepends=True), new.splitlines(keepends=True),
                fromfile=f"active/{rel}", tofile=f"compiled/{rel}",
            ))
            result["diffs"][rel] = diff
    for rel in sorted(active_files - compiled_files):
        if (active / _safe_rel(rel)).exists():
            result["removed"].append(rel)
            result["diffs"][rel] = f"--- active/{rel}\n+++ /dev/null\n"
    result["summary"] = {
        "added": len(result["added"]),
        "changed": len(result["changed"]),
        "removed": len(result["removed"]),
        "unchanged": len(result["unchanged"]),
        "manifest_schema": manifest.get("schema"),
    }
    return result


def _copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-swocts")
    tmp.write_bytes(data)
    tmp.replace(path)


def state_fingerprint(compiled_dir: str | Path, active_dir: str | Path) -> str:
    """Hash the compiled manifest plus current active state to bind an approval token."""
    compiled = Path(compiled_dir)
    active = Path(active_dir)
    verify_compiled(compiled)
    h = hashlib.sha256()
    h.update((compiled / "manifest.json").read_bytes())
    state_file = active / STATE_FILE
    if state_file.exists():
        h.update(b"\0active-state\0")
        h.update(state_file.read_bytes())
    else:
        h.update(b"\0no-active-state")
    return h.hexdigest()


def create_approval(compiled_dir: str | Path, active_dir: str | Path,
                    output_dir: str | Path, ttl_seconds: int = 900) -> dict[str, Any]:
    """Create a short-lived approval token for a live apply of the current compile."""
    if ttl_seconds < 30 or ttl_seconds > 86400:
        raise ApplyError("approval TTL must be between 30 and 86400 seconds")
    compiled = Path(compiled_dir)
    active = Path(active_dir)
    manifest = verify_compiled(compiled)
    plan = diff_compiled(compiled, active)
    now = datetime.now(timezone.utc)
    approval = {
        "schema": "swocts-ngfw-approval-v1",
        "token": secrets.token_urlsafe(24),
        "fingerprint": state_fingerprint(compiled, active),
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
        "ttl_seconds": ttl_seconds,
        "policy_mode": manifest.get("policy_mode"),
        "enforced": manifest.get("enforced"),
        "diff_summary": plan["summary"],
        "consumed": False,
    }
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / APPROVAL_FILE
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(approval, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)
    return approval


def validate_approval(compiled_dir: str | Path, active_dir: str | Path,
                      output_dir: str | Path, approval_token: str) -> dict[str, Any]:
    """Validate token, expiry and fingerprint against the current compile/active state."""
    path = Path(output_dir) / APPROVAL_FILE
    if not path.exists():
        raise ApplyError("no pending approval token; create an approval after reviewing the diff")
    try:
        approval = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ApplyError(f"approval file unreadable: {exc}") from exc
    if approval.get("schema") != "swocts-ngfw-approval-v1" or approval.get("consumed"):
        raise ApplyError("approval token is not valid or was already consumed")
    token = str(approval_token or "")
    if not token or not secrets.compare_digest(token, str(approval.get("token", ""))):
        raise ApplyError("approval token does not match")
    try:
        expires = datetime.fromisoformat(str(approval.get("expires_at", "")))
    except ValueError as exc:
        raise ApplyError("approval expiry is invalid") from exc
    if expires <= datetime.now(timezone.utc):
        raise ApplyError("approval token has expired; review the diff and create a new approval")
    current = state_fingerprint(compiled_dir, active_dir)
    if not secrets.compare_digest(current, str(approval.get("fingerprint", ""))):
        raise ApplyError("compiled artifacts or active state changed since approval; review the diff again")
    return approval


def consume_approval(output_dir: str | Path) -> None:
    path = Path(output_dir) / APPROVAL_FILE
    if path.exists():
        try:
            approval = json.loads(path.read_text(encoding="utf-8"))
            approval["consumed"] = True
            approval["consumed_at"] = datetime.now(timezone.utc).isoformat()
            path.write_text(json.dumps(approval, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        except Exception:
            path.unlink()


def run_reload_hooks(commands: list[str], timeout: int = 60) -> list[dict[str, Any]]:
    """Run explicitly supplied reload hooks without a shell; return structured results."""
    results: list[dict[str, Any]] = []
    for command in commands:
        cmd = str(command).strip()
        if not cmd:
            continue
        started = datetime.now(timezone.utc).isoformat()
        try:
            argv = shlex.split(cmd)
            if not argv:
                continue
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
            results.append({
                "command": cmd, "argv": argv, "started_at": started, "returncode": proc.returncode,
                "stdout": (proc.stdout or "")[-2000:], "stderr": (proc.stderr or "")[-2000:],
                "ok": proc.returncode == 0,
            })
        except Exception as exc:
            results.append({"command": cmd, "started_at": started, "returncode": None,
                            "stdout": "", "stderr": str(exc), "ok": False})
    return results


def apply_compiled(compiled_dir: str | Path, active_dir: str | Path,
                   history_dir: str | Path, approval_token: str | None = None,
                   output_dir: str | Path | None = None, live: bool = False,
                   reload_commands: list[str] | None = None,
                   reload_timeout: int = 60) -> dict[str, Any]:
    """Apply verified artifacts to a staging/active directory with backup + journal.

    Staging mode (default) never reloads services. Live mode requires a valid
    approval token bound to the exact compile+active fingerprint and at least
    one explicit reload command; hooks run without a shell and their results
    are journaled. A failed hook leaves the backup id for manual rollback.
    """
    compiled = Path(compiled_dir)
    active = Path(active_dir)
    history = Path(history_dir)
    if live:
        if output_dir is None:
            raise ApplyError("live apply requires output_dir containing the approval token")
        if not reload_commands or not any(str(c).strip() for c in reload_commands):
            raise ApplyError("live apply requires at least one explicit reload command")
        validate_approval(compiled, active, output_dir, approval_token or "")
    manifest = verify_compiled(compiled)
    plan = diff_compiled(compiled, active)
    active.mkdir(parents=True, exist_ok=True)
    history.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup_id = f"apply-{stamp}"
    backup_root = history / backup_id
    backup_files = backup_root / "files"
    backup_files.mkdir(parents=True, exist_ok=True)
    # Snapshot every current active file (small text artifacts + previous state).
    existing_active = [p for p in active.rglob("*") if p.is_file()]
    for p in existing_active:
        rel = p.relative_to(active)
        dest = backup_files / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)
    (backup_root / BACKUP_META).write_text(json.dumps({
        "backup_id": backup_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "active_dir": str(active),
        "files": sorted(p.relative_to(active).as_posix() for p in existing_active),
    }, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    compiled_files = _managed_files(compiled)
    for rel in compiled_files:
        _write_atomic(active / _safe_rel(rel), (compiled / rel).read_bytes())
    # Remove files previously managed by SWOCTS NGFW that are no longer compiled.
    for rel in plan["removed"]:
        target = active / _safe_rel(rel)
        if target.exists():
            target.unlink()
    state = {
        "schema": "swocts-ngfw-active-state-v1",
        "applied_at": datetime.now(timezone.utc).isoformat(),
        "backup_id": backup_id,
        "files": compiled_files,
        "file_hashes": {rel: _sha256_bytes((compiled / rel).read_bytes()) for rel in compiled_files},
        "source_manifest_sha256": _sha256_bytes((compiled / "manifest.json").read_bytes()),
        "policy_mode": manifest.get("policy_mode"),
        "enforced": manifest.get("enforced"),
    }
    (active / STATE_FILE).write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    reload_results: list[dict[str, Any]] = []
    status = "applied"
    if live:
        reload_results = run_reload_hooks([str(c) for c in (reload_commands or [])], timeout=reload_timeout)
        if reload_results and all(r.get("ok") for r in reload_results):
            consume_approval(output_dir)  # type: ignore[arg-type]
        else:
            status = "reload_failed"
    result = {
        "status": status,
        "backup_id": backup_id,
        "active_dir": str(active),
        "history_dir": str(history),
        "diff": plan["summary"],
        "files": len(compiled_files),
        "live_reload": bool(live),
        "reload_results": reload_results,
    }
    (backup_root / "result.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return result


def list_backups(history_dir: str | Path) -> list[dict[str, Any]]:
    history = Path(history_dir)
    if not history.exists():
        return []
    items = []
    for meta in sorted(history.glob(f"*/{BACKUP_META}")):
        try:
            data = json.loads(meta.read_text(encoding="utf-8"))
            items.append(data)
        except Exception:
            continue
    return items


def rollback_apply(active_dir: str | Path, history_dir: str | Path,
                   backup_id: str | None = None) -> dict[str, Any]:
    active = Path(active_dir)
    history = Path(history_dir)
    backups = list_backups(history)
    if not backups:
        raise ApplyError("no backups available")
    chosen = None
    if backup_id:
        chosen = next((b for b in backups if b.get("backup_id") == backup_id), None)
        if chosen is None:
            raise ApplyError(f"backup not found: {backup_id}")
    else:
        chosen = backups[-1]
    bid = chosen["backup_id"]
    backup_root = history / bid
    backup_files = backup_root / "files"
    # Clear current active content then restore snapshot.
    if active.exists():
        for p in list(active.iterdir()):
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
    active.mkdir(parents=True, exist_ok=True)
    if backup_files.exists():
        for p in backup_files.rglob("*"):
            if p.is_file():
                rel = p.relative_to(backup_files)
                dest = active / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
    return {
        "status": "rolled_back",
        "backup_id": bid,
        "active_dir": str(active),
        "files_restored": len(chosen.get("files", [])),
        "live_reload": False,
    }
