#!/usr/bin/env python3
"""One-command host installer, idempotent continuity writer, single-tree verifier,
and reproducible release packager for `holmes-plugin`.

Supports P0 priority hosts out of the box (pure Python 3.10+ stdlib):
- `claude-code`: `~/.claude/skills/holmes-plugin/` (+ `.claude-plugin`, `agents/`, `hooks/`, `.mcp.json`),
                 `~/.claude/rules/holmes-plugin-continuity.md`,
                 `~/.claude.json` (plus `~/.claude/.claude.json` if present, and `~/.claude/mcp.json`)
- `grok`:        `~/.grok/skills/holmes-plugin/`,
                 `~/.grok/rules/holmes-plugin-continuity.md`,
                 `~/.grok/config.toml` (`[mcp_servers.holmes-plugin]`) + `~/.grok/mcp.json`
- `zcode`:       `~/.agents/skills/holmes-plugin/`,
                 `~/.zcode/AGENTS.md` (idempotent `HOLMES-PLUGIN-BOOTSTRAP` fenced block),
                 `~/.zcode/mcp.json`
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.mcp_server import PLUGIN_VERSION

P0_HOSTS: Tuple[str, ...] = ("claude-code", "grok", "zcode")
LEGACY_MCP_SERVERS: Tuple[str, ...] = ("holmes-runtime", "holmes-pentest")
ZCODE_START_MARKER = "<!-- HOLMES-PLUGIN-BOOTSTRAP:START -->"
ZCODE_END_MARKER = "<!-- HOLMES-PLUGIN-BOOTSTRAP:END -->"
_TOML_HEADER_RE = re.compile(r"^\s*(\[\[?)([^\[\]]+)(\]\]?)\s*(?:#.*)?$")
REQUIRED_LENSES: Tuple[str, ...] = (
    "web_recon.md",
    "spa_crypto.md",
    "stateful_diff.md",
    "async_race.md",
    "whitebox_slice.md",
)
MAX_SKILL_TOKENS = 1000
MAX_LENS_TOKENS = 300


def estimate_tokens(text: str) -> int:
    """Conservative token estimator covering English words and CJK characters."""
    if not text:
        return 0
    cjk_count = len(re.findall(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]", text))
    non_cjk = re.sub(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]", " ", text)
    ascii_words = len(re.findall(r"[A-Za-z0-9_./:-]+", non_cjk))
    return int(round(ascii_words * 1.25 + cjk_count * 1.05))


def _render_template(template_path: Path, replacements: Dict[str, str]) -> str:
    content = template_path.read_text(encoding="utf-8")
    for key, val in replacements.items():
        content = content.replace(f"{{{{{key}}}}}", val)
    return content


def _atomic_write_text(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def upsert_fenced_block(
    existing_text: str,
    fenced_block: str,
    start_marker: str = ZCODE_START_MARKER,
    end_marker: str = ZCODE_END_MARKER,
) -> str:
    """Idempotently insert or replace ONLY the fenced block without touching surrounding text."""
    clean_block = fenced_block.strip()
    if start_marker not in clean_block or end_marker not in clean_block:
        raise RuntimeError("fenced_block must contain both start and end markers")

    if not existing_text:
        return clean_block + "\n"

    start_count = existing_text.count(start_marker)
    end_count = existing_text.count(end_marker)
    if start_count == 0 and end_count == 0:
        sep = "\n\n" if not existing_text.endswith("\n\n") else ""
        if not existing_text.endswith("\n"):
            sep = "\n\n"
        elif existing_text.endswith("\n") and not existing_text.endswith("\n\n"):
            sep = "\n"
        return existing_text + sep + clean_block + "\n"

    if start_count != 1 or end_count != 1:
        raise RuntimeError(
            f"unbalanced bootstrap markers in target file (start={start_count}, end={end_count}); "
            "refusing to overwrite"
        )
    s_idx = existing_text.index(start_marker)
    e_idx = existing_text.index(end_marker)
    if s_idx > e_idx:
        raise RuntimeError("inverted bootstrap markers in target file; refusing to overwrite")

    end_pos = e_idx + len(end_marker)
    return existing_text[:s_idx] + clean_block + existing_text[end_pos:]


def merge_mcp_config(
    mcp_path: Path,
    server_name: str,
    server_entry: Dict[str, Any],
) -> Dict[str, Any]:
    """Non-destructively merge `mcpServers[server_name]` while preserving all other entries."""
    doc: Dict[str, Any] = {}
    if mcp_path.is_file():
        loaded = json.loads(mcp_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise RuntimeError(f"existing MCP config is not a JSON object: {mcp_path}")
        doc = loaded
    servers = doc.get("mcpServers")
    if servers is None:
        servers = {}
        doc["mcpServers"] = servers
    if not isinstance(servers, dict):
        raise RuntimeError(f"existing mcpServers is not a JSON object: {mcp_path}")
    servers[server_name] = server_entry
    _atomic_write_text(mcp_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    return doc


def remove_mcp_config_keys(
    mcp_path: Path,
    server_names: Sequence[str],
) -> List[str]:
    """Remove matching keys from `mcpServers` in a JSON config file while keeping all other keys."""
    if not mcp_path.is_file():
        return []
    loaded = json.loads(mcp_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return []
    servers = loaded.get("mcpServers")
    if not isinstance(servers, dict):
        return []
    removed = [name for name in server_names if name in servers]
    if not removed:
        return []
    for name in removed:
        del servers[name]
    _atomic_write_text(mcp_path, json.dumps(loaded, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    return removed


def _split_toml_table_segments(raw_header: str) -> List[str]:
    segments: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    escape = False
    for ch in raw_header.strip():
        if escape:
            buf.append(ch)
            escape = False
            continue
        if quote is not None:
            if ch == "\\" and quote == '"':
                escape = True
            elif ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == ".":
            segments.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf or raw_header.strip():
        segments.append("".join(buf).strip())
    return [seg for seg in segments if seg]


def _validate_toml_if_supported(toml_text: str, source: str = "<toml>") -> None:
    if tomllib is not None:
        try:
            tomllib.loads(toml_text)
        except Exception as exc:
            raise RuntimeError(f"invalid TOML generated for {source}: {exc}") from exc


def remove_grok_toml_mcp_servers(
    existing_text: str,
    server_names: Sequence[str],
) -> Tuple[str, List[str]]:
    """Surgically strip `[mcp_servers.<name>]` and its subtables (e.g. `.env`) from TOML text.

    Leaves all unrelated tables, comments, blank lines, and values byte-for-byte untouched.
    """
    targets = set(server_names)
    if not existing_text or not targets:
        return existing_text, []

    lines = existing_text.splitlines(keepends=True)
    kept: List[str] = []
    removed: List[str] = []
    skipping = False

    for line in lines:
        match = _TOML_HEADER_RE.match(line)
        if match:
            brackets_open, header_body, _brackets_close = match.groups()
            segments = _split_toml_table_segments(header_body)
            is_target_table = (
                brackets_open == "["
                and len(segments) >= 2
                and segments[0] == "mcp_servers"
                and segments[1] in targets
            )
            if is_target_table:
                skipping = True
                if segments[1] not in removed:
                    removed.append(segments[1])
                continue
            skipping = False
        if not skipping:
            kept.append(line)

    if not removed:
        return existing_text, []

    updated = "".join(kept)
    if updated and not updated.endswith("\n"):
        updated += "\n"
    return updated, removed


def upsert_grok_toml_mcp_server(
    toml_path: Path,
    server_name: str,
    command: str,
    args: Sequence[str],
    *,
    startup_timeout_sec: int = 30,
    tool_timeout_sec: int = 180,
) -> None:
    """Idempotently upsert `[mcp_servers.<server_name>]` in Grok CLI's `config.toml`."""
    existing = toml_path.read_text(encoding="utf-8") if toml_path.is_file() else ""
    cleaned, _ = remove_grok_toml_mcp_servers(existing, [server_name])

    args_toml = ", ".join(json.dumps(str(a), ensure_ascii=False) for a in args)
    header_key = (
        server_name
        if re.fullmatch(r"[A-Za-z0-9_-]+", server_name)
        else json.dumps(server_name, ensure_ascii=False)
    )
    block = (
        f"[mcp_servers.{header_key}]\n"
        f"command = {json.dumps(command, ensure_ascii=False)}\n"
        f"args = [{args_toml}]\n"
        f"enabled = true\n"
        f"startup_timeout_sec = {int(startup_timeout_sec)}\n"
        f"tool_timeout_sec = {int(tool_timeout_sec)}\n"
    )

    body = cleaned.rstrip("\r\n")
    updated = (body + "\n\n" + block) if body else block
    _validate_toml_if_supported(updated, str(toml_path))
    _atomic_write_text(toml_path, updated, mode=0o600)


def parse_grok_toml_mcp_server(toml_path: Path, server_name: str) -> Optional[Dict[str, Any]]:
    """Read `[mcp_servers.<server_name>]` from Grok CLI's `config.toml`."""
    if not toml_path.is_file():
        return None
    raw = toml_path.read_text(encoding="utf-8")
    if tomllib is not None:
        parsed = tomllib.loads(raw)
        entry = (parsed.get("mcp_servers") or {}).get(server_name)
        return dict(entry) if isinstance(entry, dict) else None

    # Python 3.10 fallback parser for simple `[mcp_servers.<name>]` entries
    in_section = False
    found: Dict[str, Any] = {}
    for line in raw.splitlines():
        match = _TOML_HEADER_RE.match(line)
        if match:
            brackets_open, header_body, _ = match.groups()
            segments = _split_toml_table_segments(header_body)
            in_section = (
                brackets_open == "["
                and len(segments) == 2
                and segments[0] == "mcp_servers"
                and segments[1] == server_name
            )
            continue
        if in_section:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            k, v = stripped.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k in {"command", "args"}:
                try:
                    found[k] = json.loads(v)
                except json.JSONDecodeError:
                    pass
            elif k == "enabled":
                found[k] = v.lower() == "true"
    return found or None


def _backup_config_file(src: Path, backup_dir: Path, rel_label: str) -> str:
    dst = backup_dir / rel_label
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, 0o600)
    return str(dst)


def _backup_and_remove_path(target: Path, backup_dir: Path, rel_label: str) -> str:
    dst = backup_dir / rel_label
    dst.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        link_target = os.readlink(target)
        meta_file = Path(f"{dst}.symlink.txt")
        _atomic_write_text(meta_file, f"{link_target}\n", mode=0o600)
        target.unlink()
        return str(meta_file)
    shutil.move(str(target), str(dst))
    return str(dst)


def _clean_claude_legacy_hooks(settings_path: Path, backup_cb: Any) -> int:
    if not settings_path.is_file():
        return 0
    try:
        doc = json.loads(settings_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks"), dict):
        return 0

    removed_count = 0
    hooks_obj = doc["hooks"]
    new_hooks: Dict[str, Any] = {}
    for event_name, entries in hooks_obj.items():
        if not isinstance(entries, list):
            new_hooks[event_name] = entries
            continue
        kept_entries: List[Any] = []
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("hooks"), list):
                inner_kept = []
                for h in item["hooks"]:
                    cmd_str = str(h.get("command") or "") if isinstance(h, dict) else ""
                    if "holmes-session-start.py" in cmd_str or "holmes-pentest" in cmd_str:
                        removed_count += 1
                    else:
                        inner_kept.append(h)
                if inner_kept:
                    copied = dict(item)
                    copied["hooks"] = inner_kept
                    kept_entries.append(copied)
            elif isinstance(item, dict):
                cmd_str = str(item.get("command") or "")
                if "holmes-session-start.py" in cmd_str or "holmes-pentest" in cmd_str:
                    removed_count += 1
                else:
                    kept_entries.append(item)
            else:
                kept_entries.append(item)
        if kept_entries:
            new_hooks[event_name] = kept_entries

    if removed_count > 0:
        backup_cb()
        if new_hooks:
            doc["hooks"] = new_hooks
        else:
            del doc["hooks"]
        _atomic_write_text(
            settings_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n", mode=0o600
        )
    return removed_count


def uninstall_legacy_for_host(
    host: str,
    home_dir: Path,
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Backup and remove legacy `holmes-pentest` / `holmes-runtime` artifacts for a host."""
    home = Path(home_dir).expanduser().resolve()
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if host == "claude-code":
        backup_root = home / ".claude" / "skill-backups" / f"holmes-pentest-uninstall-{ts}"
        legacy_paths = [
            (home / ".claude" / "skills" / "holmes-pentest", "skills/holmes-pentest"),
            (home / ".claude" / "rules" / "holmes-pentest-continuity.md", "rules/holmes-pentest-continuity.md"),
            (home / ".claude" / "hooks" / "holmes-session-start.py", "hooks/holmes-session-start.py"),
        ]
        legacy_json_mcps = [
            (home / ".claude.json", "configs/dot-claude.json"),
            (home / ".claude" / ".claude.json", "configs/claude-dot-claude.json"),
            (home / ".claude" / "mcp.json", "configs/claude-mcp.json"),
        ]
        legacy_hook_settings = [
            (home / ".claude" / "settings.json", "configs/settings.json"),
            (home / ".claude" / "settings.local.json", "configs/settings.local.json"),
        ]
        legacy_toml_path: Optional[Tuple[Path, str]] = None
    elif host == "grok":
        backup_root = home / ".grok" / "skill-backups" / f"holmes-pentest-uninstall-{ts}"
        legacy_paths = [
            (home / ".grok" / "skills" / "holmes-pentest", "skills/holmes-pentest"),
            (home / ".grok" / "rules" / "holmes-pentest-continuity.md", "rules/holmes-pentest-continuity.md"),
        ]
        legacy_json_mcps = [
            (home / ".grok" / "mcp.json", "configs/grok-mcp.json"),
        ]
        legacy_hook_settings = []
        legacy_toml_path = (home / ".grok" / "config.toml", "configs/config.toml")
    elif host == "zcode":
        backup_root = home / ".zcode" / "skill-backups" / f"holmes-pentest-uninstall-{ts}"
        legacy_paths = [
            (home / ".agents" / "skills" / "holmes-pentest", "skills/holmes-pentest"),
        ]
        legacy_json_mcps = [
            (home / ".zcode" / "mcp.json", "configs/zcode-mcp.json"),
        ]
        legacy_hook_settings = []
        legacy_toml_path = None
    else:
        raise ValueError(f"unsupported host: {host!r} (expected one of {', '.join(P0_HOSTS)})")

    removed_paths: List[str] = []
    removed_mcp_entries: Dict[str, List[str]] = {}
    removed_hooks: Dict[str, int] = {}
    backup_used = False

    def _ensure_backup_dir() -> Path:
        nonlocal backup_used
        backup_root.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_root, 0o700)
        backup_used = True
        return backup_root

    # 1. Legacy directories / files (symlink-safe)
    for target, rel_label in legacy_paths:
        if target.is_symlink() or target.exists():
            if not dry_run:
                _backup_and_remove_path(target, _ensure_backup_dir(), rel_label)
            removed_paths.append(str(target))

    # 2. Legacy JSON MCP server keys
    for cfg_path, rel_label in legacy_json_mcps:
        if not cfg_path.is_file():
            continue
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        servers = loaded.get("mcpServers") if isinstance(loaded, dict) else None
        if not isinstance(servers, dict):
            continue
        matches = [k for k in LEGACY_MCP_SERVERS if k in servers]
        if matches:
            if not dry_run:
                _backup_config_file(cfg_path, _ensure_backup_dir(), rel_label)
                remove_mcp_config_keys(cfg_path, LEGACY_MCP_SERVERS)
            removed_mcp_entries[str(cfg_path)] = matches

    # 3. Legacy TOML MCP server sections (Grok CLI)
    if legacy_toml_path is not None:
        toml_path, rel_label = legacy_toml_path
        if toml_path.is_file():
            raw_toml = toml_path.read_text(encoding="utf-8")
            cleaned_toml, matched_toml = remove_grok_toml_mcp_servers(raw_toml, LEGACY_MCP_SERVERS)
            if matched_toml:
                if not dry_run:
                    _validate_toml_if_supported(cleaned_toml, str(toml_path))
                    _backup_config_file(toml_path, _ensure_backup_dir(), rel_label)
                    _atomic_write_text(toml_path, cleaned_toml, mode=0o600)
                removed_mcp_entries[str(toml_path)] = matched_toml

    # 4. Legacy Claude Code hook entries in settings.json / settings.local.json
    for settings_path, rel_label in legacy_hook_settings:
        if not settings_path.is_file():
            continue
        if dry_run:
            txt = settings_path.read_text(encoding="utf-8", errors="replace")
            if "holmes-session-start.py" in txt or "holmes-pentest" in txt:
                removed_hooks[str(settings_path)] = 1
        else:
            count = _clean_claude_legacy_hooks(
                settings_path,
                lambda p=settings_path, r=rel_label: _backup_config_file(p, _ensure_backup_dir(), r),
            )
            if count > 0:
                removed_hooks[str(settings_path)] = count

    return {
        "host": host,
        "dry_run": dry_run,
        "backup_dir": str(backup_root) if backup_used else None,
        "removed_paths": removed_paths,
        "removed_mcp_entries": removed_mcp_entries,
        "removed_hooks": removed_hooks,
    }


def host_paths(home_dir: Path, host: str) -> Dict[str, Path]:
    home = Path(home_dir).expanduser().resolve()
    if host == "claude-code":
        return {
            "install_root": home / ".claude" / "skills" / "holmes-plugin",
            "continuity_path": home / ".claude" / "rules" / "holmes-plugin-continuity.md",
            "mcp_config_path": home / ".claude" / "mcp.json",
            "primary_mcp_config_path": home / ".claude.json",
            "secondary_mcp_config_path": home / ".claude" / ".claude.json",
        }
    if host == "grok":
        return {
            "install_root": home / ".grok" / "skills" / "holmes-plugin",
            "continuity_path": home / ".grok" / "rules" / "holmes-plugin-continuity.md",
            "mcp_config_path": home / ".grok" / "mcp.json",
            "toml_config_path": home / ".grok" / "config.toml",
        }
    if host == "zcode":
        return {
            "install_root": home / ".agents" / "skills" / "holmes-plugin",
            "continuity_path": home / ".zcode" / "AGENTS.md",
            "mcp_config_path": home / ".zcode" / "mcp.json",
        }
    raise ValueError(f"unsupported host: {host!r} (expected one of {', '.join(P0_HOSTS)})")


def _ignore_junk(_src: str, names: List[str]) -> List[str]:
    return [n for n in names if n in {"__pycache__", ".DS_Store", ".git"} or n.endswith(".pyc")]


def _install_core_tree(install_root: Path, host: str) -> None:
    install_root.mkdir(parents=True, exist_ok=True)
    for fname in ("SKILL.md", "LICENSE", "README.md"):
        src = REPO_ROOT / fname
        if src.is_file():
            shutil.copy2(src, install_root / fname)

    for dname in ("core", "lenses"):
        dst_dir = install_root / dname
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        shutil.copytree(REPO_ROOT / dname, dst_dir, ignore=_ignore_junk)

    version_meta = {
        "name": "holmes-plugin",
        "plugin_version": PLUGIN_VERSION,
        "host": host,
        "install_root": str(install_root.resolve()),
    }
    _atomic_write_text(
        install_root / "VERSION.json",
        json.dumps(version_meta, ensure_ascii=False, indent=2) + "\n",
        mode=0o644,
    )


def install_for_host(
    host: str,
    home_dir: Path,
    *,
    python_bin: str = "python3",
    dry_run: bool = False,
) -> Dict[str, Any]:
    paths = host_paths(home_dir, host)
    install_root = paths["install_root"]
    continuity_path = paths["continuity_path"]
    mcp_config_path = paths["mcp_config_path"]

    repl = {
        "INSTALL_ROOT": str(install_root.resolve()),
        "PLUGIN_VERSION": PLUGIN_VERSION,
        "PYTHON_BIN": python_bin,
    }
    mcp_entry = {
        "command": python_bin,
        "args": ["-B", str((install_root / "core" / "mcp_server.py").resolve())],
    }
    claude_mcp_entry = {
        "type": "stdio",
        "command": python_bin,
        "args": list(mcp_entry["args"]),
    }

    written_mcp_configs: List[str] = []
    if host == "claude-code":
        written_mcp_configs.append(str(paths["primary_mcp_config_path"]))
        if paths["secondary_mcp_config_path"].is_file():
            written_mcp_configs.append(str(paths["secondary_mcp_config_path"]))
        written_mcp_configs.append(str(mcp_config_path))
    elif host == "grok":
        written_mcp_configs.append(str(paths["toml_config_path"]))
        written_mcp_configs.append(str(mcp_config_path))
    else:
        written_mcp_configs.append(str(mcp_config_path))

    if dry_run:
        return {
            "host": host,
            "dry_run": True,
            "install_root": str(install_root),
            "continuity_path": str(continuity_path),
            "mcp_config_path": str(mcp_config_path),
            "mcp_config_paths": written_mcp_configs,
            "mcp_entry": claude_mcp_entry if host == "claude-code" else mcp_entry,
        }

    _install_core_tree(install_root, host)

    if host == "claude-code":
        adapter_dir = REPO_ROOT / "adapters" / "claude-code"
        # Native .claude-plugin manifest, agents, hooks & plugin-local .mcp.json
        (install_root / ".claude-plugin").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            adapter_dir / ".claude-plugin" / "plugin.json",
            install_root / ".claude-plugin" / "plugin.json",
        )
        agents_dst = install_root / "agents"
        if agents_dst.exists():
            shutil.rmtree(agents_dst)
        shutil.copytree(adapter_dir / "agents", agents_dst, ignore=_ignore_junk)

        hooks_dst = install_root / "hooks"
        hooks_dst.mkdir(parents=True, exist_ok=True)
        for hook_py in ("session_anchor_hook.py", "pre_tool_gate_hook.py"):
            shutil.copy2(adapter_dir / "hooks" / hook_py, hooks_dst / hook_py)
            os.chmod(hooks_dst / hook_py, 0o700)
        _atomic_write_text(
            hooks_dst / "hooks.json",
            _render_template(adapter_dir / "hooks" / "hooks.json.template", repl),
            mode=0o644,
        )
        _atomic_write_text(
            install_root / ".mcp.json",
            _render_template(adapter_dir / "mcp.json.template", repl),
            mode=0o600,
        )
        _atomic_write_text(
            continuity_path,
            _render_template(adapter_dir / "continuity.md.template", repl),
            mode=0o644,
        )
        merge_mcp_config(paths["primary_mcp_config_path"], "holmes-plugin", claude_mcp_entry)
        if paths["secondary_mcp_config_path"].is_file():
            merge_mcp_config(paths["secondary_mcp_config_path"], "holmes-plugin", claude_mcp_entry)
        merge_mcp_config(mcp_config_path, "holmes-plugin", claude_mcp_entry)

    elif host == "grok":
        adapter_dir = REPO_ROOT / "adapters" / "grok"
        _atomic_write_text(
            continuity_path,
            _render_template(adapter_dir / "continuity.md.template", repl),
            mode=0o644,
        )
        upsert_grok_toml_mcp_server(
            paths["toml_config_path"],
            "holmes-plugin",
            python_bin,
            mcp_entry["args"],
        )
        merge_mcp_config(mcp_config_path, "holmes-plugin", mcp_entry)

    elif host == "zcode":
        adapter_dir = REPO_ROOT / "adapters" / "zcode"
        rendered_block = _render_template(adapter_dir / "zcode-agents-block.md.template", repl)
        existing = continuity_path.read_text(encoding="utf-8") if continuity_path.is_file() else ""
        updated = upsert_fenced_block(existing, rendered_block)
        _atomic_write_text(continuity_path, updated, mode=0o644)
        merge_mcp_config(mcp_config_path, "holmes-plugin", mcp_entry)

    return {
        "host": host,
        "installed": True,
        "install_root": str(install_root.resolve()),
        "continuity_path": str(continuity_path),
        "mcp_config_path": str(mcp_config_path),
        "mcp_config_paths": written_mcp_configs,
        "plugin_version": PLUGIN_VERSION,
    }


def _live_mcp_handshake(command: str, args: List[str]) -> Dict[str, Any]:
    proc = subprocess.Popen(
        [command] + args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        def _rpc(msg: Dict[str, Any]) -> Dict[str, Any]:
            proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            proc.stdin.flush()
            raw = proc.stdout.readline()
            if not raw:
                err_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"MCP server returned EOF (stderr={err_txt!r})")
            return json.loads(raw.decode("utf-8"))

        init_r = _rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        list_r = _rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        return {
            "server_info": init_r.get("result", {}).get("serverInfo") or {},
            "tools": list_r.get("result", {}).get("tools") or [],
        }
    finally:
        proc.stdin.close()
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        proc.wait(timeout=5)


def verify_host(
    host: str,
    home_dir: Path,
    *,
    require_no_legacy: bool = False,
) -> Dict[str, Any]:
    """Run complete single-tree, token-budget, continuity, and live MCP stdio self-check."""
    paths = host_paths(home_dir, host)
    install_root = paths["install_root"].resolve()
    continuity_path = paths["continuity_path"]
    mcp_config_path = paths["mcp_config_path"]

    errors: List[str] = []
    checks: Dict[str, Any] = {}

    # 1. SKILL.md & 5 JIT micro-lenses existence & token budgets
    skill_path = install_root / "SKILL.md"
    if not skill_path.is_file():
        errors.append(f"missing SKILL.md at {skill_path}")
    else:
        skill_toks = estimate_tokens(skill_path.read_text(encoding="utf-8"))
        checks["skill_tokens"] = skill_toks
        if skill_toks > MAX_SKILL_TOKENS:
            errors.append(f"SKILL.md exceeded token budget: {skill_toks} > {MAX_SKILL_TOKENS}")

    lens_tokens: Dict[str, int] = {}
    for lname in REQUIRED_LENSES:
        lpath = install_root / "lenses" / lname
        if not lpath.is_file():
            errors.append(f"missing lens {lpath}")
        else:
            ltoks = estimate_tokens(lpath.read_text(encoding="utf-8"))
            lens_tokens[lname] = ltoks
            if ltoks > MAX_LENS_TOKENS:
                errors.append(f"lens {lname} exceeded token budget: {ltoks} > {MAX_LENS_TOKENS}")
    checks["lens_tokens"] = lens_tokens

    if not (install_root / "lenses" / "seed_palace_cards.jsonl").is_file():
        errors.append("missing lenses/seed_palace_cards.jsonl")

    # 2. Global continuity rule / ZCode fenced block check
    if not continuity_path.is_file():
        errors.append(f"missing continuity file: {continuity_path}")
    else:
        ctext = continuity_path.read_text(encoding="utf-8")
        if str(install_root) not in ctext:
            errors.append(f"continuity file does not reference exact install_root {install_root}")
        if host == "zcode":
            if ctext.count(ZCODE_START_MARKER) != 1 or ctext.count(ZCODE_END_MARKER) != 1:
                errors.append("ZCode AGENTS.md missing balanced single HOLMES-PLUGIN-BOOTSTRAP block")

    # 3. Single-tree MCP config checks across native host config + mcp.json & live stdio handshake
    expected_server_script = os.path.realpath(str(install_root / "core" / "mcp_server.py"))
    mcp_configs_verified: List[str] = []
    legacy_mcp_present: Dict[str, List[str]] = {}
    handshake_target: Optional[Tuple[str, List[str]]] = None

    def _check_json_mcp(cfg_path: Path, *, required: bool = True) -> None:
        nonlocal handshake_target
        if not cfg_path.is_file():
            if required:
                errors.append(f"missing MCP config: {cfg_path}")
            return
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        servers = cfg.get("mcpServers") or {}
        found_legacy = [k for k in LEGACY_MCP_SERVERS if k in servers]
        if found_legacy:
            legacy_mcp_present[str(cfg_path)] = found_legacy
            if require_no_legacy:
                errors.append(f"legacy MCP server entries still present in {cfg_path}: {found_legacy}")
        entry = servers.get("holmes-plugin")
        if not isinstance(entry, dict):
            errors.append(f"holmes-plugin missing from mcpServers in {cfg_path}")
            return
        cmd = str(entry.get("command") or "python3")
        entry_args = [str(a) for a in (entry.get("args") or [])]
        configured_script = os.path.realpath(entry_args[-1]) if entry_args else ""
        if configured_script != expected_server_script:
            errors.append(
                f"SINGLE_TREE_DRIFT ({cfg_path}): MCP config points to {configured_script!r}, "
                f"expected {expected_server_script!r}"
            )
            return
        mcp_configs_verified.append(str(cfg_path))
        if handshake_target is None:
            handshake_target = (cmd, entry_args)

    if host == "claude-code":
        _check_json_mcp(paths["primary_mcp_config_path"], required=True)
        if paths["secondary_mcp_config_path"].is_file():
            _check_json_mcp(paths["secondary_mcp_config_path"], required=True)
        _check_json_mcp(mcp_config_path, required=True)
    elif host == "grok":
        toml_path = paths["toml_config_path"]
        if not toml_path.is_file():
            errors.append(f"missing Grok CLI config.toml: {toml_path}")
        else:
            raw_toml = toml_path.read_text(encoding="utf-8")
            try:
                _validate_toml_if_supported(raw_toml, str(toml_path))
            except Exception as exc:
                errors.append(str(exc))
            _, found_toml_legacy = remove_grok_toml_mcp_servers(raw_toml, LEGACY_MCP_SERVERS)
            if found_toml_legacy:
                legacy_mcp_present[str(toml_path)] = found_toml_legacy
                if require_no_legacy:
                    errors.append(
                        f"legacy MCP server sections still present in {toml_path}: {found_toml_legacy}"
                    )
            toml_entry = parse_grok_toml_mcp_server(toml_path, "holmes-plugin")
            if not isinstance(toml_entry, dict):
                errors.append(f"[mcp_servers.holmes-plugin] missing from {toml_path}")
            else:
                cmd = str(toml_entry.get("command") or "python3")
                entry_args = [str(a) for a in (toml_entry.get("args") or [])]
                configured_script = os.path.realpath(entry_args[-1]) if entry_args else ""
                if configured_script != expected_server_script:
                    errors.append(
                        f"SINGLE_TREE_DRIFT ({toml_path}): MCP config points to {configured_script!r}, "
                        f"expected {expected_server_script!r}"
                    )
                else:
                    mcp_configs_verified.append(str(toml_path))
                    handshake_target = (cmd, entry_args)
        _check_json_mcp(mcp_config_path, required=True)
    else:
        _check_json_mcp(mcp_config_path, required=True)

    checks["mcp_configs_verified"] = mcp_configs_verified
    if legacy_mcp_present:
        checks["legacy_mcp_present"] = legacy_mcp_present

    if handshake_target is not None and not any("SINGLE_TREE_DRIFT" in e for e in errors):
        try:
            cmd, entry_args = handshake_target
            hs = _live_mcp_handshake(cmd, entry_args)
            sinfo = hs["server_info"]
            tools = hs["tools"]
            live_root = os.path.realpath(str(sinfo.get("install_root") or ""))
            if live_root != os.path.realpath(str(install_root)):
                errors.append(
                    f"SINGLE_TREE_DRIFT: live MCP serverInfo.install_root={live_root!r} "
                    f"!= {os.path.realpath(str(install_root))!r}"
                )
            if sinfo.get("version") != PLUGIN_VERSION:
                errors.append(
                    f"VERSION_LOCK_MISMATCH: live version={sinfo.get('version')!r} != {PLUGIN_VERSION!r}"
                )
            schema_bytes = len(
                json.dumps(tools, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            checks["mcp_tool_count"] = len(tools)
            checks["mcp_schema_bytes"] = schema_bytes
            if len(tools) != 6:
                errors.append(f"expected 6 MCP facade tools, got {len(tools)}")
            if schema_bytes >= 4096:
                errors.append(f"MCP tool schema exceeded 4096 bytes ({schema_bytes})")
        except Exception as exc:
            errors.append(f"live MCP handshake failed: {exc}")

    # 4. Claude Code extra plugin artifacts check
    if host == "claude-code":
        for rel in (
            ".claude-plugin/plugin.json",
            ".mcp.json",
            "agents/holmes-worker.md",
            "agents/holmes-blind-judge.md",
            "hooks/hooks.json",
            "hooks/session_anchor_hook.py",
            "hooks/pre_tool_gate_hook.py",
        ):
            if not (install_root / rel).is_file():
                errors.append(f"missing Claude Code artifact: {rel}")

    return {
        "host": host,
        "ok": len(errors) == 0,
        "install_root": str(install_root),
        "checks": checks,
        "errors": errors,
    }


def export_dist(out_dir: Path) -> Dict[str, Any]:
    """Package a reproducible clean release `.tar.gz` + `.sha256`."""
    dest_dir = Path(out_dir).expanduser().resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive_name = f"holmes-plugin-{PLUGIN_VERSION}.tar.gz"
    archive_path = dest_dir / archive_name

    include_items = ("SKILL.md", "LICENSE", "README.md", "core", "lenses", "adapters", "scripts")

    def _filter(ti: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
        parts = Path(ti.name).parts
        if any(p in {"__pycache__", ".git", ".DS_Store"} or p.endswith(".pyc") for p in parts):
            return None
        return ti

    with tarfile.open(archive_path, "w:gz") as tar:
        for item in include_items:
            src = REPO_ROOT / item
            if src.exists():
                tar.add(src, arcname=f"holmes-plugin/{item}", filter=_filter)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sha_path = dest_dir / f"{archive_name}.sha256"
    sha_path.write_text(f"{digest}  {archive_name}\n", encoding="utf-8")
    return {
        "ok": True,
        "archive_path": str(archive_path),
        "sha256_path": str(sha_path),
        "sha256": digest,
        "size_bytes": archive_path.stat().st_size,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="install_host.py",
        description="Install, verify, and package holmes-plugin for Claude Code, Grok CLI, and ZCode.",
    )
    parser.add_argument(
        "--hosts",
        default="all",
        help="Comma-separated hosts: claude-code,grok,zcode or 'all' (default: all).",
    )
    parser.add_argument(
        "--home-dir",
        default=str(Path.home()),
        help="Target user home directory (defaults to current $HOME; override for isolated installs).",
    )
    parser.add_argument(
        "--python-bin",
        default=sys.executable or "python3",
        help="Python 3.10+ interpreter path written into MCP configs and hooks.",
    )
    parser.add_argument(
        "--uninstall-legacy",
        action="store_true",
        help="Backup and remove legacy holmes-pentest / holmes-runtime artifacts before installing.",
    )
    parser.add_argument("--verify", action="store_true", help="Run post-install single-tree self-check.")
    parser.add_argument("--verify-only", action="store_true", help="Only verify existing installation.")
    parser.add_argument("--dry-run", action="store_true", help="Preview installation plan without writing.")
    parser.add_argument("--export-dist", default=None, help="Export release tarball + sha256 into directory.")
    args = parser.parse_args(argv)

    if args.export_dist:
        res = export_dist(Path(args.export_dist))
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    raw_hosts = args.hosts.strip().lower()
    hosts = list(P0_HOSTS) if raw_hosts == "all" else [h.strip() for h in raw_hosts.split(",") if h.strip()]
    home_dir = Path(args.home_dir).expanduser().resolve()

    report: Dict[str, Any] = {
        "ok": True,
        "plugin_version": PLUGIN_VERSION,
        "home_dir": str(home_dir),
        "hosts": {},
    }

    for host in hosts:
        host_entry: Dict[str, Any] = {}
        if args.uninstall_legacy and not args.verify_only:
            host_entry["uninstall_legacy"] = uninstall_legacy_for_host(
                host, home_dir, dry_run=args.dry_run
            )
        if not args.verify_only:
            host_entry["install"] = install_for_host(
                host, home_dir, python_bin=args.python_bin, dry_run=args.dry_run
            )
        if (args.verify or args.verify_only) and not args.dry_run:
            vres = verify_host(host, home_dir, require_no_legacy=args.uninstall_legacy)
            host_entry["verify"] = vres
            if not vres["ok"]:
                report["ok"] = False
        report["hosts"][host] = host_entry

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
