#!/usr/bin/env python3
"""Claude Code SessionStart / PreCompact hook: emit compact AnchorView (`<= 350 tokens`).

Resolves the active Case directory from `HOLMES_CASE_DIR` or `./.holmes_active_case`.
Exits 0 silently when no active Holmes Case is bound to this workspace.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

_INSTALL_ROOT = Path(__file__).resolve().parents[1]
if str(_INSTALL_ROOT) not in sys.path:
    sys.path.insert(0, str(_INSTALL_ROOT))

from core.mcp_server import dispatch_tool


def _resolve_active_case_dir() -> Path | None:
    env_dir = os.environ.get("HOLMES_CASE_DIR", "").strip()
    if env_dir:
        p = Path(env_dir).expanduser().resolve()
        if p.is_dir():
            return p
    pointer = Path.cwd() / ".holmes_active_case"
    if pointer.is_file():
        raw = pointer.read_text(encoding="utf-8").strip()
        if raw:
            p = Path(raw).expanduser().resolve()
            if p.is_dir():
                return p
    return None


def main() -> int:
    case_dir = _resolve_active_case_dir()
    if case_dir is None:
        return 0
    try:
        res = dispatch_tool("holmes_case", {"action": "anchor", "case_dir": str(case_dir)})
    except Exception as exc:
        print(json.dumps({"holmes_anchor_error": str(exc)}, ensure_ascii=False))
        return 0

    anchor = res.get("anchor") or {}
    compact = {
        "holmes_anchor": anchor,
        "top_frontier": (res.get("top_frontier") or [])[:3],
        "backward_subgoals_hint": res.get("backward_subgoals_hint") or "",
        "install_root": res.get("install_root"),
        "plugin_version": res.get("plugin_version"),
    }
    print(json.dumps(compact, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
