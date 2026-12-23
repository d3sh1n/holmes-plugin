"""1:1 isomorphic CLI entrypoint mirroring `core/mcp_server.py`'s 6 Holmes facade tools.

Usage:
    python3 -B core/cli.py --list-tools
    python3 -B core/cli.py --version
    python3 -B core/cli.py <tool> <action> --case-dir <dir> [--known-revision N] [--json '{...}']
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from core.mcp_server import INSTALL_ROOT, PLUGIN_VERSION, TOOLS_SCHEMA, dispatch_tool


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="holmes-plugin",
        description="Holmes-Plugin 6-facade deterministic CLI (1:1 isomorphic with stdio MCP server).",
    )
    parser.add_argument("--list-tools", action="store_true", help="Print the 6 facade tool schemas and exit.")
    parser.add_argument("--version", action="store_true", help="Print plugin version & install_root and exit.")
    parser.add_argument("tool", nargs="?", help="Facade tool name (holmes_case, holmes_plan, ...).")
    parser.add_argument("action", nargs="?", help="Action for the chosen facade tool.")
    parser.add_argument("--case-dir", dest="case_dir", help="Path to Holmes V3 or V4 Case directory.")
    parser.add_argument("--known-revision", dest="known_revision", type=int, default=None)
    parser.add_argument("--json", dest="json_payload", default="{}", help="JSON object payload.")
    args = parser.parse_args(argv)

    if args.version:
        print(json.dumps({"plugin_version": PLUGIN_VERSION, "install_root": INSTALL_ROOT}, ensure_ascii=False))
        return 0
    if args.list_tools:
        schema_bytes = len(json.dumps(TOOLS_SCHEMA, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        print(
            json.dumps(
                {"plugin_version": PLUGIN_VERSION, "schema_bytes": schema_bytes, "tools": TOOLS_SCHEMA},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if not args.tool or not args.action:
        parser.error("both <tool> and <action> are required unless --list-tools or --version is set")

    try:
        payload: Dict[str, Any] = json.loads(args.json_payload or "{}")
        if not isinstance(payload, dict):
            raise ValueError("--json must decode to a JSON object")
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"invalid --json argument: {exc}"}, ensure_ascii=False))
        return 2

    call_args: Dict[str, Any] = {
        "action": args.action,
        "case_dir": args.case_dir or payload.get("case_dir", ""),
        "payload": payload,
    }
    if args.known_revision is not None:
        call_args["known_revision"] = args.known_revision

    try:
        result = dispatch_tool(args.tool, call_args)
    except Exception as exc:
        print(
            json.dumps(
                {"ok": False, "error": str(exc), "error_type": type(exc).__name__},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
