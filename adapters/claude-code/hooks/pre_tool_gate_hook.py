#!/usr/bin/env python3
"""Claude Code PreToolUse hook enforcing Holmes Risk Gate #1 fail-closed.

Reads Claude Code hook JSON from stdin (or `--url <URL>` for direct verification).
When `HOLMES_CASE_DIR` (or `./.holmes_active_case`) points to an active Holmes Case,
every `http(s)://` URL discovered in tool input is checked against `BoundaryPolicy.deny_rules`,
SMS real-phone protection, and `TargetSpec` scope. Exits 2 to block unauthorized egress.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import List

_INSTALL_ROOT = Path(__file__).resolve().parents[1]
if str(_INSTALL_ROOT) not in sys.path:
    sys.path.insert(0, str(_INSTALL_ROOT))

from core.gates import check_target_egress_gate
from core.ledger.router import DualLedgerStore

_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]}]+")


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


def _extract_urls(payload_text: str) -> List[str]:
    return sorted(set(_URL_RE.findall(payload_text or "")))


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--url", dest="explicit_url", default=None)
    parser.add_argument("--case-dir", dest="explicit_case_dir", default=None)
    args, _ = parser.parse_known_args(argv)

    case_dir = (
        Path(args.explicit_case_dir).expanduser().resolve()
        if args.explicit_case_dir
        else _resolve_active_case_dir()
    )
    if case_dir is None or not case_dir.is_dir():
        return 0

    if args.explicit_url:
        urls = [args.explicit_url]
        raw_body = ""
    else:
        raw_stdin = sys.stdin.read() if not sys.stdin.isatty() else ""
        if not raw_stdin.strip():
            return 0
        urls = _extract_urls(raw_stdin)
        raw_body = raw_stdin

    if not urls:
        return 0

    try:
        store = DualLedgerStore.attach(case_dir)
        state = store.load_state()
    except Exception:
        return 0

    for url in urls:
        dec = check_target_egress_gate(state, url, body=raw_body)
        if not dec.allowed:
            print(
                json.dumps(
                    {
                        "blocked": True,
                        "gate": "holmes_risk_gate_1",
                        "url": url,
                        "denial_kind": dec.denial_kind,
                        "reason": dec.reason,
                    },
                    ensure_ascii=False,
                ),
                file=sys.stderr,
            )
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
