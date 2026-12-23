# Secondary Host Adapters (Tier-2 — Reuse Same `core/` Kernel)

All secondary hosts reuse the exact same pure-stdlib `core/` micro-kernel, `SKILL.md`, and `lenses/` without rewriting a single line of logic:

| Host | Skill / Plugin Tree | Global Continuity Rule | MCP / CLI Binding |
| :--- | :--- | :--- | :--- |
| **Codex** | `~/.codex/skills/holmes-plugin/` | `~/.codex/AGENTS.md` (append the `HOLMES-PLUGIN-BOOTSTRAP` fenced block from `adapters/zcode/zcode-agents-block.md.template`, adjusting `{{INSTALL_ROOT}}`) | `python3 -B ~/.codex/skills/holmes-plugin/core/mcp_server.py` |
| **Antigravity / Gemini CLI** | `~/.gemini/config/skills/holmes-plugin/` | `~/.gemini/config/rules/holmes-plugin-continuity.md` (render from `adapters/grok/continuity.md.template`, adjusting `{{INSTALL_ROOT}}`) | `python3 -B ~/.gemini/config/skills/holmes-plugin/core/mcp_server.py` |
| **Generic / Bash-Only Agent** | Any directory `<install_root>` | Load `<install_root>/SKILL.md` in system/project instructions | `python3 -B <install_root>/core/cli.py <tool> <action> --case-dir <dir> --json '{...}'` |
