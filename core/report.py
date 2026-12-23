"""One-fix root-cause deduplication, CompletionAudit, and redacted MD / JSON / SARIF 2.1.0 export."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from .harness.holmes_harness import get_vault_secret_values
from .models import (
    ActorRole,
    CoverageEvidenceLevel,
    Finding,
    FindingStatus,
    HypothesisStatus,
    IntentStatus,
    LedgerFormat,
    SeverityCandidate,
    redact_sensitive_text,
)
from .projections import render_deferred_directions_section
from .state_fold import CaseState

_STATUS_RANK = {
    FindingStatus.SIGNED.value: 3,
    FindingStatus.VERIFIED.value: 2,
    FindingStatus.CANDIDATE.value: 1,
    FindingStatus.REJECTED.value: 0,
}
_SEVERITY_RANK = {
    SeverityCandidate.CRITICAL.value: 5,
    SeverityCandidate.HIGH.value: 4,
    SeverityCandidate.MEDIUM.value: 3,
    SeverityCandidate.LOW.value: 2,
    SeverityCandidate.INFO.value: 1,
}
_SARIF_LEVEL = {
    SeverityCandidate.CRITICAL.value: "error",
    SeverityCandidate.HIGH.value: "error",
    SeverityCandidate.MEDIUM.value: "warning",
    SeverityCandidate.LOW.value: "note",
    SeverityCandidate.INFO.value: "note",
}


def compute_default_root_cause_key(finding: Finding) -> str:
    """Compute canonical one-fix `root_cause_key` (`origin://`, `repo://`, or `asset://`)."""
    if finding.root_cause_key and finding.root_cause_key.strip():
        return finding.root_cause_key.strip()

    tgt = (finding.target or "").strip()
    mech_tag = (finding.cwe or finding.finding_class or "web_api").strip().lower()

    if tgt.startswith(("http://", "https://")):
        p = urlparse(tgt)
        host = (p.hostname or "unknown").lower()
        segs = [s for s in (p.path or "/").split("/") if s and not s.isdigit() and s != "{id}"]
        prefix = "/".join(segs[:2]) if segs else "root"
        return f"origin://{host}/{prefix}:{mech_tag}"
    if tgt.startswith("repo:") or "/" in tgt:
        clean = re.sub(r"^repo:", "", tgt).strip("/")
        parent = clean.rsplit("/", 1)[0] if "/" in clean else clean
        return f"repo://{parent or 'root'}:{mech_tag}"
    return f"asset://{tgt.lower()}:{mech_tag}"


def curate_and_merge_findings(
    store: Any,
    *,
    actor_id: str = "curator",
) -> Dict[str, Any]:
    """Deterministic `<20ms` one-fix root-cause grouping & deduplication across Findings."""
    state = store.load_state()
    groups: Dict[str, List[Finding]] = {}
    for fid in sorted(state.findings):
        f = state.findings[fid]
        if f.status == FindingStatus.REJECTED.value or f.merged_into:
            continue
        rck = compute_default_root_cause_key(f)
        groups.setdefault(rck, []).append(f)

    merges: List[Dict[str, Any]] = []
    for rck, members in sorted(groups.items()):
        members.sort(
            key=lambda x: (
                -_STATUS_RANK.get(x.status, 0),
                -_SEVERITY_RANK.get(x.severity_candidate, 0),
                x.id,
            )
        )
        primary = members[0]
        siblings = members[1:]

        if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
            sibling_arts = sorted({h for s in siblings for h in s.artifact_hashes})
            if primary.root_cause_key != rck or sibling_arts:
                patch: Dict[str, Any] = {
                    "finding_id": primary.id,
                    "root_cause_key": rck,
                }
                if sibling_arts:
                    patch["add_artifact_hashes"] = sibling_arts
                store.v4.append_event(
                    {"type": "finding_curated", "patch": patch},
                    actor=ActorRole.CURATOR.value,
                    actor_id=actor_id,
                )
            for sib in siblings:
                store.v4.append_event(
                    {
                        "type": "finding_curated",
                        "patch": {
                            "finding_id": sib.id,
                            "root_cause_key": rck,
                            "merged_into": primary.id,
                        },
                    },
                    actor=ActorRole.CURATOR.value,
                    actor_id=actor_id,
                )
                merges.append(
                    {"merged_finding_id": sib.id, "primary_finding_id": primary.id, "root_cause_key": rck}
                )
        else:
            assert store.v3 is not None
            for sib in siblings:
                store.v3.add_lead(
                    f"[CURATE_MERGE] {sib.id} -> {primary.id} (root_cause_key={rck})",
                    source=actor_id,
                )
                merges.append(
                    {"merged_finding_id": sib.id, "primary_finding_id": primary.id, "root_cause_key": rck}
                )

    new_state = store.load_state()
    return {
        "ok": True,
        "root_cause_groups": len(groups),
        "merged_count": len(merges),
        "merges": merges,
        "revision": new_state.revision,
    }


def run_completion_audit(state: CaseState) -> Dict[str, Any]:
    """Honest completion audit decoupling empty queue from proven security."""
    blockers: List[str] = []

    open_deep_hyps = [
        h.id
        for h in sorted(state.hypotheses.values(), key=lambda x: x.id)
        if h.deep_required
        and h.status
        not in {
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.REFUTED.value,
            HypothesisStatus.DEAD_END.value,
        }
    ]
    if open_deep_hyps:
        blockers.append(f"unclosed deep_required hypotheses: {', '.join(open_deep_hyps)}")

    unverified_candidates = [
        f.id
        for f in sorted(state.findings.values(), key=lambda x: x.id)
        if f.status == FindingStatus.CANDIDATE.value and not f.merged_into
    ]
    if unverified_candidates:
        blockers.append(f"unverified candidate findings: {', '.join(unverified_candidates)}")

    inconclusive_cells: List[str] = []
    for key, rc in sorted(state.risk_coverage.items()):
        sk = str(rc.get("surface_key") or "")
        ra = str(rc.get("risk_area") or "")
        if sk and ra:
            lvl = state.evaluate_surface_coverage_level(sk, ra)
            if lvl == CoverageEvidenceLevel.INCONCLUSIVE:
                inconclusive_cells.append(key)
    if inconclusive_cells:
        blockers.append(f"inconclusive coverage surfaces ({len(inconclusive_cells)}): {', '.join(inconclusive_cells[:5])}")

    parked_intents = [
        it.id
        for it in sorted(state.intents.values(), key=lambda x: x.id)
        if it.status == IntentStatus.PARKED.value
    ]
    if parked_intents:
        blockers.append(f"parked intents awaiting unlock ({len(parked_intents)}): {', '.join(parked_intents[:5])}")

    status = "completed" if not blockers else "needs_operator_review"
    return {
        "status": status,
        "open_deep_required_hypotheses": open_deep_hyps,
        "unverified_candidate_findings": unverified_candidates,
        "inconclusive_coverage_cells": inconclusive_cells,
        "parked_intents": parked_intents,
        "blockers": blockers,
    }


def _select_report_findings(state: CaseState, include_candidates: bool) -> List[Finding]:
    allowed = {FindingStatus.VERIFIED.value, FindingStatus.SIGNED.value}
    if include_candidates:
        allowed.add(FindingStatus.CANDIDATE.value)
    items = [
        f
        for f in state.findings.values()
        if f.status in allowed and not f.merged_into
    ]
    items.sort(
        key=lambda x: (
            -_SEVERITY_RANK.get(x.severity_candidate, 0),
            -_STATUS_RANK.get(x.status, 0),
            x.id,
        )
    )
    return items


def export_report(
    store: Any,
    *,
    fmt: str = "md",
    include_candidates: bool = False,
    redact: bool = True,
) -> str:
    """Export redacted report in Markdown (`md`), `json`, or `sarif` (SARIF 2.1.0)."""
    state = store.load_state()
    vault_secrets = get_vault_secret_values(store.case_dir) if redact else []

    def _scrub(text: str) -> str:
        return redact_sensitive_text(text, vault_secrets) if redact else text

    findings = _select_report_findings(state, include_candidates=include_candidates)
    audit = run_completion_audit(state)
    deferred_md = _scrub(render_deferred_directions_section(state))
    norm_fmt = (fmt or "md").strip().lower()

    if norm_fmt == "json":
        payload = {
            "case_id": state.case_id,
            "ledger_format": state.ledger_format.value,
            "objective": _scrub(state.objective),
            "revision": state.revision,
            "head_hash": state.head_hash,
            "redacted": bool(redact),
            "completion_audit": audit,
            "findings": [
                {
                    "id": f.id,
                    "title": _scrub(f.title),
                    "class": f.finding_class,
                    "severity": f.severity_candidate,
                    "status": f.status,
                    "target": _scrub(f.target),
                    "cwe": f.cwe,
                    "root_cause_key": compute_default_root_cause_key(f),
                    "canonical_claim_hash": f.canonical_claim_hash(),
                    "summary": _scrub(f.summary),
                    "impact": _scrub(f.impact),
                    "remediation": _scrub(f.remediation or ""),
                    "artifact_hashes": list(f.artifact_hashes),
                }
                for f in findings
            ],
            "risk_coverage_count": len(state.risk_coverage),
            "deferred_directions_markdown": deferred_md,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    if norm_fmt == "sarif":
        rules: List[Dict[str, Any]] = []
        seen_rules: set[str] = set()
        results: List[Dict[str, Any]] = []
        for f in findings:
            rule_id = f.cwe or f.finding_class
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                rules.append(
                    {
                        "id": rule_id,
                        "name": f.finding_class,
                        "shortDescription": {"text": _scrub(f.title)},
                    }
                )
            uri = _scrub(f.target)
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
            if str(f.verification.get("kind", "")).lower() == "static_code_proof":
                loc["physicalLocation"]["artifactLocation"]["uri"] = str(
                    f.verification.get("file_path") or uri
                )
                loc["physicalLocation"]["region"] = {
                    "startLine": int(f.verification.get("start_line", 1)),
                    "endLine": int(f.verification.get("end_line", 1)),
                }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _SARIF_LEVEL.get(f.severity_candidate, "warning"),
                    "message": {"text": _scrub(f"{f.title} — {f.summary}")},
                    "locations": [loc],
                    "partialFingerprints": {
                        "canonicalClaimHash": f.canonical_claim_hash(),
                        "rootCauseKey": compute_default_root_cause_key(f),
                    },
                    "properties": {
                        "finding_id": f.id,
                        "status": f.status,
                        "severity": f.severity_candidate,
                        "artifact_hashes": list(f.artifact_hashes),
                    },
                }
            )
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "holmes-plugin",
                            "version": "0.3.0",
                            "informationUri": "https://github.com/d3sh1n/holmes-plugin",
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "properties": {
                        "case_id": state.case_id,
                        "revision": state.revision,
                        "completion_audit": audit,
                    },
                }
            ],
        }
        return json.dumps(sarif, ensure_ascii=False, indent=2)

    # Default: Markdown report (with mandatory `### 被搁置方向`)
    lines: List[str] = [
        f"# Holmes Security Assessment Report — {state.case_id}",
        "",
        f"- **Ledger Format**: `{state.ledger_format.value}` (rev `{state.revision}`, head `{state.head_hash[:16]}`)",
        f"- **Objective**: {_scrub(state.objective)}",
        f"- **Completion Audit**: `{audit['status']}`",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("- No verified findings in this report scope.")
    else:
        lines.append("| ID | Severity | Status | Class | Target | Root Cause Key |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in findings:
            lines.append(
                f"| `{f.id}` | **{f.severity_candidate.upper()}** | `{f.status}` | `{f.finding_class}` "
                f"| `{_scrub(f.target)}` | `{compute_default_root_cause_key(f)}` |"
            )
        lines.append("")
        for f in findings:
            lines.extend(
                [
                    f"### {f.id}: {_scrub(f.title)}",
                    f"- **Target**: `{_scrub(f.target)}`",
                    f"- **Severity / Status**: `{f.severity_candidate}` / `{f.status}`",
                    f"- **Canonical Claim Hash**: `{f.canonical_claim_hash()}`",
                    f"- **Summary**: {_scrub(f.summary)}",
                    f"- **Impact**: {_scrub(f.impact)}",
                ]
            )
            if f.remediation:
                lines.append(f"- **Remediation**: {_scrub(f.remediation)}")
            lines.append(f"- **Artifacts**: {', '.join(f'`{h[:16]}`' for h in f.artifact_hashes)}")
            lines.append("")

    lines.extend(["## Completion Audit", ""])
    if audit["blockers"]:
        for b in audit["blockers"]:
            lines.append(f"- {b}")
    else:
        lines.append("- All deep hypotheses closed, no unverified candidates, and no inconclusive surfaces.")
    lines.extend(["", deferred_md, ""])
    return "\n".join(lines)
