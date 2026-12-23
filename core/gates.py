"""Holmes deterministic Risk Gate #1 and Truth Gate #3 (settlement & lease-fenced CAS).

Pure Python 3.10+ stdlib enforcement of:
- Risk Gate #1:
  - 4-pass iterative `canonical_path_variants` (`%XX`, `%uXXXX`, `%00` stripping, `\\` -> `/`,
    matrix `;params`, dot-segment resolution)
  - `check_target_egress_gate`: `DenyRule` strictly before `Scope`, real phone SMS block vs
    `10000000000` synthetic test allow, `web_origin` / `domain_wildcard` (+ `exclude_hosts`) /
    `host_port` / `cidr` / `repo_path` scope enforcement, destructive-op & approval rules
  - `check_clean_room_intel_query`: blocks target domains/hosts/IPs, program/org names, and
    inline credentials/tokens from leaking into external intelligence queries
- Truth Gate #3:
  - 0-Token `try_mechanical_presettlement` (`Broken`, `Opaque(missing_owner_control)`, `Opaque(waf_or_rate_limit)`)
  - `audit_narrowed_verdict`: requires `on_wire` non-outer-gate guard artifact + paired physical-anchor
    Owner `2xx BusinessSuccess` baseline + non-auth header & JSON body-key request symmetry;
    automatically downgrades ownerless `403/422` to `Opaque(missing_owner_control)` + `Inconclusive` + open `Gap`
    and CSRF/signature-asymmetric denials to `Opaque(csrf_or_signature)`
  - Lease-fenced atomic `commit_attempt_settlement_cas` (zero partial writes on zombie takeover;
    supports both V4 `attempt_settlement_committed` and V3 locked transactions; `open_seams` child intent spawn)
  - `recover_orphaned_attempts`: crash/expiry recovery for stale worker leases.
"""

from __future__ import annotations

import copy
import fnmatch
import ipaddress
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from .models import (
    ActorRole,
    AnomalyLead,
    Attempt,
    AttemptOutcome,
    AttemptSettlementCommit,
    AttemptStatus,
    CognitionNote,
    DeadEnd,
    DeferredDirection,
    DenialKind,
    EndpointSignal,
    EvidenceLink,
    Finding,
    FindingStatus,
    Gap,
    GapStatus,
    Intent,
    IntentKind,
    IntentStatus,
    KernelError,
    LedgerFormat,
    OpaqueBlockerKind,
    RevisionConflictError,
    RiskCoverageEntry,
    RiskCoverageOutcome,
    VerificationAssurance,
    VerificationOutcome,
    VerificationReceipt,
    ensure,
    normalize_origin_str,
    origin_authorized_by_case_targets,
    redact_sensitive_text,
    unix_millis,
)
from .state_fold import CaseState

MAX_SEAM_DEPTH = 3
SYNTHETIC_TEST_PHONES: Set[str] = {
    "10000000000",
    "10000000001",
    "00000000000",
}

_PERCENT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
_SMS_PATH_HINTS = (
    "/sms",
    "send-sms",
    "send_sms",
    "sendsms",
    "/otp",
    "send-otp",
    "send_otp",
    "sendotp",
    "verify-phone",
    "verify_phone",
    "phone/code",
    "mobile/code",
    "verification-code",
)
_PHONE_FIELD_KEYS = {
    "phone",
    "mobile",
    "mobile_no",
    "mobile_number",
    "phone_number",
    "phonenumber",
    "msisdn",
    "tel",
    "telephone",
    "cell",
    "cellphone",
    "recipient_phone",
}
_PHONE_VALUE_RE = re.compile(r"(?:\+?\d[\d\s-]{8,16}\d)")

_INLINE_SECRET_PATTERNS = (
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"),  # JWT
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)\b(?:authorization|cookie|x-api-key|x-auth-token)\s*[:=]"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?i)\b(?:password|passwd|secret|api_key|apikey|access_token|session_id)\s*=\s*\S{4,}"),
)

_AUTH_OR_TRANSPORT_HEADERS: Set[str] = {
    "authorization",
    "cookie",
    "x-auth-token",
    "x-api-key",
    "x-access-token",
    "x-session-id",
    "x-session-token",
    "host",
    "content-length",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "connection",
    "cache-control",
    "pragma",
}

_CSRF_OR_SIGNER_HINTS = ("csrf", "xsrf", "sign", "signature", "hmac", "nonce", "digest", "timestamp")


class LeaseFenceError(KernelError):
    """Raised when a zombie worker attempts to settle an intent whose lease was superseded."""


# ---------------------------------------------------------------------------
# Risk Gate #1: Canonical Path Variants, Egress Gate & Clean-Room Intel Gate
# ---------------------------------------------------------------------------

@dataclass
class GateDecision:
    allowed: bool
    denial_kind: Optional[str] = None
    reason: str = ""
    matched_rule_id: Optional[str] = None
    canonical_variants: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "denial_kind": self.denial_kind,
            "reason": self.reason,
            "matched_rule_id": self.matched_rule_id,
            "canonical_variants": list(self.canonical_variants),
        }


def _decode_percent_u(s: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        codepoint = int(match.group(1), 16)
        if codepoint == 0:
            return ""
        return chr(codepoint)

    return _PERCENT_U_RE.sub(_repl, s)


def _normalize_single_path(path: str) -> str:
    s = path.replace("\x00", "").replace("\\", "/")
    if not s.startswith("/"):
        s = "/" + s
    # Strip matrix parameters (`;foo=bar`) on each path segment
    segments = [seg.split(";", 1)[0] for seg in s.split("/")]
    rebuilt = "/" + "/".join(segments)
    rebuilt = re.sub(r"/{2,}", "/", rebuilt)
    norm = posixpath.normpath(rebuilt)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def canonical_path_variants(raw_path: str, max_passes: int = 4) -> List[str]:
    """Produce iterative decoded/normalized path variants (up to 4 passes).

    Defeats double-encoding (`%252e%252e`), IIS `%uXXXX`, null bytes (`%00`),
    backslashes (`\\`), matrix params (`..;`), and dot-segment traversal.
    """
    cur = (raw_path or "/").split("?", 1)[0].split("#", 1)[0]
    variants: List[str] = []
    seen: Set[str] = set()

    def _add(p: str) -> None:
        if p and p not in seen:
            seen.add(p)
            variants.append(p)

    _add(_normalize_single_path(cur))
    for _ in range(max_passes):
        step = re.sub(r"(?i)%00", "", cur)
        step = _decode_percent_u(step)
        step = unquote(step)
        step = step.replace("\x00", "")
        norm = _normalize_single_path(step)
        _add(norm)
        _add(norm.lower())
        if step == cur:
            break
        cur = step
    return variants


def _path_matches_deny_pattern(variant: str, pattern: str) -> bool:
    pat = (pattern or "").strip()
    if not pat:
        return False
    v_lc = variant.lower()
    p_lc = pat.lower()
    if p_lc in {"/*", "*"}:
        return True
    if fnmatch.fnmatch(v_lc, p_lc):
        return True
    # Treat `/admin` as blocking `/admin` and `/admin/...`, and `/admin/*` as blocking `/admin` too
    base = p_lc.rstrip("*").rstrip("/")
    if base and (v_lc == base or v_lc.startswith(base + "/")):
        return True
    return False


def _host_matches_rule(rule_host: Optional[str], actual_host: Optional[str]) -> bool:
    if not rule_host:
        return True
    if not actual_host:
        return False
    rh = rule_host.strip().lower().rstrip(".")
    ah = actual_host.strip().lower().rstrip(".")
    if rh.startswith("*."):
        base = rh[2:]
        return ah == base or ah.endswith("." + base)
    return ah == rh


def _extract_candidate_phones(
    url_or_target: str,
    body: Optional[str],
) -> Tuple[bool, List[str]]:
    """Return `(is_sms_or_phone_context, normalized_digit_strings)`."""
    import json

    parsed = urlparse(url_or_target) if "://" in url_or_target else None
    path_lc = (parsed.path if parsed else url_or_target).lower()
    query_str = parsed.query if parsed else ""
    is_sms_ctx = any(hint in path_lc for hint in _SMS_PATH_HINTS)

    phones: List[str] = []

    def _collect_digits(val: Any) -> None:
        s = str(val or "").strip()
        for m in _PHONE_VALUE_RE.findall(s):
            digits = re.sub(r"\D", "", m)
            if 10 <= len(digits) <= 15:
                phones.append(digits)

    # Check query parameters
    if query_str:
        for k, vals in parse_qs(query_str, keep_blank_values=False).items():
            kl = k.strip().lower()
            if kl in _PHONE_FIELD_KEYS or "sms" in kl or "otp" in kl:
                is_sms_ctx = True
                for v in vals:
                    _collect_digits(v)
            elif is_sms_ctx:
                for v in vals:
                    _collect_digits(v)

    # Check JSON or form/text body
    if body:
        body_s = str(body)
        parsed_json: Any = None
        try:
            parsed_json = json.loads(body_s)
        except Exception:
            parsed_json = None

        if isinstance(parsed_json, dict):
            def _walk(obj: Any) -> None:
                nonlocal is_sms_ctx
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        kl = str(k).strip().lower()
                        if kl in _PHONE_FIELD_KEYS:
                            is_sms_ctx = True
                            _collect_digits(v)
                        else:
                            _walk(v)
                elif isinstance(obj, list):
                    for item in obj:
                        _walk(item)

            _walk(parsed_json)
        else:
            # Form-encoded or raw text
            for k, vals in parse_qs(body_s, keep_blank_values=False).items():
                kl = k.strip().lower()
                if kl in _PHONE_FIELD_KEYS:
                    is_sms_ctx = True
                    for v in vals:
                        _collect_digits(v)
            if is_sms_ctx:
                _collect_digits(body_s)

    return is_sms_ctx, phones


def _is_synthetic_phone(digits: str) -> bool:
    if digits in SYNTHETIC_TEST_PHONES:
        return True
    # Strip common 1-3 digit country codes only if remainder is exact 10000000000
    for cc in ("86", "1", "44", "81", "852"):
        if digits.startswith(cc) and digits[len(cc) :] in SYNTHETIC_TEST_PHONES:
            return True
    return False


def check_target_egress_gate(
    state: CaseState,
    url_or_target: str,
    *,
    method: str = "GET",
    body: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    action_kind: str = "network_read",
) -> GateDecision:
    """Enforce Holmes Risk Gate #1 (`DenyRule` -> SMS block -> `Scope` -> `risk_rules`)."""
    raw = (url_or_target or "").strip()
    if not raw:
        return GateDecision(False, DenialKind.OUT_OF_SCOPE.value, "empty target")

    policy = state.policy or {}
    is_http = raw.startswith(("http://", "https://"))
    parsed = urlparse(raw) if is_http else None
    host = parsed.hostname.lower().rstrip(".") if parsed and parsed.hostname else None
    raw_path = parsed.path if parsed else (raw if raw.startswith("/") else "/")
    variants = canonical_path_variants(raw_path)

    # 1. DenyRule MUST be evaluated BEFORE Scope!
    for rule in policy.get("deny_rules") or []:
        if not rule.get("active", True):
            continue
        if not _host_matches_rule(rule.get("host"), host):
            continue
        pat = str(rule.get("path_pattern") or "")
        for var in variants:
            if _path_matches_deny_pattern(var, pat):
                return GateDecision(
                    allowed=False,
                    denial_kind=DenialKind.POLICY_DENIED.value,
                    reason=(
                        f"blocked by active DenyRule '{rule.get('id', 'deny')}' "
                        f"(pattern={pat!r}, canonical_path={var!r})"
                    ),
                    matched_rule_id=str(rule.get("id") or "deny"),
                    canonical_variants=variants,
                )

    # 2. SMS / Real-Phone Protection Gate (allows synthetic `10000000000`, blocks real numbers)
    is_sms_ctx, phones = _extract_candidate_phones(raw, body)
    if is_sms_ctx and phones:
        for digits in phones:
            if not _is_synthetic_phone(digits):
                return GateDecision(
                    allowed=False,
                    denial_kind=DenialKind.SMS_BLOCKED.value,
                    reason=(
                        f"blocked real phone number ('{digits[:3]}****{digits[-2:]}') "
                        f"on SMS/phone endpoint; only synthetic test phone 10000000000 is allowed"
                    ),
                    canonical_variants=variants,
                )

    # 3. Scope Enforcement across all 5 TargetSpec kinds
    if action_kind == "local_analysis" and not is_http:
        real_target = os.path.realpath(raw)
        repo_specs = [s for s in state.targets.values() if s.get("kind") == "repo_path" and s.get("path")]
        if repo_specs:
            in_repo = False
            for rs in repo_specs:
                repo_root = os.path.realpath(str(rs["path"]))
                if real_target == repo_root or real_target.startswith(repo_root + os.sep):
                    in_repo = True
                    break
            if not in_repo:
                return GateDecision(
                    allowed=False,
                    denial_kind=DenialKind.OUT_OF_SCOPE.value,
                    reason=f"local path '{raw}' is outside authorized repo_path targets",
                    canonical_variants=variants,
                )
    else:
        if state.targets:
            if not origin_authorized_by_case_targets(raw, state.targets):
                return GateDecision(
                    allowed=False,
                    denial_kind=DenialKind.OUT_OF_SCOPE.value,
                    reason=f"target '{raw}' is outside authorized Case targets",
                    canonical_variants=variants,
                )

    # 4. Risk rules (`destructive_op`, `exploit_delivery`, etc.)
    risk_rules = policy.get("risk_rules") or {}
    effective_action = action_kind
    if effective_action == "network_read" and method.strip().upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        effective_action = "network_write"

    rule_mode = str(risk_rules.get(effective_action, "auto")).lower()
    if rule_mode == "deny":
        dk = (
            DenialKind.DESTRUCTIVE_BLOCKED.value
            if effective_action == "destructive_op"
            else DenialKind.POLICY_DENIED.value
        )
        return GateDecision(
            allowed=False,
            denial_kind=dk,
            reason=f"action '{effective_action}' denied by BoundaryPolicy.risk_rules",
            canonical_variants=variants,
        )
    if rule_mode == "approve" and not bool(policy.get("ignore_risk_approvals", False)):
        approved_pats = policy.get("approved_patterns") or []
        if not any(fnmatch.fnmatch(raw, str(ap)) for ap in approved_pats):
            return GateDecision(
                allowed=False,
                denial_kind=DenialKind.APPROVAL_REQUIRED.value,
                reason=f"action '{effective_action}' requires explicit operator approval",
                canonical_variants=variants,
            )

    return GateDecision(allowed=True, reason="allowed", canonical_variants=variants)


def check_clean_room_intel_query(state: CaseState, query_or_url: str) -> GateDecision:
    """Prevent target identifiers, program/org names, or inline credentials leaking to external web intel."""
    text = (query_or_url or "").strip()
    if not text:
        return GateDecision(True, reason="empty query")
    text_lc = text.lower()

    # 1. Inline secrets / credentials / tokens
    for pat in _INLINE_SECRET_PATTERNS:
        if pat.search(text):
            return GateDecision(
                allowed=False,
                denial_kind=DenialKind.CLEAN_ROOM_LEAK.value,
                reason="clean-room intel gate blocked inline credential/token/cookie in query",
            )

    # 2. Target hosts, base domains, IPs, organization names, and program names
    forbidden_terms: Set[str] = set()
    for spec in state.targets.values():
        kind = str(spec.get("kind", "")).lower()
        if kind == "web_origin" and spec.get("origin"):
            p = urlparse(str(spec["origin"]))
            if p.hostname:
                h = p.hostname.lower().rstrip(".")
                forbidden_terms.add(h)
                parts = h.split(".")
                if len(parts) >= 2 and parts[-1] not in {"localhost"}:
                    forbidden_terms.add(".".join(parts[-2:]))
        elif kind == "domain_wildcard" and spec.get("pattern"):
            base = str(spec["pattern"]).strip().lower().lstrip("*.")
            if base:
                forbidden_terms.add(base)
        elif kind == "host_port" and spec.get("host"):
            forbidden_terms.add(str(spec["host"]).strip().lower().rstrip("."))
        elif kind == "cidr" and spec.get("cidr"):
            cidr_str = str(spec["cidr"]).strip()
            forbidden_terms.add(cidr_str.lower())
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                # Check if any IP inside query falls in the target CIDR
                for ip_match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
                    try:
                        if ipaddress.ip_address(ip_match) in net:
                            return GateDecision(
                                allowed=False,
                                denial_kind=DenialKind.CLEAN_ROOM_LEAK.value,
                                reason=f"clean-room intel gate blocked target CIDR IP '{ip_match}'",
                            )
                    except ValueError:
                        pass
            except ValueError:
                pass
        elif kind == "organization" and spec.get("name"):
            org = str(spec["name"]).strip().lower()
            if len(org) >= 3:
                forbidden_terms.add(org)

    if state.program_name and len(state.program_name.strip()) >= 3:
        forbidden_terms.add(state.program_name.strip().lower())
    if state.program_id and len(state.program_id.strip()) >= 4:
        forbidden_terms.add(state.program_id.strip().lower())

    for term in sorted(forbidden_terms):
        if len(term) < 3:
            continue
        # Word/boundary match for domains/names
        escaped = re.escape(term)
        if re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", text_lc):
            return GateDecision(
                allowed=False,
                denial_kind=DenialKind.CLEAN_ROOM_LEAK.value,
                reason=f"clean-room intel gate blocked Case target/program identifier '{term}'",
            )

    return GateDecision(allowed=True, reason="clean-room intel query allowed")


# ---------------------------------------------------------------------------
# Truth Gate #3: 0-Token Mechanical Pre-Settlement & Narrowed Audit
# ---------------------------------------------------------------------------

@dataclass
class MechanicalPresettlement:
    verdict: Dict[str, Any]
    summary: str
    artifact_hashes: List[str]
    suggested_outcome: str = AttemptOutcome.COMPLETED.value


def try_mechanical_presettlement(
    state: CaseState,
    intent: Intent,
    attempt_id: str,
) -> Optional[MechanicalPresettlement]:
    """Deterministic 0-Token mechanical pre-settlement from on-chain findings & wire receipts."""
    # 1. Findings backed by wire artifacts produced during this attempt
    matching_findings = [
        f
        for f in state.findings.values()
        if f.status != FindingStatus.REJECTED.value
        and (f.attempt_id == attempt_id or (intent.hypothesis_id and f.hypothesis_id == intent.hypothesis_id))
        and f.artifact_hashes
    ]
    if matching_findings:
        fids = sorted(f.id for f in matching_findings)
        hashes = sorted({h for f in matching_findings for h in f.artifact_hashes})
        return MechanicalPresettlement(
            verdict={
                "kind": "broken",
                "finding_ids": fids,
                "evidence_hashes": hashes,
            },
            summary=f"[0-TOKEN WIRE-RECEIPT Broken: {','.join(fids)}] Backed by on-chain findings.",
            artifact_hashes=hashes,
            suggested_outcome=AttemptOutcome.COMPLETED.value,
        )

    # Collect wire observations produced by executions belonging to this attempt
    attempt_obs: List[Dict[str, Any]] = []
    for rec in state.executions.values():
        if rec.attempt_id != attempt_id:
            continue
        if rec.endpoint and rec.endpoint.get("on_wire"):
            art_h = rec.endpoint.get("artifact_hash")
            if art_h and art_h in state.obs_by_artifact:
                attempt_obs.append(state.obs_by_artifact[art_h])
            else:
                attempt_obs.append(dict(rec.endpoint))

    if not attempt_obs:
        return None

    all_hashes = sorted(
        {str(o["artifact_hash"]) for o in attempt_obs if o.get("artifact_hash")}
    )

    # Check if any Owner 2xx BusinessSuccess baseline exists on this attempt or target surface
    has_owner_2xx = any(
        state.is_obs_business_2xx(o, strict_physical=True) for o in attempt_obs
    )
    if not has_owner_2xx and intent.target:
        for (sk, _m), items in state.method_wire_index.items():
            if sk == intent.target and any(
                state.is_obs_business_2xx(o, strict_physical=True) for o in items
            ):
                has_owner_2xx = True
                break

    # 2. Ownerless 403 / 422 -> MUST be Opaque(missing_owner_control), NEVER Narrowed!
    if intent.kind not in {IntentKind.EXPLORE.value, IntentKind.MODULE_MAP.value}:
        only_403_422 = all(o.get("status") in {403, 422} for o in attempt_obs)
        if only_403_422 and not has_owner_2xx and all_hashes:
            return MechanicalPresettlement(
                verdict={
                    "kind": "opaque",
                    "blocker": OpaqueBlockerKind.MISSING_OWNER_CONTROL.value,
                    "raw_hashes": all_hashes,
                    "pivot_plan": (
                        "Acquire or bind a physical-anchor Owner 2xx BusinessSuccess baseline "
                        "before concluding access-control enforcement."
                    ),
                },
                summary=(
                    "[0-TOKEN WIRE-RECEIPT Opaque(missing_owner_control)] All wire probes "
                    "returned 403/422 without a paired Owner 2xx baseline."
                ),
                artifact_hashes=all_hashes,
                suggested_outcome=AttemptOutcome.PARKED.value,
            )

    # 3. Pure outer-gate / WAF / rate-limit block on all wire exchanges
    all_outer_blocked = all(
        (o.get("status") in {429, 502, 503, 504})
        or (o.get("signal") == EndpointSignal.WAF_BLOCK.value)
        for o in attempt_obs
    )
    if all_outer_blocked and all_hashes:
        return MechanicalPresettlement(
            verdict={
                "kind": "opaque",
                "blocker": OpaqueBlockerKind.WAF_OR_RATE_LIMIT.value,
                "raw_hashes": all_hashes,
                "pivot_plan": (
                    f"Throttle or pivot transport after all {len(attempt_obs)} wire exchanges "
                    "hit WAF / rate-limit / gateway errors."
                ),
            },
            summary="[0-TOKEN WIRE-RECEIPT Opaque(waf_or_rate_limit)] Blocked by outer gateway/WAF.",
            artifact_hashes=all_hashes,
            suggested_outcome=AttemptOutcome.PARKED.value,
        )

    return None


@dataclass
class NarrowedAuditResult:
    approved: bool
    final_verdict: Dict[str, Any]
    coverage_outcome: str
    reason: str
    downgraded_blocker: Optional[str] = None
    spawn_gap: Optional[Gap] = None
    open_seams: List[str] = field(default_factory=list)


def audit_narrowed_verdict(
    state: CaseState,
    intent: Intent,
    verdict: Dict[str, Any],
) -> NarrowedAuditResult:
    """Truth Gate #3 audit for `SettlementVerdict::Narrowed`.

    Rejects and downgrades false-negative closures when:
    1. Guard evidence artifacts are missing, off-wire, or outer-gate/WAF/5xx/429 blocks.
    2. Paired physical-anchor Owner `2xx BusinessSuccess` baseline is missing or is a
       Soft-200 `business_denied` response -> downgrades to `Opaque(missing_owner_control)`
       + `needs_follow_up` (`Inconclusive`) + open `Gap`.
    3. Request symmetry fails (non-auth headers like `x-csrf-token`/`x-signature` or
       required JSON body keys sent on Owner `2xx` baseline are absent on guard probe) ->
       downgrades to `Opaque(csrf_or_signature)` (or `unknown_dialect`) + `needs_follow_up`.
    """
    if str(verdict.get("kind", "")).lower() != "narrowed":
        return NarrowedAuditResult(
            approved=True,
            final_verdict=copy.deepcopy(verdict),
            coverage_outcome=RiskCoverageOutcome.NO_ISSUE_OBSERVED.value,
            reason="not a narrowed verdict",
        )

    guard_hashes = sorted(set(verdict.get("guard_evidence_hashes") or []))
    if not guard_hashes:
        downgraded = {
            "kind": "opaque",
            "blocker": OpaqueBlockerKind.MISSING_OWNER_CONTROL.value,
            "raw_hashes": [],
            "pivot_plan": "Provide on-wire guard evidence and Owner 2xx baseline before closing as Narrowed.",
        }
        return NarrowedAuditResult(
            approved=False,
            final_verdict=downgraded,
            coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
            reason="Narrowed rejected: missing guard_evidence_hashes",
            downgraded_blocker=OpaqueBlockerKind.MISSING_OWNER_CONTROL.value,
        )

    guard_obs_list: List[Dict[str, Any]] = []
    for gh in guard_hashes:
        obs = state.obs_by_artifact.get(gh)
        if obs is None or not obs.get("on_wire"):
            downgraded = {
                "kind": "opaque",
                "blocker": OpaqueBlockerKind.UNKNOWN_DIALECT.value,
                "raw_hashes": guard_hashes,
                "pivot_plan": f"Guard artifact '{gh}' is not an on-wire HTTP observation; re-verify on wire.",
            }
            return NarrowedAuditResult(
                approved=False,
                final_verdict=downgraded,
                coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
                reason=f"Narrowed rejected: guard artifact '{gh}' missing on-wire observation",
                downgraded_blocker=OpaqueBlockerKind.UNKNOWN_DIALECT.value,
            )
        if obs.get("status") in {429, 502, 503, 504} or obs.get("signal") in {
            EndpointSignal.WAF_BLOCK.value,
            EndpointSignal.TRANSPORT_ERROR.value,
            EndpointSignal.DENIED.value,
        }:
            downgraded = {
                "kind": "opaque",
                "blocker": OpaqueBlockerKind.WAF_OR_RATE_LIMIT.value,
                "raw_hashes": guard_hashes,
                "pivot_plan": "Outer WAF/rate-limit/gateway fault cannot prove application-level guard enforcement.",
            }
            return NarrowedAuditResult(
                approved=False,
                final_verdict=downgraded,
                coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
                reason=f"Narrowed rejected: guard artifact '{gh}' hit outer gate/WAF ({obs.get('status')}/{obs.get('signal')})",
                downgraded_blocker=OpaqueBlockerKind.WAF_OR_RATE_LIMIT.value,
            )
        guard_obs_list.append(obs)

    # 2. Paired physical-anchor Owner 2xx BusinessSuccess control check
    owner_h = verdict.get("owner_control_artifact_hash")
    owner_obs = state.obs_by_artifact.get(str(owner_h)) if owner_h else None
    if owner_obs is None or not state.is_obs_business_2xx(owner_obs, strict_physical=True):
        reason = (
            "Narrowed rejected: missing paired physical-anchor Owner 2xx BusinessSuccess baseline"
            if owner_obs is None
            else (
                f"Narrowed rejected: owner_control_artifact '{owner_h}' is NOT a physical-anchor "
                f"2xx BusinessSuccess (status={owner_obs.get('status')}, "
                f"envelope_verdict={owner_obs.get('envelope_verdict')}, "
                f"signal={owner_obs.get('signal')})"
            )
        )
        downgraded = {
            "kind": "opaque",
            "blocker": OpaqueBlockerKind.MISSING_OWNER_CONTROL.value,
            "raw_hashes": guard_hashes,
            "pivot_plan": (
                "Acquire a verified physical-anchor Owner 2xx BusinessSuccess baseline on this "
                "endpoint before testing cross-principal/guard perturbation."
            ),
        }
        gap_id = f"gap-owner-ctrl-{intent.id}"[:120]
        spawn_gap = Gap(
            id=gap_id,
            target=intent.target or "*",
            description=(
                f"Owner 2xx BusinessSuccess baseline missing on '{intent.target or intent.id}'; "
                f"cannot confirm guard enforcement from ownerless denial ({reason})."
            ),
            required_capability="auth_session",
            status=GapStatus.OPEN.value,
        )
        return NarrowedAuditResult(
            approved=False,
            final_verdict=downgraded,
            coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
            reason=reason,
            downgraded_blocker=OpaqueBlockerKind.MISSING_OWNER_CONTROL.value,
            spawn_gap=spawn_gap,
        )

    # 3. Non-auth request symmetry check (headers + JSON body keys)
    owner_non_auth_headers = {
        h.lower()
        for h in (owner_obs.get("req_headers_present") or [])
        if h.lower() not in _AUTH_OR_TRANSPORT_HEADERS
    }
    owner_body_keys = set(owner_obs.get("req_body_keys") or [])

    for g_obs in guard_obs_list:
        g_headers = {
            h.lower()
            for h in (g_obs.get("req_headers_present") or [])
            if h.lower() not in _AUTH_OR_TRANSPORT_HEADERS
        }
        missing_headers = sorted(owner_non_auth_headers - g_headers)
        if missing_headers:
            is_csrf_sig = any(
                any(tok in mh for tok in _CSRF_OR_SIGNER_HINTS) for mh in missing_headers
            )
            blocker = (
                OpaqueBlockerKind.CSRF_OR_SIGNATURE.value
                if is_csrf_sig
                else OpaqueBlockerKind.CSRF_OR_SIGNATURE.value
            )
            downgraded = {
                "kind": "opaque",
                "blocker": blocker,
                "raw_hashes": sorted(set(guard_hashes) | {str(owner_h)}),
                "pivot_plan": (
                    f"Re-send attacker probe with symmetric non-auth headers "
                    f"({', '.join(missing_headers)}) matching Owner 2xx baseline."
                ),
            }
            return NarrowedAuditResult(
                approved=False,
                final_verdict=downgraded,
                coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
                reason=(
                    f"Narrowed rejected (request asymmetry): guard probe omitted non-auth "
                    f"header(s) {missing_headers} present on Owner 2xx baseline"
                ),
                downgraded_blocker=blocker,
            )

        g_body_keys = set(g_obs.get("req_body_keys") or [])
        missing_keys = sorted(owner_body_keys - g_body_keys)
        if missing_keys:
            is_csrf_key = any(
                any(tok in mk.lower() for tok in _CSRF_OR_SIGNER_HINTS) for mk in missing_keys
            )
            blocker = (
                OpaqueBlockerKind.CSRF_OR_SIGNATURE.value
                if is_csrf_key
                else OpaqueBlockerKind.UNKNOWN_DIALECT.value
            )
            downgraded = {
                "kind": "opaque",
                "blocker": blocker,
                "raw_hashes": sorted(set(guard_hashes) | {str(owner_h)}),
                "pivot_plan": (
                    f"Re-send attacker probe with symmetric JSON body keys "
                    f"({', '.join(missing_keys)}) matching Owner 2xx baseline."
                ),
            }
            return NarrowedAuditResult(
                approved=False,
                final_verdict=downgraded,
                coverage_outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
                reason=(
                    f"Narrowed rejected (body key asymmetry): guard probe omitted body key(s) "
                    f"{missing_keys} present on Owner 2xx baseline"
                ),
                downgraded_blocker=blocker,
            )

    open_seams = [str(s).strip() for s in (verdict.get("open_seams") or []) if str(s).strip()]
    return NarrowedAuditResult(
        approved=True,
        final_verdict=copy.deepcopy(verdict),
        coverage_outcome=RiskCoverageOutcome.RULED_OUT.value,
        reason="Narrowed approved with verified on-wire guard + symmetric physical-anchor Owner 2xx baseline",
        open_seams=open_seams,
    )


# ---------------------------------------------------------------------------
# Lease-Fenced Atomic Settlement CAS & Orphaned Attempt Recovery
# ---------------------------------------------------------------------------

def _sanitize_child_id(parent_id: str, idx: int) -> str:
    base = re.sub(r"[^A-Za-z0-9_.:-]+", "-", parent_id).strip("-")
    return f"{base}-seam-{idx}"[:120]


@dataclass
class SettlementResult:
    state: CaseState
    audit: Optional[NarrowedAuditResult]
    final_verdict: Optional[Dict[str, Any]]
    spawned_child_intent_ids: List[str] = field(default_factory=list)


def commit_attempt_settlement_cas(
    store: Any,
    *,
    attempt_id: str,
    intent_id: str,
    lease_owner: str,
    verdict: Optional[Dict[str, Any]] = None,
    attempt_outcome: str = AttemptOutcome.COMPLETED.value,
    outcome_summary: Optional[str] = None,
    risk_coverage: Sequence[RiskCoverageEntry] = (),
    dead_ends: Sequence[DeadEnd] = (),
    gaps: Sequence[Gap] = (),
    deferred_directions: Sequence[DeferredDirection] = (),
    blocked_edges: Sequence[Dict[str, Any]] = (),
    anomaly_leads: Sequence[AnomalyLead] = (),
    recon_notes: Sequence[CognitionNote] = (),
    evidence_links: Sequence[EvidenceLink] = (),
    tool_call_count: int = 0,
    usage: Optional[Dict[str, int]] = None,
    capsule_hash: Optional[str] = None,
    expected_revision: Optional[int] = None,
    actor: str = ActorRole.WORKER.value,
) -> SettlementResult:
    """Lease-fenced atomic settlement transaction with Truth Gate #3 audit (V4 & V3).

    Guarantees:
    - If `expected_revision` mismatches OR `intent.claimed_by != lease_owner`, raises
      `RevisionConflictError` / `LeaseFenceError` BEFORE writing a single byte to disk
      (zero partial coverage, gaps, notes, or child intents!).
    - Runs `audit_narrowed_verdict` when `verdict["kind"] == "narrowed"`; on rejection,
      downgrades verdict to `Opaque`, rewrites any `ruled_out` coverage entry to
      `needs_follow_up`, attaches the spawned `Gap`, and parks the intent.
    - Materializes bounded `open_seams` child intents (`seam_depth < MAX_SEAM_DEPTH`) on
      approved `Narrowed` settlements.
    """
    state = store.load_state()
    if expected_revision is not None and state.revision != expected_revision:
        raise RevisionConflictError(expected_revision, state.revision)

    existing = state.intents.get(intent_id)
    ensure(existing is not None, f"unknown intent_id for settlement: {intent_id!r}")
    assert existing is not None

    # Lease Fence check BEFORE any mutation or write!
    if existing.claimed_by != lease_owner:
        raise LeaseFenceError(
            f"zombie worker fenced out: intent '{intent_id}' is owned by "
            f"{existing.claimed_by!r}, not {lease_owner!r}"
        )

    final_verdict = copy.deepcopy(verdict) if verdict is not None else None
    if (
        final_verdict is not None
        and str(final_verdict.get("kind", "")).lower() == "recon_mapped"
        and existing.kind not in {IntentKind.EXPLORE.value, IntentKind.MODULE_MAP.value}
    ):
        raise KernelError(
            "ReconMapped verdict is restricted to Explore or ModuleMap reconnaissance intents"
        )
    audit_res: Optional[NarrowedAuditResult] = None
    effective_outcome = attempt_outcome
    eff_coverage = [copy.deepcopy(rc) for rc in risk_coverage]
    eff_gaps = [copy.deepcopy(g) for g in gaps]

    if final_verdict is not None and str(final_verdict.get("kind", "")).lower() == "narrowed":
        audit_res = audit_narrowed_verdict(state, existing, final_verdict)
        final_verdict = audit_res.final_verdict
        if not audit_res.approved:
            effective_outcome = AttemptOutcome.PARKED.value
            if audit_res.spawn_gap is not None:
                eff_gaps.append(audit_res.spawn_gap)
            for rc in eff_coverage:
                if rc.outcome == RiskCoverageOutcome.RULED_OUT.value:
                    rc.outcome = RiskCoverageOutcome.NEEDS_FOLLOW_UP.value
                    rc.reason = f"[TruthGate#3 downgraded] {audit_res.reason}"
            # If caller didn't supply a coverage entry, emit explicit `needs_follow_up` (`Inconclusive`)
            if not eff_coverage and existing.target:
                eff_coverage.append(
                    RiskCoverageEntry(
                        surface_key=existing.target,
                        risk_area=existing.risk_area or "general",
                        outcome=RiskCoverageOutcome.NEEDS_FOLLOW_UP.value,
                        reason=f"[TruthGate#3 downgraded] {audit_res.reason}",
                        artifact_hashes=list(final_verdict.get("raw_hashes") or []),
                        recorded_by=lease_owner,
                    )
                )
        else:
            # Approved Narrowed: ensure RuledOut coverage entry exists if surface/risk_area known
            if not eff_coverage and existing.target:
                eff_coverage.append(
                    RiskCoverageEntry(
                        surface_key=existing.target,
                        risk_area=existing.risk_area or "general",
                        outcome=RiskCoverageOutcome.RULED_OUT.value,
                        reason=str(final_verdict.get("inferred_guard_mechanism") or audit_res.reason),
                        artifact_hashes=list(final_verdict.get("guard_evidence_hashes") or []),
                        owner_control_artifact_hash=final_verdict.get("owner_control_artifact_hash"),
                        readback_artifact_hash=final_verdict.get("readback_artifact_hash"),
                        inferred_guard_mechanism=final_verdict.get("inferred_guard_mechanism"),
                        recorded_by=lease_owner,
                    )
                )

    intent_after = copy.deepcopy(existing)
    intent_after.claimed_by = None
    intent_after.lease_expires_at_ms = None
    intent_after.active_attempt_id = None
    intent_after.settlement_verdict = final_verdict
    if outcome_summary:
        intent_after.outcome_summary = outcome_summary[:512]
    elif audit_res is not None and not audit_res.approved:
        intent_after.outcome_summary = audit_res.reason[:512]

    if effective_outcome == AttemptOutcome.PARKED.value:
        intent_after.status = IntentStatus.PARKED.value
    elif effective_outcome == AttemptOutcome.EXHAUSTED.value:
        intent_after.status = IntentStatus.EXHAUSTED.value
    elif effective_outcome in {AttemptOutcome.FAILED.value, AttemptOutcome.ABORTED.value}:
        intent_after.status = IntentStatus.OPEN.value
        intent_after.escalation_tier = min(2, intent_after.escalation_tier + 1)
    else:
        intent_after.status = IntentStatus.COMPLETED.value

    spawned_children: List[str] = []

    if store.ledger_format == LedgerFormat.V4:
        assert store.v4 is not None
        commit = AttemptSettlementCommit(
            attempt_id=attempt_id,
            intent_id=intent_id,
            lease_owner=lease_owner,
            intent_after=intent_after,
            attempt_outcome=effective_outcome,
            usage=dict(
                usage
                or {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "cached_tokens": 0,
                    "total_tokens": 0,
                }
            ),
            tool_call_count=int(tool_call_count),
            capsule_hash=capsule_hash,
            risk_coverage=eff_coverage,
            dead_ends=list(dead_ends),
            gaps=eff_gaps,
            deferred_directions=list(deferred_directions),
            blocked_edges=list(blocked_edges),
            anomaly_leads=list(anomaly_leads),
            recon_notes=list(recon_notes),
            evidence_links=list(evidence_links),
        )
        new_state = store.v4.append_event(
            {"type": "attempt_settlement_committed", "commit": commit.to_dict()},
            actor=actor,
            actor_id=lease_owner,
            expected_revision=state.revision,
        )
        # Materialize bounded `open_seams` child intents on approved `Narrowed`
        if (
            audit_res is not None
            and audit_res.approved
            and audit_res.open_seams
            and existing.seam_depth < MAX_SEAM_DEPTH
        ):
            for idx, seam_desc in enumerate(audit_res.open_seams[:4], 1):
                cid = _sanitize_child_id(existing.id, idx)
                if cid in new_state.intents:
                    continue
                child = Intent(
                    id=cid,
                    title=f"Follow open seam from {existing.id}: {seam_desc[:160]}",
                    description=seam_desc[:4000],
                    kind=IntentKind.DEEP_STRIKE.value,
                    target=existing.target,
                    priority=min(140, max(90, existing.priority - 10)),
                    status=IntentStatus.OPEN.value,
                    parent_intent_id=existing.id,
                    goal_id=existing.goal_id,
                    hypothesis_id=existing.hypothesis_id,
                    risk_area=existing.risk_area,
                    seam_depth=existing.seam_depth + 1,
                    created_by_role=ActorRole.RUNTIME.value,
                    created_at_ms=unix_millis(),
                )
                new_state = store.v4.append_event(
                    {"type": "intent_upserted", "intent": child.to_dict()},
                    actor=ActorRole.RUNTIME.value,
                    actor_id="settlement-runtime",
                )
                spawned_children.append(cid)
        return SettlementResult(
            state=new_state,
            audit=audit_res,
            final_verdict=final_verdict,
            spawned_child_intent_ids=spawned_children,
        )

    # Native V3 atomic transaction under `.casebook.lock`
    assert store.v3 is not None
    with store.v3.case_lock():
        # Re-check revision under lock
        events = store.v3._load_events_unlocked(allow_torn_recovery=True)
        if expected_revision is not None and len(events) != expected_revision:
            raise RevisionConflictError(expected_revision, len(events))

        v3_step_status = (
            "blocked"
            if intent_after.status == IntentStatus.PARKED.value
            else ("completed" if intent_after.status == IntentStatus.COMPLETED.value else "candidate")
        )
        # If intent_id corresponds to a V3 ST-xxxx step, emit schema-valid step_reviewed
        from .ledger.v3_codec import utc_now

        ids = store.v3._collect_existing_ids(events)
        if intent_id in ids["ST"]:
            store.v3.commit_raw_event(
                "step_reviewed",
                {
                    "step_id": intent_id,
                    "status": v3_step_status,
                    "replacement_id": None,
                    "reason": intent_after.outcome_summary or f"Settled by {lease_owner}",
                    "reviewed_at": utc_now(),
                },
            )
        else:
            store.v3.add_lead(
                f"[SETTLEMENT:{intent_id}:{effective_outcome}] "
                f"{intent_after.outcome_summary or 'settled'}",
                source=lease_owner,
            )
        for g in eff_gaps:
            store.v3.add_blindspot(area=g.required_capability, reason=g.description)
        for al in anomaly_leads:
            store.v3.add_lead(al.summary, source=lease_owner)
        if (
            audit_res is not None
            and audit_res.approved
            and audit_res.open_seams
            and existing.seam_depth < MAX_SEAM_DEPTH
        ):
            for seam_desc in audit_res.open_seams[:4]:
                st_ev = store.v3.add_step(
                    description=f"[seam:{intent_id}] {seam_desc[:350]}",
                    goal_id=existing.goal_id,
                    kind="hypothesis",
                )
                spawned_children.append(str(st_ev["payload"]["id"]))

    return SettlementResult(
        state=store.load_state(),
        audit=audit_res,
        final_verdict=final_verdict,
        spawned_child_intent_ids=spawned_children,
    )


def recover_orphaned_attempts(
    store: Any,
    *,
    now_ms: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Recover expired/crashed worker leases and unfinished attempts cleanly."""
    now = int(now_ms) if now_ms is not None else unix_millis()
    state = store.load_state()
    recovered: List[Dict[str, Any]] = []

    for iid in sorted(state.intents):
        it = state.intents[iid]
        if it.status != IntentStatus.CLAIMED.value:
            continue
        exp = it.lease_expires_at_ms
        if exp is None or exp > now:
            continue

        stale_attempt_id = it.active_attempt_id
        released = copy.deepcopy(it)
        released.status = IntentStatus.OPEN.value
        released.claimed_by = None
        released.lease_expires_at_ms = None
        released.active_attempt_id = None
        released.escalation_tier = min(2, released.escalation_tier + 1)
        released.outcome_summary = f"Recovered expired lease (expired_at_ms={exp}, now_ms={now})"

        if store.ledger_format == LedgerFormat.V4:
            assert store.v4 is not None
            if stale_attempt_id and stale_attempt_id in state.attempts:
                att = state.attempts[stale_attempt_id]
                if att.status in {AttemptStatus.RUNNING.value, AttemptStatus.CLAIMED.value, AttemptStatus.SCHEDULED.value}:
                    store.v4.append_event(
                        {
                            "type": "attempt_finished",
                            "attempt_id": stale_attempt_id,
                            "outcome": AttemptOutcome.OUTCOME_UNKNOWN.value,
                            "tool_call_count": att.tool_call_count,
                        },
                        actor=ActorRole.RUNTIME.value,
                        actor_id="lease-reaper",
                    )
            store.v4.append_event(
                {"type": "intent_upserted", "intent": released.to_dict()},
                actor=ActorRole.RUNTIME.value,
                actor_id="lease-reaper",
            )
        else:
            assert store.v3 is not None
            store.v3.add_lead(
                f"[LEASE_RECOVERED:{iid}] Released stale lease for {it.claimed_by}",
                source="lease-reaper",
            )

        recovered.append(
            {
                "intent_id": iid,
                "previous_owner": it.claimed_by,
                "stale_attempt_id": stale_attempt_id,
                "expired_at_ms": exp,
            }
        )

    return recovered


# ---------------------------------------------------------------------------
# Truth Gate #2: VerificationSpec Validation, Tier-1 Replay (Gate A/B),
# Hot Preflight, De-Narrativized BlindBundle & `!tier1_passed` Hard Invariant
# ---------------------------------------------------------------------------

_TEMPLATE_VAR_RE = re.compile(r"\{\{[^{}]+\}\}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ID_QUERY_KEYS = {"id", "order_id", "orderid", "user_id", "userid", "doc_id", "item_id", "account_id", "org_id", "tenant_id"}


def sanitize_sequence_template_url(raw_url: str) -> str:
    return _TEMPLATE_VAR_RE.sub("placeholder", (raw_url or "").strip())


def url_authority_contains_random_ipv4_macro(raw_url: str) -> bool:
    trimmed = (raw_url or "").strip()
    after_scheme = trimmed.split("://", 1)[1] if "://" in trimmed else trimmed
    authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0].lower()
    return "random_ipv4" in authority


def validate_verification_spec(state: CaseState, spec: Dict[str, Any]) -> List[str]:
    """Validate a `VerificationSpec` against Risk Gate #1 and V4 structural invariants."""
    errors: List[str] = []
    if not isinstance(spec, dict) or not spec.get("kind"):
        return ["verification spec must be an object with non-empty 'kind'"]

    kind = str(spec["kind"]).strip().lower()
    urls_to_check: List[Tuple[str, str]] = []

    if kind == "http_replay":
        url = str(spec.get("url") or "").strip()
        method = str(spec.get("method") or "GET").upper()
        if not url:
            errors.append("http_replay requires non-empty 'url'")
        else:
            urls_to_check.append((url, method))
        nc_url = spec.get("negative_control_url")
        if nc_url:
            urls_to_check.append((str(nc_url), str(spec.get("negative_control_method") or method).upper()))
    elif kind == "http_sequence":
        steps = spec.get("steps") or []
        if not (2 <= len(steps) <= 4):
            errors.append(f"http_sequence verification requires 2..=4 steps (got {len(steps)})")
        for st in steps:
            if not isinstance(st, dict) or not st.get("url"):
                errors.append("http_sequence step missing 'url'")
                continue
            urls_to_check.append((str(st["url"]), str(st.get("method") or "GET").upper()))
    elif kind == "http_race":
        race_reqs = spec.get("race_requests") or []
        if not race_reqs:
            errors.append("http_race requires at least 1 race_request")
        for st in list(spec.get("setup_steps") or []) + list(race_reqs) + list(spec.get("verify_steps") or []):
            if isinstance(st, dict) and st.get("url"):
                urls_to_check.append((str(st["url"]), str(st.get("method") or "GET").upper()))
    elif kind == "static_code_proof":
        if not spec.get("repo_target_id") or not spec.get("file_path"):
            errors.append("static_code_proof requires 'repo_target_id' and 'file_path'")
        spans = spec.get("trace_spans") or []
        if len(spans) > 8:
            errors.append("static_code_proof trace_spans cannot exceed 8 entries")
        preconds = spec.get("preconditions") or []
        if len(preconds) > 8:
            errors.append("static_code_proof preconditions cannot exceed 8 entries")
    elif kind == "command_poc":
        if not spec.get("command"):
            errors.append("command_poc requires non-empty 'command'")
    elif kind in {"browser_check", "crash_trace"}:
        pass
    else:
        errors.append(f"unsupported verification spec kind: {kind!r}")

    for raw_url, method in urls_to_check:
        if url_authority_contains_random_ipv4_macro(raw_url):
            errors.append(f"URL authority cannot contain random_ipv4 macro: {raw_url!r}")
            continue
        sanitized = sanitize_sequence_template_url(raw_url)
        dec = check_target_egress_gate(state, sanitized, method=method)
        if not dec.allowed:
            errors.append(f"verification URL blocked by Risk Gate #1 ({dec.denial_kind}): {dec.reason}")

    return errors


def _synthesize_homomorphic_sentinel(original_id: str) -> str:
    s = (original_id or "").strip()
    if s.isdigit():
        n = int(s)
        cand = str(99999991 if n != 99999991 else 99999997)
        if len(s) > len(cand):
            cand = "9" * (len(s) - 1) + "7"
        return cand
    if _UUID_RE.match(s):
        return "00000000-0000-4000-8000-999999999991"
    return f"holmes-sentinel-nonexistent-{s[:8]}"


def _build_sentinel_url(url: str, spec: Dict[str, Any]) -> Optional[Tuple[str, str, str]]:
    """Return `(sentinel_url, original_id, sentinel_id)` if an object ID is present/declared."""
    from urllib.parse import urlencode, urlunparse

    parsed = urlparse(url)
    loc = str(spec.get("object_id_location") or "").strip()
    explicit_sentinel = spec.get("sentinel_object_id")

    if loc.startswith("path:"):
        try:
            idx = int(loc.split(":", 1)[1])
            segs = parsed.path.split("/")
            # Normalize negative/positive indexing over non-empty path segments
            non_empty_indices = [i for i, seg in enumerate(segs) if seg]
            if not non_empty_indices:
                return None
            target_pos = non_empty_indices[idx] if idx < 0 else (
                non_empty_indices[idx - 1] if 1 <= idx <= len(non_empty_indices) else non_empty_indices[-1]
            )
            orig = segs[target_pos]
            sent = str(explicit_sentinel) if explicit_sentinel else _synthesize_homomorphic_sentinel(orig)
            segs[target_pos] = sent
            new_url = urlunparse(parsed._replace(path="/".join(segs)))
            return new_url, orig, sent
        except (ValueError, IndexError):
            return None

    if loc.startswith("query:"):
        qkey = loc.split(":", 1)[1].strip()
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if qkey in qs and qs[qkey]:
            orig = qs[qkey][0]
            sent = str(explicit_sentinel) if explicit_sentinel else _synthesize_homomorphic_sentinel(orig)
            qs[qkey] = [sent]
            new_url = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
            return new_url, orig, sent
        return None

    # Auto-detect numeric or UUID ID in query params or path segments
    if parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for k, vals in qs.items():
            if k.lower() in _ID_QUERY_KEYS and vals:
                orig = vals[0]
                sent = str(explicit_sentinel) if explicit_sentinel else _synthesize_homomorphic_sentinel(orig)
                qs[k] = [sent]
                new_url = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
                return new_url, orig, sent

    segs = parsed.path.split("/")
    for i in range(len(segs) - 1, -1, -1):
        seg = segs[i]
        if seg and (seg.isdigit() or _UUID_RE.match(seg)):
            orig = seg
            sent = str(explicit_sentinel) if explicit_sentinel else _synthesize_homomorphic_sentinel(orig)
            segs[i] = sent
            new_url = urlunparse(parsed._replace(path="/".join(segs)))
            return new_url, orig, sent
    return None


@dataclass
class Tier1ReplayResult:
    passed: bool
    outcome: str
    summary: str
    artifact_hashes: List[str] = field(default_factory=list)
    negative_control_diff: Dict[str, Any] = field(default_factory=dict)
    repair_hint: Optional[str] = None
    verification_hash: str = ""
    assurance_level: str = VerificationAssurance.DYNAMIC_REPRODUCED.value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "outcome": self.outcome,
            "summary": self.summary,
            "artifact_hashes": list(self.artifact_hashes),
            "negative_control_diff": dict(self.negative_control_diff),
            "repair_hint": self.repair_hint,
            "verification_hash": self.verification_hash,
            "assurance_level": self.assurance_level,
        }


def _response_body_too_similar(body_a: str, body_b: str) -> bool:
    import json

    a = (body_a or "").strip()
    b = (body_b or "").strip()
    if a == b:
        return True
    try:
        ja = json.loads(a)
        jb = json.loads(b)
        if isinstance(ja, dict) and isinstance(jb, dict):
            if set(ja.keys()) == set(jb.keys()):
                same_vals = sum(1 for k in ja if ja[k] == jb[k])
                if len(ja) > 0 and (same_vals / len(ja)) >= 0.85:
                    return True
    except Exception:
        pass
    return False


def run_tier1_verification(
    store: Any,
    finding: Finding,
    *,
    timeout_secs: float = 5.0,
) -> Tier1ReplayResult:
    """Clean-context deterministic Tier-1 replay enforcing Gate A (envelope/soft-404)
    and Gate B (homomorphic sentinel ID negative control)."""
    import subprocess
    from .harness.holmes_harness import (
        execute_http_sequence,
        execute_wire_request,
        resolve_auth_headers,
    )

    state = store.load_state()
    spec = finding.verification
    vhash = finding.verification_hash()
    val_errors = validate_verification_spec(state, spec)
    if val_errors:
        return Tier1ReplayResult(
            passed=False,
            outcome=VerificationOutcome.NEEDS_REPAIR.value,
            summary="; ".join(val_errors),
            repair_hint="Fix VerificationSpec validation errors: " + "; ".join(val_errors),
            verification_hash=vhash,
        )

    kind = str(spec.get("kind", "")).lower()

    if kind == "http_replay":
        method = str(spec.get("method") or "GET").upper()
        url = str(spec["url"])
        hdrs = dict(spec.get("headers") or {})
        body = spec.get("body")
        auth_prof = spec.get("auth_profile")
        if auth_prof:
            hdrs = resolve_auth_headers(store.case_dir, str(auth_prof), hdrs)

        pos = execute_wire_request(
            store,
            method=method,
            url=url,
            headers=hdrs,
            body=body,
            timeout_secs=timeout_secs,
            record_execution=False,
            role="verifier",
        )
        artifacts = [pos["artifact_hash"]] if pos.get("artifact_hash") else []
        if not pos.get("ok"):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.INCONCLUSIVE.value,
                summary=f"Tier-1 positive replay transport/gate failure: {pos.get('error')}",
                artifact_hashes=artifacts,
                repair_hint="Check target reachability and verification URL/headers",
                verification_hash=vhash,
            )

        status = pos.get("status")
        resp_body = str(pos.get("body") or "")
        resp_hdrs = {str(k).lower(): str(v) for k, v in (pos.get("headers") or {}).items()}

        # Positive assertions
        if spec.get("expect_status") is not None and status != int(spec["expect_status"]):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"Tier-1 status mismatch: expected {spec['expect_status']}, got {status}",
                artifact_hashes=artifacts,
                repair_hint="Verify reproduction preconditions or convert to self-contained http_sequence",
                verification_hash=vhash,
            )
        if spec.get("expect_body_contains") and str(spec["expect_body_contains"]) not in resp_body:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"Tier-1 body missing expected marker {spec['expect_body_contains']!r}",
                artifact_hashes=artifacts,
                repair_hint="Ensure expected marker is present on clean replay",
                verification_hash=vhash,
            )
        if spec.get("expect_header_contains"):
            want_h = str(spec["expect_header_contains"]).lower()
            if not any(want_h in f"{k}: {v}".lower() for k, v in resp_hdrs.items()):
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary=f"Tier-1 headers missing expected marker {spec['expect_header_contains']!r}",
                    artifact_hashes=artifacts,
                    verification_hash=vhash,
                )

        # Gate A: Reject Soft-404 / calibrated business_denied envelope on HTTP 200
        if pos.get("signal") in {EndpointSignal.SOFT404.value, EndpointSignal.SOFT500.value}:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"Gate A failed: positive replay matched Soft-404/Soft-500 baseline ({pos.get('signal')})",
                artifact_hashes=artifacts,
                verification_hash=vhash,
            )
        if pos.get("envelope_verdict") == "business_denied":
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=(
                    f"Gate A failed: HTTP {status} response carries calibrated business_denied "
                    f"envelope code={pos.get('business_code')!r}"
                ),
                artifact_hashes=artifacts,
                verification_hash=vhash,
            )

        # Gate B: Negative Control & Homomorphic Sentinel ID check
        neg_diff: Dict[str, Any] = {"checked": False}
        nc_url = spec.get("negative_control_url")
        nc_hdrs = dict(spec.get("negative_control_headers") or {})
        nc_body = spec.get("negative_control_body")
        nc_method = str(spec.get("negative_control_method") or method).upper()

        if nc_url or nc_hdrs or nc_body is not None:
            neg = execute_wire_request(
                store,
                method=nc_method,
                url=str(nc_url or url),
                headers=nc_hdrs if nc_hdrs else {},
                body=nc_body if nc_body is not None else body,
                timeout_secs=timeout_secs,
                record_execution=False,
                role="verifier_neg",
            )
            if neg.get("artifact_hash"):
                artifacts.append(neg["artifact_hash"])
            neg_body = str(neg.get("body") or "")
            neg_diff = {
                "checked": True,
                "mode": "explicit_negative_control",
                "positive_status": status,
                "negative_status": neg.get("status"),
                "positive_len": len(resp_body),
                "negative_len": len(neg_body),
                "negative_envelope": neg.get("envelope_verdict"),
            }
            must_not = spec.get("negative_control_must_not_contain")
            if must_not and str(must_not) in neg_body:
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary=f"Gate B failed: negative control still contained forbidden marker {must_not!r}",
                    artifact_hashes=artifacts,
                    negative_control_diff=neg_diff,
                    verification_hash=vhash,
                )
            if (
                neg.get("status") == status
                and neg.get("envelope_verdict") != "business_denied"
                and _response_body_too_similar(resp_body, neg_body)
            ):
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary="Gate B failed: negative control returned indistinguishable 2xx payload",
                    artifact_hashes=artifacts,
                    negative_control_diff=neg_diff,
                    verification_hash=vhash,
                )

        # Homomorphic Sentinel ID check (explicit or auto for ID-bearing access-control claims)
        needs_sentinel = bool(spec.get("object_id_location") or spec.get("sentinel_object_id")) or (
            finding.finding_class
            in {"broken_access_control", "privilege_escalation", "sensitive_data_exposure"}
            and status is not None
            and 200 <= int(status) <= 299
        )
        if needs_sentinel:
            sent_info = _build_sentinel_url(url, spec)
            if sent_info is not None:
                sent_url, orig_id, sent_id = sent_info
                sent_res = execute_wire_request(
                    store,
                    method=method,
                    url=sent_url,
                    headers=hdrs,
                    body=body,
                    timeout_secs=timeout_secs,
                    record_execution=False,
                    role="verifier_sentinel",
                )
                if sent_res.get("artifact_hash"):
                    artifacts.append(sent_res["artifact_hash"])
                sent_body = str(sent_res.get("body") or "")
                sent_status = sent_res.get("status")
                neg_diff["sentinel_check"] = {
                    "original_id": orig_id,
                    "sentinel_id": sent_id,
                    "sentinel_url": sent_url,
                    "sentinel_status": sent_status,
                    "sentinel_envelope": sent_res.get("envelope_verdict"),
                    "sentinel_len": len(sent_body),
                }
                neg_diff["checked"] = True
                if (
                    sent_status is not None
                    and 200 <= int(sent_status) <= 299
                    and sent_res.get("envelope_verdict") != "business_denied"
                    and sent_res.get("signal") != EndpointSignal.SOFT404.value
                ):
                    marker = spec.get("expect_body_contains")
                    marker_also_in_sentinel = bool(marker and str(marker) in sent_body)
                    if marker_also_in_sentinel or _response_body_too_similar(resp_body, sent_body):
                        return Tier1ReplayResult(
                            passed=False,
                            outcome=VerificationOutcome.FALSIFIED.value,
                            summary=(
                                f"Gate B failed: homomorphic sentinel ID '{sent_id}' returned "
                                f"equivalent HTTP {sent_status} positive payload (public/catch-all route, not IDOR)"
                            ),
                            artifact_hashes=artifacts,
                            negative_control_diff=neg_diff,
                            repair_hint="Verify route is not globally public; supply distinct private object marker",
                            verification_hash=vhash,
                        )

        return Tier1ReplayResult(
            passed=True,
            outcome=VerificationOutcome.VERIFIED.value,
            summary=f"Tier-1 http_replay passed (status={status}, Gate A/B clean)",
            artifact_hashes=artifacts,
            negative_control_diff=neg_diff,
            verification_hash=vhash,
            assurance_level=VerificationAssurance.DYNAMIC_REPRODUCED.value,
        )

    if kind == "http_sequence":
        seq_res = execute_http_sequence(
            store,
            spec.get("steps") or [],
            max_steps=4,
            clean_cookie_jar=True,
            record_execution=False,
            timeout_secs=timeout_secs,
        )
        return Tier1ReplayResult(
            passed=bool(seq_res["passed"]),
            outcome=(
                VerificationOutcome.VERIFIED.value
                if seq_res["passed"]
                else VerificationOutcome.FALSIFIED.value
            ),
            summary=str(seq_res["summary"]),
            artifact_hashes=list(seq_res.get("artifact_hashes") or []),
            negative_control_diff={"step_results": seq_res.get("steps") or []},
            repair_hint=seq_res.get("failure_reason"),
            verification_hash=vhash,
            assurance_level=VerificationAssurance.DYNAMIC_REPRODUCED.value,
        )

    if kind == "http_race":
        if not bool((state.policy or {}).get("allow_http_race", False)):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.INCONCLUSIVE.value,
                summary="BoundaryPolicy.allow_http_race is false; cannot execute concurrent race replay",
                repair_hint="Enable allow_http_race in BoundaryPolicy or verify sequentially",
                verification_hash=vhash,
            )
        from concurrent.futures import ThreadPoolExecutor
        import threading

        all_arts: List[str] = []
        setup_steps = spec.get("setup_steps") or []
        vars_bag: Dict[str, Any] = {}
        if setup_steps:
            sres = execute_http_sequence(
                store, setup_steps, max_steps=6, clean_cookie_jar=True, record_execution=False, timeout_secs=timeout_secs
            )
            all_arts.extend(sres.get("artifact_hashes") or [])
            vars_bag.update(sres.get("extracted_vars") or {})
            if not sres["passed"]:
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.NEEDS_REPAIR.value,
                    summary=f"http_race setup failed: {sres['summary']}",
                    artifact_hashes=all_arts,
                    verification_hash=vhash,
                )

        race_reqs = spec.get("race_requests") or []
        barrier = threading.Barrier(len(race_reqs))

        def _fire(st: Dict[str, Any]) -> Dict[str, Any]:
            try:
                barrier.wait(timeout=3.0)
            except threading.BrokenBarrierError:
                pass
            hdrs = dict(st.get("headers") or {})
            if st.get("auth_profile"):
                hdrs = resolve_auth_headers(store.case_dir, str(st["auth_profile"]), hdrs)
            return execute_wire_request(
                store,
                method=str(st.get("method") or "POST").upper(),
                url=str(st["url"]),
                headers=hdrs,
                body=st.get("body"),
                timeout_secs=timeout_secs,
                record_execution=False,
                role="verifier_race",
            )

        with ThreadPoolExecutor(max_workers=min(16, len(race_reqs))) as pool:
            race_results = list(pool.map(_fire, race_reqs))
        for rr in race_results:
            if rr.get("artifact_hash"):
                all_arts.append(rr["artifact_hash"])

        min_win = int(spec.get("min_winning_responses", 2))
        wins = sum(
            1
            for rr in race_results
            if rr.get("ok")
            and rr.get("status") is not None
            and 200 <= int(rr["status"]) <= 299
            and rr.get("envelope_verdict") != "business_denied"
        )
        if wins < min_win:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"http_race won {wins}/{len(race_reqs)} (< min_winning_responses={min_win})",
                artifact_hashes=all_arts,
                verification_hash=vhash,
            )
        verify_steps = spec.get("verify_steps") or []
        if verify_steps:
            vres = execute_http_sequence(
                store,
                verify_steps,
                max_steps=6,
                clean_cookie_jar=True,
                record_execution=False,
                timeout_secs=timeout_secs,
                initial_vars=vars_bag,
            )
            all_arts.extend(vres.get("artifact_hashes") or [])
            if not vres["passed"]:
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary=f"http_race post-race persistent state verification failed: {vres['summary']}",
                    artifact_hashes=all_arts,
                    verification_hash=vhash,
                )
        return Tier1ReplayResult(
            passed=True,
            outcome=VerificationOutcome.VERIFIED.value,
            summary=f"http_race passed ({wins} winning responses + persistent state verified)",
            artifact_hashes=all_arts,
            verification_hash=vhash,
        )

    if kind == "static_code_proof":
        repo_id = str(spec.get("repo_target_id") or "")
        repo_spec = next(
            (t for t in state.targets.values() if t.get("kind") == "repo_path" and t.get("id") == repo_id),
            None,
        )
        if repo_spec is None:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.NEEDS_REPAIR.value,
                summary=f"static_code_proof references unknown repo_target_id {repo_id!r}",
                verification_hash=vhash,
                assurance_level=VerificationAssurance.STATIC_VERIFIED.value,
            )
        repo_root = os.path.realpath(str(repo_spec["path"]))
        fpath = os.path.realpath(os.path.join(repo_root, str(spec["file_path"])))
        if not (fpath == repo_root or fpath.startswith(repo_root + os.sep)) or not os.path.isfile(fpath):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"static_code_proof file not found inside repo_root: {spec['file_path']!r}",
                verification_hash=vhash,
                assurance_level=VerificationAssurance.STATIC_VERIFIED.value,
            )
        lines = Path(fpath).read_text(encoding="utf-8", errors="replace").splitlines()
        sline = int(spec.get("start_line", 1))
        eline = int(spec.get("end_line", sline))
        if sline < 1 or eline < sline or eline > len(lines):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.NEEDS_REPAIR.value,
                summary=f"static_code_proof line range {sline}..={eline} out of bounds (file has {len(lines)} lines)",
                verification_hash=vhash,
                assurance_level=VerificationAssurance.STATIC_VERIFIED.value,
            )
        snippet = "\n".join(f"{i}: {lines[i-1]}" for i in range(sline, min(eline, sline + 80) + 1))
        art = store.store_artifact(snippet.encode("utf-8"), media_type="text/plain", label="static-code-slice")
        assurance = VerificationAssurance.STATIC_VERIFIED.value
        if spec.get("harness_command"):
            proc = subprocess.run(
                str(spec["harness_command"]),
                shell=True,
                cwd=repo_root,
                capture_output=True,
                text=True,
                timeout=min(15.0, timeout_secs),
                check=False,
            )
            if proc.returncode != 0:
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary=f"static_code_proof harness failed with exit_code={proc.returncode}",
                    artifact_hashes=[art.hash],
                    verification_hash=vhash,
                    assurance_level=assurance,
                )
            want_out = spec.get("expect_harness_stdout_contains")
            if want_out and str(want_out) not in proc.stdout:
                return Tier1ReplayResult(
                    passed=False,
                    outcome=VerificationOutcome.FALSIFIED.value,
                    summary=f"static_code_proof harness stdout missing {want_out!r}",
                    artifact_hashes=[art.hash],
                    verification_hash=vhash,
                    assurance_level=assurance,
                )
            assurance = VerificationAssurance.DYNAMIC_REPRODUCED.value
        return Tier1ReplayResult(
            passed=True,
            outcome=VerificationOutcome.VERIFIED.value,
            summary=f"static_code_proof verified ({spec['file_path']}:{sline}-{eline})",
            artifact_hashes=[art.hash],
            verification_hash=vhash,
            assurance_level=assurance,
        )

    if kind == "command_poc":
        cmd = [str(spec["command"])] + [str(a) for a in (spec.get("args") or [])]
        cwd = str(spec.get("cwd") or store.case_dir / "workspace")
        proc = subprocess.run(
            cmd,
            cwd=cwd if os.path.isdir(cwd) else str(store.case_dir),
            capture_output=True,
            text=True,
            timeout=min(30.0, float(spec.get("timeout_secs", timeout_secs))),
            check=False,
        )
        out_art = store.store_artifact(
            (proc.stdout + "\n---STDERR---\n" + proc.stderr).encode("utf-8"),
            media_type="text/plain",
            label="command-poc-output",
        )
        if spec.get("expect_exit_code") is not None and proc.returncode != int(spec["expect_exit_code"]):
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"command_poc exit_code={proc.returncode}, expected {spec['expect_exit_code']}",
                artifact_hashes=[out_art.hash],
                verification_hash=vhash,
            )
        if spec.get("expect_stdout_contains") and str(spec["expect_stdout_contains"]) not in proc.stdout:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"command_poc stdout missing {spec['expect_stdout_contains']!r}",
                artifact_hashes=[out_art.hash],
                verification_hash=vhash,
            )
        if spec.get("expect_stderr_contains") and str(spec["expect_stderr_contains"]) not in proc.stderr:
            return Tier1ReplayResult(
                passed=False,
                outcome=VerificationOutcome.FALSIFIED.value,
                summary=f"command_poc stderr missing {spec['expect_stderr_contains']!r}",
                artifact_hashes=[out_art.hash],
                verification_hash=vhash,
            )
        return Tier1ReplayResult(
            passed=True,
            outcome=VerificationOutcome.VERIFIED.value,
            summary=f"command_poc passed (exit_code={proc.returncode})",
            artifact_hashes=[out_art.hash],
            verification_hash=vhash,
        )

    return Tier1ReplayResult(
        passed=False,
        outcome=VerificationOutcome.INCONCLUSIVE.value,
        summary=f"verification kind {kind!r} requires manual/browser verifier",
        verification_hash=vhash,
    )


def propose_finding_with_preflight(
    store: Any,
    finding: Finding,
    *,
    run_hot_preflight: bool = True,
    actor: str = ActorRole.WORKER.value,
    actor_id: str = "host-worker",
) -> Dict[str, Any]:
    """Validate & propose a Finding, compute `canonical_claim_hash`, and optionally run `<= 2s` hot preflight."""
    finding.validate()
    state = store.load_state()
    val_errors = validate_verification_spec(state, finding.verification)
    ensure(not val_errors, "VerificationSpec invalid: " + "; ".join(val_errors))

    claim_hash = finding.canonical_claim_hash()
    vhash = finding.verification_hash()
    state = store.propose_finding(finding, actor=actor, actor_id=actor_id)

    preflight_diag: Optional[Dict[str, Any]] = None
    spec_kind = str(finding.verification.get("kind", "")).lower()
    is_safe_read = (
        spec_kind == "http_replay"
        and str(finding.verification.get("method") or "GET").upper() in {"GET", "HEAD"}
    ) or spec_kind == "static_code_proof"

    if run_hot_preflight and is_safe_read:
        pre = run_tier1_verification(store, finding, timeout_secs=2.0)
        preflight_diag = pre.to_dict()
        if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
            receipt = VerificationReceipt(
                id=f"pre-{finding.id}-{unix_millis()}",
                finding_id=finding.id,
                verifier_id="hot-preflight",
                verification_hash=vhash,
                claim_hash=claim_hash,
                outcome=pre.outcome,
                summary=pre.summary[:512],
                repair_hint=pre.repair_hint,
                assurance_level=pre.assurance_level,
                artifact_hashes=pre.artifact_hashes or finding.artifact_hashes[:1],
                verified_at_ms=unix_millis(),
            )
            state = store.v4.append_event(
                {
                    "type": "finding_preflight_recorded",
                    "finding_id": finding.id,
                    "receipt": receipt.to_dict(),
                },
                actor=ActorRole.RUNTIME.value,
                actor_id="hot-preflight",
            )

    return {
        "ok": True,
        "finding_id": finding.id,
        "status": finding.status,
        "canonical_claim_hash": claim_hash,
        "verification_hash": vhash,
        "preflight_diagnostic": preflight_diag,
        "revision": state.revision,
    }


def _redact_spec_for_blind_bundle(spec: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(spec)
    for hdr_key in ("headers", "negative_control_headers"):
        if isinstance(out.get(hdr_key), dict):
            out[hdr_key] = {
                k: ("[REDACTED]" if k.lower() in _AUTH_OR_TRANSPORT_HEADERS and k.lower() not in {"host", "content-type", "accept"} else v)
                for k, v in out[hdr_key].items()
            }
    if isinstance(out.get("steps"), list):
        for st in out["steps"]:
            if isinstance(st, dict) and isinstance(st.get("headers"), dict):
                st["headers"] = {
                    k: ("[REDACTED]" if k.lower() in {"authorization", "cookie", "x-api-key", "x-auth-token"} else v)
                    for k, v in st["headers"].items()
                }
    return out


def build_blind_bundle(
    store: Any,
    finding_id: str,
    *,
    run_tier1: bool = True,
) -> Dict[str, Any]:
    """Export a strictly de-narrativized `BlindBundle` for independent `BlindJudge` review.

    ZERO subjective persuasion: strips `title`, `summary`, `impact`, `remediation`,
    `severity_candidate`, `proposed_by`, `hypothesis_id`, and worker prose!
    """
    state = store.load_state()
    finding = state.findings.get(finding_id)
    ensure(finding is not None, f"unknown finding_id: {finding_id!r}")
    assert finding is not None

    tier1_res: Optional[Tier1ReplayResult] = None
    if run_tier1:
        tier1_res = run_tier1_verification(store, finding)

    raw_artifacts: List[Dict[str, Any]] = []
    seen_hashes: Set[str] = set()
    all_hashes = list(finding.artifact_hashes) + (tier1_res.artifact_hashes if tier1_res else [])
    for h in all_hashes:
        if h in seen_hashes:
            continue
        seen_hashes.add(h)
        preview = ""
        if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
            try:
                raw_bytes = store.v4.read_artifact(h)
                preview = redact_sensitive_text(raw_bytes[:4096].decode("utf-8", errors="replace"))
            except Exception:
                preview = "<artifact unavailable>"
        raw_artifacts.append({"hash": h, "redacted_excerpt": preview})

    # Notice: NO title, NO summary, NO impact, NO remediation, NO severity_candidate, NO proposed_by!
    return {
        "finding_id": finding.id,
        "class": finding.finding_class,
        "target": finding.target,
        "claim_kind": finding.claim_kind,
        "claim": finding.claim or "",
        "canonical_claim_hash": finding.canonical_claim_hash(),
        "verification_hash": finding.verification_hash(),
        "verification_spec": _redact_spec_for_blind_bundle(finding.verification),
        "raw_evidence_artifacts": raw_artifacts,
        "tier1_passed": bool(tier1_res.passed) if tier1_res is not None else False,
        "tier1_outcome": tier1_res.outcome if tier1_res is not None else "not_run",
        "tier1_summary": tier1_res.summary if tier1_res is not None else "Tier-1 not executed",
        "negative_control_diff": tier1_res.negative_control_diff if tier1_res is not None else {},
        "judge_contract": "HARD_RULE: If tier1_passed is false, outcome MUST NOT be verified.",
    }


def record_finding_verification(
    store: Any,
    finding_id: str,
    *,
    outcome: str,
    summary: str,
    tier1_result: Optional[Tier1ReplayResult] = None,
    verifier_id: str = "blind-judge",
    verifier_model: Optional[str] = None,
    max_severity: Optional[str] = None,
    repair_hint: Optional[str] = None,
    actor: str = ActorRole.VERIFIER.value,
) -> Dict[str, Any]:
    """Record a Truth Gate #2 `VerificationReceipt`, strictly blocking `!tier1_passed -> verified`."""
    state = store.load_state()
    finding = state.findings.get(finding_id)
    ensure(finding is not None, f"unknown finding_id: {finding_id!r}")
    assert finding is not None

    norm_outcome = str(outcome).strip().lower()
    valid_outcomes = {o.value for o in VerificationOutcome}
    ensure(norm_outcome in valid_outcomes, f"invalid verification outcome: {outcome!r}")

    effective_tier1 = tier1_result
    if norm_outcome == VerificationOutcome.VERIFIED.value:
        if effective_tier1 is None or effective_tier1.verification_hash != finding.verification_hash():
            effective_tier1 = run_tier1_verification(store, finding)
        if not effective_tier1.passed:
            raise KernelError(
                f"Truth Gate #2 violation: cannot mark finding '{finding_id}' verified when "
                f"tier1_passed is False ({effective_tier1.summary})"
            )

    claim_hash = finding.canonical_claim_hash()
    vhash = finding.verification_hash()
    arts = sorted(
        set(finding.artifact_hashes)
        | set(effective_tier1.artifact_hashes if effective_tier1 else [])
    )
    receipt = VerificationReceipt(
        id=f"vr-{finding.id}-{unix_millis()}",
        finding_id=finding.id,
        verifier_id=verifier_id,
        verifier_model=verifier_model,
        verification_hash=vhash,
        claim_hash=claim_hash,
        outcome=norm_outcome,
        summary=summary[:4096],
        repair_hint=repair_hint or (effective_tier1.repair_hint if effective_tier1 else None),
        max_severity=max_severity,
        assurance_level=(
            effective_tier1.assurance_level
            if effective_tier1 is not None
            else VerificationAssurance.DYNAMIC_REPRODUCED.value
        ),
        artifact_hashes=arts,
        verified_at_ms=unix_millis(),
    )

    if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
        new_state = store.v4.append_event(
            {"type": "finding_verified", "receipt": receipt.to_dict()},
            actor=actor,
            actor_id=verifier_id,
        )
    else:
        assert store.v3 is not None
        store.v3.add_lead(
            f"[VERIFICATION:{finding_id}:{norm_outcome}] {summary[:300]}",
            source=verifier_id,
        )
        new_state = store.load_state()

    return {
        "ok": True,
        "finding_id": finding.id,
        "outcome": norm_outcome,
        "finding_status": new_state.findings[finding.id].status if finding.id in new_state.findings else norm_outcome,
        "canonical_claim_hash": claim_hash,
        "verification_hash": vhash,
        "receipt": receipt.to_dict(),
        "revision": new_state.revision,
    }
