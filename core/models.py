"""Unified 4th-generation Holmes domain models (100% schema-aligned with holmes-v4 v4.6).

All dataclasses serialize directly to the exact JSON layouts expected by Rust
`holmes-kernel` (`#[serde(rename_all = "snake_case")]`, tagged enums, optional
field omission, sorted collections) while remaining pure Python 3.10+ stdlib.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

GENESIS_PREV_HASH = "0" * 64
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_REFS = 64
MAX_SUMMARY_BYTES = 512
MAX_TEXT_BYTES = 4096

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class KernelError(Exception):
    """Base error for ledger validation, tamper detection, and schema invariants."""


class RevisionConflictError(KernelError):
    """Optimistic CAS revision mismatch."""

    def __init__(self, expected: Any, actual: Any, message: Optional[str] = None) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(
            message or f"revision conflict: expected {expected!r}, actual {actual!r}"
        )


class TamperDetectedError(KernelError):
    """Hash chain, sequence, or file integrity failure."""


def unix_millis() -> int:
    return int(time.time() * 1000)


def valid_id(value: str) -> bool:
    return isinstance(value, str) and bool(_ID_RE.fullmatch(value))


def valid_hash(value: str) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.fullmatch(value))


def valid_text(value: str, max_bytes: int = MAX_TEXT_BYTES) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return bool(stripped) and len(value.encode("utf-8")) <= max_bytes


def ensure(cond: bool, message: str) -> None:
    if not cond:
        raise KernelError(message)


class LedgerFormat(str, Enum):
    V3 = "v3"
    V4 = "v4"


class ActorRole(str, Enum):
    OPERATOR = "operator"
    RUNTIME = "runtime"
    LEAD = "lead"
    WORKER = "worker"
    STRATEGIST = "strategist"
    CURATOR = "curator"
    VERIFIER = "verifier"


class CaseOperationalState(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    STOPPED = "stopped"


class CaseExecutionPhase(str, Enum):
    ACTIVE = "active"
    BLOCKED_ON_PREREQUISITES = "blocked_on_prerequisites"
    STALLED = "stalled"
    WAITING_ASYNC_OOB = "waiting_async_oob"
    NEEDS_OPERATOR_REVIEW = "needs_operator_review"
    COMPLETED = "completed"
    PAUSED = "paused"
    STOPPED = "stopped"


class CognitiveBasis(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


class ProductModelEntryKind(str, Enum):
    ENTITY = "entity"
    OPERATION = "operation"
    STATE_TRANSITION = "state_transition"
    AUTHORITY_SOURCE = "authority_source"
    TRUST_BOUNDARY = "trust_boundary"
    UNKNOWN = "unknown"


class HypothesisStatus(str, Enum):
    OPEN = "open"
    ACTIVE = "active"
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"
    PARKED = "parked"
    DEAD_END = "dead_end"


class GoalStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    ABANDONED = "abandoned"


class TacticalPhase(str, Enum):
    PHASE1_RECON_AND_KEY_UNLOCK = "phase1_recon_and_key_unlock"
    PHASE2_CORE_IMPACT = "phase2_core_impact"
    PHASE3_PERIMETER_HYGIENE = "phase3_perimeter_hygiene"


class IntentKind(str, Enum):
    EXPLORE = "explore"
    MODULE_MAP = "module_map"
    DEEP_DIVE = "deep_dive"
    DEEP_STRIKE = "deep_strike"
    CHAIN = "chain"
    PROBE_SYNTHESIS = "probe_synthesis"
    VERIFY = "verify"


class SurfaceProfile(str, Enum):
    HTTP_CORE = "http_core"
    BROWSER_DOM = "browser_dom"
    SCRIPT_CRYPTO = "script_crypto"
    WHITEBOX_CODE = "whitebox_code"


class IntentStatus(str, Enum):
    OPEN = "open"
    CLAIMED = "claimed"
    PARKED = "parked"
    HOLD_DEFERRED = "hold_deferred"
    EXHAUSTED = "exhausted"
    COMPLETED = "completed"
    PRUNED = "pruned"
    MERGED = "merged"

    def is_terminal(self) -> bool:
        return self in {
            IntentStatus.COMPLETED,
            IntentStatus.EXHAUSTED,
            IntentStatus.PRUNED,
            IntentStatus.MERGED,
        }


class GapStatus(str, Enum):
    OPEN = "open"
    BRIDGED = "bridged"
    CLOSED = "closed"


class AttemptStatus(str, Enum):
    SCHEDULED = "scheduled"
    CLAIMED = "claimed"
    RUNNING = "running"
    SETTLING = "settling"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    ABORTED = "aborted"
    OUTCOME_UNKNOWN = "outcome_unknown"


class AttemptOutcome(str, Enum):
    COMPLETED = "completed"
    PARKED = "parked"
    ESCALATED = "escalated"
    EXHAUSTED = "exhausted"
    FAILED = "failed"
    ABORTED = "aborted"
    OUTCOME_UNKNOWN = "outcome_unknown"


class AttributionConfidence(str, Enum):
    EXACT = "exact"
    INFERRED = "inferred"


class CoverageEvidenceLevel(str, Enum):
    DISCOVERED = "discovered"
    REQUESTED = "requested"
    REACHED = "reached"
    DIFFERENTIATED = "differentiated"
    RULED_OUT = "ruled_out"
    INCONCLUSIVE = "inconclusive"
    NOT_APPLICABLE = "not_applicable"


class EvidenceRelation(str, Enum):
    OWNER_BASELINE = "owner_baseline"
    ATTACKER = "attacker"
    ANONYMOUS = "anonymous"
    ATTACK = "attack"
    NEGATIVE_CONTROL = "negative_control"
    READBACK = "readback"
    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"

    def is_supporting(self) -> bool:
        return self in {EvidenceRelation.SUPPORTING, EvidenceRelation.ATTACK, EvidenceRelation.READBACK}

    def is_contradicting(self) -> bool:
        return self in {EvidenceRelation.CONTRADICTING, EvidenceRelation.NEGATIVE_CONTROL}


class ExecutionStatus(str, Enum):
    RUNNING = "running"
    PENDING_APPROVAL = "pending_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"


class EndpointSignal(str, Enum):
    ALLOWED = "allowed"
    AUTH_WALL = "auth_wall"
    NOT_FOUND = "not_found"
    CLIENT_ERROR = "client_error"
    SERVER_ERROR = "server_error"
    SOFT404 = "soft404"
    SOFT500 = "soft500"
    WAF_BLOCK = "waf_block"
    DENIED = "denied"
    NEEDS_APPROVAL = "needs_approval"
    TRANSPORT_ERROR = "transport_error"
    DISCOVERED = "discovered"


class FindingClass(str, Enum):
    WEB_API = "web_api"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    AUTHENTICATION_BYPASS = "authentication_bypass"
    INJECTION = "injection"
    SERVER_SIDE_REQUEST_FORGERY = "server_side_request_forgery"
    CROSS_SITE_SCRIPTING = "cross_site_scripting"
    REMOTE_CODE_EXECUTION = "remote_code_execution"
    MEMORY_CORRUPTION = "memory_corruption"
    CRYPTO_PROTOCOL = "crypto_protocol"
    BUSINESS_LOGIC_FLAW = "business_logic_flaw"
    CODE_SUPPLY_CHAIN = "code_supply_chain"
    CLOUD_INFRA_MISCONFIG = "cloud_infra_misconfig"
    MOBILE_FIRMWARE = "mobile_firmware"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    CUSTOM = "custom"


class SeverityCandidate(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(str, Enum):
    CANDIDATE = "candidate"
    VERIFIED = "verified"
    SIGNED = "signed"
    REJECTED = "rejected"


class FindingClaimKind(str, Enum):
    READ = "read"
    MUTATE = "mutate"
    CONFIG = "config"


class VerificationOutcome(str, Enum):
    VERIFIED = "verified"
    FALSIFIED = "falsified"
    INCONCLUSIVE = "inconclusive"
    NEEDS_REPAIR = "needs_repair"
    TIER1_REPLAYED_PENDING_REVIEW = "tier1_replayed_pending_review"
    PENDING_ASYNC_OOB = "pending_async_oob"


class VerificationAssurance(str, Enum):
    DYNAMIC_REPRODUCED = "dynamic_reproduced"
    STATIC_VERIFIED = "static_verified"
    STATIC_CONDITIONAL = "static_conditional"


@dataclass
class VerificationReceipt:
    """Exact Rust `holmes_kernel::model::VerificationReceipt` schema."""

    id: str
    finding_id: str
    verifier_id: str
    outcome: str
    summary: str
    artifact_hashes: List[str]
    verified_at_ms: int
    verifier_model: Optional[str] = None
    verification_hash: Optional[str] = None
    claim_hash: Optional[str] = None
    expired: bool = False
    repair_hint: Optional[str] = None
    max_severity: Optional[str] = None
    assurance_level: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "finding_id": self.finding_id,
            "verifier_id": self.verifier_id,
            "outcome": self.outcome,
            "summary": self.summary,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "verified_at_ms": int(self.verified_at_ms),
        }
        if self.verifier_model is not None:
            out["verifier_model"] = self.verifier_model
        if self.verification_hash is not None:
            out["verification_hash"] = self.verification_hash
        if self.claim_hash is not None:
            out["claim_hash"] = self.claim_hash
        if self.expired:
            out["expired"] = True
        if self.repair_hint is not None:
            out["repair_hint"] = self.repair_hint
        if self.max_severity is not None:
            out["max_severity"] = self.max_severity
        if self.assurance_level is not None:
            out["assurance_level"] = self.assurance_level
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "VerificationReceipt":
        return cls(
            id=str(d["id"]),
            finding_id=str(d["finding_id"]),
            verifier_id=str(d.get("verifier_id", "verifier")),
            outcome=str(d.get("outcome", VerificationOutcome.INCONCLUSIVE.value)),
            summary=str(d.get("summary", "")),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            verified_at_ms=int(d.get("verified_at_ms", 0)),
            verifier_model=d.get("verifier_model"),
            verification_hash=d.get("verification_hash"),
            claim_hash=d.get("claim_hash"),
            expired=bool(d.get("expired", False)),
            repair_hint=d.get("repair_hint"),
            max_severity=d.get("max_severity"),
            assurance_level=d.get("assurance_level"),
        )


def verification_canonical_hash(spec: Dict[str, Any]) -> str:
    """BLAKE3 digest matching `VerificationSpec::canonical_hash`."""
    import json
    from .ledger.blake3_pure import blake3_hex

    raw = json.dumps(spec, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return blake3_hex(raw)


_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*:\s*)(?:bearer\s+)?[^\r\n\"',}]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-(?:api|auth|access|session)[-_]?(?:key|token|id)\s*:\s*)[^\r\n\"',}]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{10,}"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b((?:password|passwd|secret|api_key|apikey|access_token|session_id)\s*[:=]\s*\"?)[^\"'\s,&}\r\n]{4,}"), r"\1[REDACTED]"),
)


def redact_sensitive_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Deterministically scrub credentials, tokens, cookies, and explicit vault secrets."""
    out = str(text or "")
    for secret in extra_secrets:
        s = str(secret or "")
        if len(s) >= 6 and s in out:
            out = out.replace(s, "[REDACTED_SECRET]")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def has_inline_credentials(text: str) -> bool:
    """Return True if `text` contains inline tokens, auth headers, cookies, or secrets."""
    s = str(text or "")
    if not s:
        return False
    for pat, _ in _REDACT_PATTERNS:
        if pat.search(s):
            return True
    return False


class NoteKind(str, Enum):
    STRATEGY = "strategy"
    MODELING = "modeling"
    OPERATOR_HINT = "operator_hint"
    INTENT_CALIBRATION = "intent_calibration"
    LEARNING = "learning"


class DeferralKind(str, Enum):
    DEPRIORITIZED = "deprioritized"
    DEFERRED = "deferred"
    STALLED = "stalled"


class System1IntentOrigin(str, Enum):
    TIER0_SEED_RECON = "tier0_seed_recon"
    EPOCH_SURFACE_RECON = "epoch_surface_recon"
    ANOMALY_DEEP_STRIKE = "anomaly_deep_strike"
    CAPABILITY_UNLOCK_STRIKE = "capability_unlock_strike"
    ERROR_ORACLE_FAST_VERIFY = "error_oracle_fast_verify"
    KERNEL_AUTO_BRIDGED_GAP_CHAIN = "kernel_auto_bridged_gap_chain"
    PERIMETER_CIRCUIT_BREAKER = "perimeter_circuit_breaker"
    VERIFIED_BYPASS_CHAIN = "verified_bypass_chain"
    COMPLETION_SWEEP = "completion_sweep"


class OpaqueBlockerKind(str, Enum):
    AUTH_401_EXPIRED = "auth_401_expired"
    REDIRECT_3XX_LOGIN = "redirect_3xx_login"
    CSRF_OR_SIGNATURE = "csrf_or_signature"
    WAF_OR_RATE_LIMIT = "waf_or_rate_limit"
    SOFT_404_OR_FAULT = "soft_404_or_fault"
    TRANSPORT_TIMEOUT = "transport_timeout"
    ENCRYPTED_PAYLOAD = "encrypted_payload"
    BLIND_ASYNC = "blind_async"
    MISSING_OWNER_CONTROL = "missing_owner_control"
    UNKNOWN_DIALECT = "unknown_dialect"


class DenialKind(str, Enum):
    OUT_OF_SCOPE = "out_of_scope"
    POLICY_DENIED = "policy_denied"
    DESTRUCTIVE_BLOCKED = "destructive_blocked"
    SMS_BLOCKED = "sms_blocked"
    APPROVAL_REQUIRED = "approval_required"
    CLEAN_ROOM_LEAK = "clean_room_leak"


class RiskCoverageOutcome(str, Enum):
    """Exact Rust `holmes_kernel::model::RiskCoverageOutcome` serde variants."""

    REPORTED = "reported"
    NO_ISSUE_OBSERVED = "no_issue_observed"
    RULED_OUT = "ruled_out"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_FOLLOW_UP = "needs_follow_up"


class CapabilityVerificationStage(str, Enum):
    CANDIDATE = "candidate"
    VERIFIED = "verified"
    REVOKED = "revoked"
    EXPIRED = "expired"


STANDARD_CAPABILITY_FAMILIES: Set[str] = {
    "auth_session",
    "admin_privilege",
    "request_signer",
    "cipher_info_leak",
    "ssrf_pivot",
    "arbitrary_file_read",
    "sql_injection",
    "code_execution",
    "workflow_handle",
    "client_identity_or_filter_bypass",
    "cross_tenant_state_write",
    "path_normalization_bypass",
}


@dataclass(frozen=True)
class CapabilityFamily:
    """Strongly-typed capability family (`#[serde(tag = "family", content = "name")]`).

    Hard invariant: `request_signer` and `cipher_info_leak` are strictly disjoint.
    """

    family: str
    name: Optional[str] = None

    def canonical_key(self) -> str:
        if self.family == "custom":
            return f"custom:{(self.name or '').strip().lower()}"
        return self.family

    def to_dict(self) -> Dict[str, Any]:
        if self.family == "custom":
            return {"family": "custom", "name": str(self.name or "")}
        return {"family": self.family}

    @classmethod
    def parse(cls, value: Any) -> "CapabilityFamily":
        if isinstance(value, CapabilityFamily):
            return value
        if isinstance(value, dict):
            fam = str(value.get("family", "")).strip().lower()
            if fam == "custom":
                return cls(family="custom", name=str(value.get("name", "")))
            if fam in STANDARD_CAPABILITY_FAMILIES:
                return cls(family=fam)
            return cls(family="custom", name=fam or str(value.get("name", "")))
        raw = str(value or "").strip().lower()
        if raw in STANDARD_CAPABILITY_FAMILIES:
            return cls(family=raw)
        if raw.startswith("custom:"):
            return cls(family="custom", name=raw.split(":", 1)[1])
        return cls(family="custom", name=raw)


@dataclass
class TargetScope:
    """Exact Rust `TargetScope` (`#[serde(tag = "scope_kind", rename_all = "snake_case")]`)."""

    scope_kind: str
    origin: Optional[str] = None
    path_prefix: Optional[str] = None
    origins: List[str] = field(default_factory=list)
    target: Optional[str] = None
    raw_target: Optional[str] = None

    @classmethod
    def exact_origin(cls, origin: str, path_prefix: Optional[str] = None) -> "TargetScope":
        return cls(
            scope_kind="exact_origin",
            origin=origin.strip().rstrip("/"),
            path_prefix=path_prefix,
        )

    @classmethod
    def origin_set(cls, origins: Sequence[str]) -> "TargetScope":
        return cls(
            scope_kind="origin_set",
            origins=sorted({str(o).strip().rstrip("/") for o in origins if str(o).strip()}),
        )

    @classmethod
    def internal_host_or_cidr(cls, target: str) -> "TargetScope":
        return cls(scope_kind="internal_host_or_cidr", target=target.strip())

    @classmethod
    def legacy_target_string(cls, raw_target: str) -> "TargetScope":
        return cls(scope_kind="legacy_target_string", raw_target=raw_target.strip())

    def to_dict(self) -> Dict[str, Any]:
        if self.scope_kind == "exact_origin":
            out: Dict[str, Any] = {
                "scope_kind": "exact_origin",
                "origin": (self.origin or "").strip().rstrip("/"),
            }
            if self.path_prefix is not None:
                out["path_prefix"] = self.path_prefix
            return out
        if self.scope_kind == "origin_set":
            return {
                "scope_kind": "origin_set",
                "origins": sorted({str(o).strip().rstrip("/") for o in self.origins if str(o).strip()}),
            }
        if self.scope_kind == "internal_host_or_cidr":
            return {
                "scope_kind": "internal_host_or_cidr",
                "target": (self.target or "").strip(),
            }
        return {
            "scope_kind": "legacy_target_string",
            "raw_target": (self.raw_target or "").strip(),
        }

    @classmethod
    def from_dict(cls, d: Any) -> "TargetScope":
        if isinstance(d, TargetScope):
            return d
        sk = str(d.get("scope_kind", "legacy_target_string"))
        if sk == "exact_origin":
            return cls.exact_origin(str(d.get("origin", "")), d.get("path_prefix"))
        if sk == "origin_set":
            return cls.origin_set(list(d.get("origins") or []))
        if sk == "internal_host_or_cidr":
            return cls.internal_host_or_cidr(str(d.get("target", "")))
        return cls.legacy_target_string(str(d.get("raw_target", d.get("target", "*"))))


@dataclass
class CapabilityPredicate:
    """Single capability predicate inside a conjunctive `PrerequisiteSet`."""

    family: CapabilityFamily
    target_scope: Optional[TargetScope] = None
    required_attributes: Dict[str, str] = field(default_factory=dict)
    require_verified: bool = True

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "family": self.family.to_dict(),
            "require_verified": bool(self.require_verified),
        }
        if self.target_scope is not None:
            out["target_scope"] = self.target_scope.to_dict()
        if self.required_attributes:
            out["required_attributes"] = {
                str(k): str(v) for k, v in sorted(self.required_attributes.items())
            }
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "CapabilityPredicate":
        if isinstance(d, CapabilityPredicate):
            return d
        return cls(
            family=CapabilityFamily.parse(d["family"]),
            target_scope=TargetScope.from_dict(d["target_scope"]) if d.get("target_scope") else None,
            required_attributes={
                str(k): str(v) for k, v in (d.get("required_attributes") or {}).items()
            },
            require_verified=bool(d.get("require_verified", True)),
        )


@dataclass
class CapabilityYieldSpec:
    """Candidate producer yield declared on an `Intent` (NEVER treated as satisfied)."""

    family: CapabilityFamily
    target_scope: Optional[TargetScope] = None
    attributes: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"family": self.family.to_dict()}
        if self.target_scope is not None:
            out["target_scope"] = self.target_scope.to_dict()
        if self.attributes:
            out["attributes"] = {str(k): str(v) for k, v in sorted(self.attributes.items())}
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "CapabilityYieldSpec":
        if isinstance(d, CapabilityYieldSpec):
            return d
        return cls(
            family=CapabilityFamily.parse(d["family"]),
            target_scope=TargetScope.from_dict(d["target_scope"]) if d.get("target_scope") else None,
            attributes={str(k): str(v) for k, v in (d.get("attributes") or {}).items()},
        )


@dataclass
class PrerequisiteSet:
    """Conjunctive (`AND`) capability prerequisite set."""

    all_of: List[CapabilityPredicate] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not self.all_of

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if self.all_of:
            out["all_of"] = [p.to_dict() for p in self.all_of]
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "PrerequisiteSet":
        if isinstance(d, PrerequisiteSet):
            return d
        if not d:
            return cls()
        return cls(all_of=[CapabilityPredicate.from_dict(p) for p in d.get("all_of") or []])


@dataclass
class CapabilityContract:
    """Strongly-typed capability contract bound to a `Primitive` (V4 `CapabilityContract`)."""

    family: CapabilityFamily
    target_scope: TargetScope
    verified: bool = False
    credential_epoch: int = 0
    attributes: Dict[str, str] = field(default_factory=dict)
    material_ref: Optional[Dict[str, Any]] = None
    expires_at_ms: Optional[int] = None
    layer: Optional[str] = None
    principal: Optional[str] = None
    verification_stage: Optional[str] = None
    proof_kind: Optional[str] = None
    proof_artifacts: List[str] = field(default_factory=list)
    tactical_recipe: Optional[str] = None
    revoked_reason: Optional[str] = None
    created_by_actor: Optional[str] = None
    created_at_revision: int = 0

    def effective_stage(self) -> str:
        if self.verification_stage:
            return self.verification_stage
        return (
            CapabilityVerificationStage.VERIFIED.value
            if self.verified
            else CapabilityVerificationStage.CANDIDATE.value
        )

    def is_epoch_bound(self) -> bool:
        if self.principal is not None:
            return True
        return self.family.family in {"auth_session", "admin_privilege", "workflow_handle"}

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "family": self.family.to_dict(),
            "target_scope": self.target_scope.to_dict(),
            "verified": bool(self.verified),
            "credential_epoch": int(self.credential_epoch),
        }
        if self.attributes:
            out["attributes"] = {str(k): str(v) for k, v in sorted(self.attributes.items())}
        if self.material_ref is not None:
            out["material_ref"] = dict(self.material_ref)
        if self.expires_at_ms is not None:
            out["expires_at_ms"] = int(self.expires_at_ms)
        if self.layer is not None:
            out["layer"] = self.layer
        if self.principal is not None:
            out["principal"] = self.principal
        if self.verification_stage is not None:
            out["verification_stage"] = self.verification_stage
        if self.proof_kind is not None:
            out["proof_kind"] = self.proof_kind
        if self.proof_artifacts:
            out["proof_artifacts"] = sorted(set(self.proof_artifacts))
        if self.tactical_recipe is not None:
            out["tactical_recipe"] = self.tactical_recipe
        if self.revoked_reason is not None:
            out["revoked_reason"] = self.revoked_reason
        if self.created_by_actor is not None:
            out["created_by_actor"] = self.created_by_actor
        if self.created_at_revision:
            out["created_at_revision"] = int(self.created_at_revision)
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "CapabilityContract":
        if isinstance(d, CapabilityContract):
            return d
        return cls(
            family=CapabilityFamily.parse(d["family"]),
            target_scope=TargetScope.from_dict(d["target_scope"]),
            verified=bool(d.get("verified", False)),
            credential_epoch=int(d.get("credential_epoch", 0)),
            attributes={str(k): str(v) for k, v in (d.get("attributes") or {}).items()},
            material_ref=dict(d["material_ref"]) if d.get("material_ref") else None,
            expires_at_ms=d.get("expires_at_ms"),
            layer=d.get("layer"),
            principal=d.get("principal"),
            verification_stage=d.get("verification_stage"),
            proof_kind=d.get("proof_kind"),
            proof_artifacts=sorted(set(d.get("proof_artifacts") or [])),
            tactical_recipe=d.get("tactical_recipe"),
            revoked_reason=d.get("revoked_reason"),
            created_by_actor=d.get("created_by_actor"),
            created_at_revision=int(d.get("created_at_revision", 0)),
        )


@dataclass
class CrossOriginTrustEdge:
    """Scope-bounded 1-hop cross-origin trust edge (`#[serde(tag = "trust_kind")]`)."""

    trust_kind: str
    idp_origin: Optional[str] = None
    relying_origins: List[str] = field(default_factory=list)
    issuer_origin: Optional[str] = None
    storage_origin: Optional[str] = None
    sink_op: Optional[Dict[str, Any]] = None
    reachable_targets: List[str] = field(default_factory=list)
    boundary_id: Optional[str] = None
    member_origins: List[str] = field(default_factory=list)

    def referenced_external_origins(self) -> List[str]:
        origins: List[str] = []
        if self.trust_kind == "idp_to_relying_party":
            if self.idp_origin:
                origins.append(self.idp_origin)
            origins.extend(self.relying_origins)
        elif self.trust_kind == "presigned_storage":
            if self.issuer_origin:
                origins.append(self.issuer_origin)
            if self.storage_origin:
                origins.append(self.storage_origin)
        elif self.trust_kind == "shared_auth_boundary":
            origins.extend(self.member_origins)
        elif self.trust_kind == "ssrf_reachability":
            if isinstance(self.sink_op, dict) and self.sink_op.get("origin"):
                origins.append(str(self.sink_op["origin"]))
        return [o.strip().rstrip("/") for o in origins if o and o.strip()]

    def to_dict(self) -> Dict[str, Any]:
        if self.trust_kind == "idp_to_relying_party":
            return {
                "trust_kind": "idp_to_relying_party",
                "idp_origin": (self.idp_origin or "").strip().rstrip("/"),
                "relying_origins": sorted({o.strip().rstrip("/") for o in self.relying_origins if o.strip()}),
            }
        if self.trust_kind == "presigned_storage":
            return {
                "trust_kind": "presigned_storage",
                "issuer_origin": (self.issuer_origin or "").strip().rstrip("/"),
                "storage_origin": (self.storage_origin or "").strip().rstrip("/"),
            }
        if self.trust_kind == "ssrf_reachability":
            return {
                "trust_kind": "ssrf_reachability",
                "sink_op": dict(self.sink_op or {}),
                "reachable_targets": list(self.reachable_targets),
            }
        return {
            "trust_kind": "shared_auth_boundary",
            "boundary_id": str(self.boundary_id or "boundary"),
            "member_origins": sorted({o.strip().rstrip("/") for o in self.member_origins if o.strip()}),
        }

    @classmethod
    def from_dict(cls, d: Any) -> "CrossOriginTrustEdge":
        if isinstance(d, CrossOriginTrustEdge):
            return d
        tk = str(d.get("trust_kind", "shared_auth_boundary"))
        return cls(
            trust_kind=tk,
            idp_origin=d.get("idp_origin"),
            relying_origins=sorted(set(d.get("relying_origins") or [])),
            issuer_origin=d.get("issuer_origin"),
            storage_origin=d.get("storage_origin"),
            sink_op=dict(d["sink_op"]) if d.get("sink_op") else None,
            reachable_targets=list(d.get("reachable_targets") or []),
            boundary_id=d.get("boundary_id"),
            member_origins=sorted(set(d.get("member_origins") or [])),
        )


@dataclass
class RiskCoverageEntry:
    """2D Empirical Risk Coverage Ledger entry (`RiskCoverageEntry` in Rust)."""

    surface_key: str
    risk_area: str
    outcome: str = RiskCoverageOutcome.NO_ISSUE_OBSERVED.value
    reason: str = ""
    artifact_hashes: List[str] = field(default_factory=list)
    finding_id: Optional[str] = None
    owner_control_artifact_hash: Optional[str] = None
    readback_artifact_hash: Optional[str] = None
    inferred_guard_mechanism: Optional[str] = None
    recorded_by: str = "host-agent"
    updated_at_revision: int = 0

    def canonical_key(self) -> str:
        return f"{self.surface_key.strip()}#{self.risk_area.strip().lower()}"

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "surface_key": self.surface_key,
            "risk_area": self.risk_area,
            "outcome": self.outcome,
            "reason": self.reason,
            "recorded_by": self.recorded_by,
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.artifact_hashes:
            out["artifact_hashes"] = sorted(set(self.artifact_hashes))
        if self.finding_id is not None:
            out["finding_id"] = self.finding_id
        if self.owner_control_artifact_hash is not None:
            out["owner_control_artifact_hash"] = self.owner_control_artifact_hash
        if self.readback_artifact_hash is not None:
            out["readback_artifact_hash"] = self.readback_artifact_hash
        if self.inferred_guard_mechanism is not None:
            out["inferred_guard_mechanism"] = self.inferred_guard_mechanism
        return out

    @classmethod
    def from_dict(cls, d: Any) -> "RiskCoverageEntry":
        if isinstance(d, RiskCoverageEntry):
            return d
        return cls(
            surface_key=str(d.get("surface_key", "")),
            risk_area=str(d.get("risk_area", "")),
            outcome=str(d.get("outcome", RiskCoverageOutcome.NO_ISSUE_OBSERVED.value)),
            reason=str(d.get("reason", "")),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            finding_id=d.get("finding_id"),
            owner_control_artifact_hash=d.get("owner_control_artifact_hash"),
            readback_artifact_hash=d.get("readback_artifact_hash"),
            inferred_guard_mechanism=d.get("inferred_guard_mechanism"),
            recorded_by=str(d.get("recorded_by", "")),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class AttemptSettlementCommit:
    """Single-event atomic worker attempt settlement payload (`AttemptSettlementCommit`)."""

    attempt_id: str
    intent_id: str
    lease_owner: str
    intent_after: "Intent"
    attempt_outcome: str = AttemptOutcome.COMPLETED.value
    usage: Dict[str, int] = field(
        default_factory=lambda: {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "total_tokens": 0,
        }
    )
    tool_call_count: int = 0
    capsule_hash: Optional[str] = None
    risk_coverage: List[RiskCoverageEntry] = field(default_factory=list)
    axes_evaluated: List[Any] = field(default_factory=list)
    dead_ends: List["DeadEnd"] = field(default_factory=list)
    gaps: List["Gap"] = field(default_factory=list)
    deferred_directions: List["DeferredDirection"] = field(default_factory=list)
    blocked_edges: List[Dict[str, Any]] = field(default_factory=list)
    anomaly_leads: List["AnomalyLead"] = field(default_factory=list)
    recon_notes: List["CognitionNote"] = field(default_factory=list)
    evidence_links: List["EvidenceLink"] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "attempt_id": self.attempt_id,
            "intent_id": self.intent_id,
            "lease_owner": self.lease_owner,
            "intent_after": self.intent_after.to_dict(),
            "attempt_outcome": self.attempt_outcome,
            "usage": dict(self.usage),
            "tool_call_count": int(self.tool_call_count),
        }
        if self.capsule_hash is not None:
            out["capsule_hash"] = self.capsule_hash
        if self.risk_coverage:
            out["risk_coverage"] = [rc.to_dict() for rc in self.risk_coverage]
        if self.axes_evaluated:
            out["axes_evaluated"] = list(self.axes_evaluated)
        if self.dead_ends:
            out["dead_ends"] = [de.to_dict() for de in self.dead_ends]
        if self.gaps:
            out["gaps"] = [g.to_dict() for g in self.gaps]
        if self.deferred_directions:
            out["deferred_directions"] = [dd.to_dict() for dd in self.deferred_directions]
        if self.blocked_edges:
            out["blocked_edges"] = list(self.blocked_edges)
        if self.anomaly_leads:
            out["anomaly_leads"] = [al.to_dict() for al in self.anomaly_leads]
        if self.recon_notes:
            out["recon_notes"] = [n.to_dict() for n in self.recon_notes]
        if self.evidence_links:
            out["evidence_links"] = [el.to_dict() for el in self.evidence_links]
        return out


def _omit_none(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


def target_spec_canonical_key(spec: Dict[str, Any]) -> str:
    kind = spec.get("kind", "")
    if kind == "organization":
        return f"org:{spec.get('id', '')}"
    if kind == "domain_wildcard":
        return f"wildcard:{spec.get('pattern', '').strip().lower()}"
    if kind == "web_origin":
        return spec.get("origin", "").strip().rstrip("/")
    if kind == "host_port":
        host = spec.get("host", "").strip().lower()
        port = spec.get("port")
        return f"host:{host}:{port}" if port is not None else f"host:{host}"
    if kind == "cidr":
        return f"cidr:{spec.get('cidr', '').strip()}"
    if kind == "repo_path":
        return f"repo:{spec.get('id', '')}"
    if kind == "binary_file":
        return f"binary:{spec.get('id', '')}"
    if kind == "container_lab":
        return f"lab:{spec.get('id', '')}"
    return str(spec)


def default_boundary_policy() -> Dict[str, Any]:
    """Exact serde-compatible default `BoundaryPolicy` matching Rust `holmes-kernel`."""
    return {
        "sandbox": {"mode": "local_workspace"},
        "risk_rules": {
            "credential_use": "auto",
            "destructive_op": "deny",
            "exploit_delivery": "approve",
            "local_analysis": "auto",
            "network_read": "auto",
            "network_write": "auto",
            "osint_query": "auto",
            "out_of_scope_egress": "deny",
        },
        "approved_patterns": [],
        "max_concurrent_workers": 4,
        "auto_promote_high_confidence_assets": False,
        "osint_allowed_hosts": [
            "crt.sh",
            "dns.google",
            "cloudflare-dns.com",
            "rdap.verisign.com",
            "rdap.iana.org",
            "api.hackertarget.com",
            "urlscan.io",
            "otx.alienvault.com",
            "api.certspotter.com",
            "web.archive.org",
        ],
        "web_intel": {
            "enabled": False,
            "allowed_hosts": [],
            "allow_local_exec_after_intel": False,
        },
        "ignore_risk_approvals": False,
        "mission_mode": "autonomous",
        "enable_sandbox_proxy": True,
        "isolate_case_scope": False,
        "allow_http_race": False,
        "accept_pending_async_oob_risk": False,
        "auto_pause_when_operator_blocked": False,
    }


def capability_matches(provided: str, required: str) -> bool:
    """Port of `holmes_kernel::cognition::capability_matches`."""
    p = (provided or "").strip().lower()
    r = (required or "").strip().lower()
    if not p or not r:
        return False
    if p == r:
        return True

    def split_tokens(s: str) -> List[str]:
        return [t for t in re.split(r"[^a-z0-9]+", s) if t]

    p_tokens = split_tokens(p)
    r_tokens = split_tokens(r)
    if r_tokens and all(rt in p_tokens for rt in r_tokens):
        return True
    if p_tokens and len(p) >= 4 and not any(c.isspace() for c in p) and all(
        pt in r_tokens for pt in p_tokens
    ):
        return True

    def family(tokens: List[str]) -> Optional[str]:
        tset = set(tokens)
        if tset & {
            "auth", "authenticated", "session", "cookie", "cookies",
            "jwt", "sso", "login", "bearer", "oauth", "oidc",
        }:
            return "auth_session"
        if tset & {"admin", "privilege", "privileged", "superuser", "rbac", "staff", "root"}:
            return "admin_privilege"
        if (tset & {"ssrf", "intranet", "metadata"}) or (
            "internal" in tset and bool(tset & {"http", "exec", "url"})
        ):
            return "ssrf_pivot"
        if (tset & {"lfi", "traversal"}) or (
            {"file", "read"} <= tset or {"arbitrary", "read"} <= tset
        ):
            return "file_read"
        if tset & {
            "sign", "signer", "signing", "signature", "hmac", "checksum",
            "cipher", "aes", "rsa", "crypto", "encrypt", "decrypt",
        }:
            return "request_signer"
        if ("sqli" in tset) or (
            "sql" in tset and bool(tset & {"inject", "injection", "boolean", "blind"})
        ):
            return "sql_injection"
        if (tset & {"rce", "deserialization", "deserialize"}) or (
            bool(tset & {"cmd", "command", "code"})
            and bool(tset & {"exec", "execution", "inject", "injection"})
        ):
            return "code_execution"
        return None

    fp = family(p_tokens)
    fr = family(r_tokens)
    return fp is not None and fp == fr


def is_target_scoped_capability(kind_or_cap: str) -> bool:
    return (
        capability_matches(kind_or_cap, "auth_session")
        or capability_matches(kind_or_cap, "admin_privilege")
        or capability_matches(kind_or_cap, "request_signer")
    )


@dataclass
class VersionedObjectRef:
    object_id: str
    version: int

    def to_dict(self) -> Dict[str, Any]:
        return {"object_id": self.object_id, "version": int(self.version)}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "VersionedObjectRef":
        return cls(object_id=str(d["object_id"]), version=int(d["version"]))


@dataclass
class StaleReference:
    owner_kind: str
    owner_id: str
    referenced_kind: str
    referenced_id: str
    referenced_version: int
    current_version: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "owner_kind": self.owner_kind,
            "owner_id": self.owner_id,
            "referenced_kind": self.referenced_kind,
            "referenced_id": self.referenced_id,
            "referenced_version": int(self.referenced_version),
            "current_version": int(self.current_version),
        }


@dataclass
class ProductModelEntry:
    id: str
    kind: str
    statement: str
    basis: str = CognitiveBasis.INFERRED.value
    artifact_hashes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "statement": self.statement,
            "basis": self.basis,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ProductModelEntry":
        return cls(
            id=str(d["id"]),
            kind=str(d["kind"]),
            statement=str(d["statement"]),
            basis=str(d.get("basis", CognitiveBasis.INFERRED.value)),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
        )


@dataclass
class ProductModel:
    id: str
    target: str
    version: int
    entries: List[ProductModelEntry]
    updated_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"product model id is invalid: {self.id!r}")
        ensure(valid_text(self.target, 256), "product model target is invalid")
        ensure(self.version >= 1, "product model version must be >= 1")
        ensure(1 <= len(self.entries) <= 128, "product model needs 1..=128 entries")
        seen: Set[str] = set()
        for e in self.entries:
            ensure(valid_id(e.id), f"product model entry id invalid: {e.id!r}")
            ensure(e.id not in seen, f"duplicate product model entry id: {e.id}")
            seen.add(e.id)
            ensure(valid_text(e.statement, MAX_TEXT_BYTES), "entry statement invalid")
            for h in e.artifact_hashes:
                ensure(valid_hash(h), f"malformed artifact hash: {h!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "version": int(self.version),
            "entries": [e.to_dict() for e in self.entries],
            "updated_at_revision": int(self.updated_at_revision),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ProductModel":
        return cls(
            id=str(d["id"]),
            target=str(d["target"]),
            version=int(d.get("version", 1)),
            entries=[ProductModelEntry.from_dict(e) for e in d.get("entries") or []],
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class Invariant:
    id: str
    target: str
    version: int
    product_model_ref: VersionedObjectRef
    statement: str
    requirement_source: Dict[str, Any] = field(
        default_factory=lambda: {"kind": "inferred_expectation"}
    )
    subjects: List[str] = field(default_factory=list)
    conditions: List[str] = field(default_factory=list)
    artifact_hashes: List[str] = field(default_factory=list)
    updated_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"invariant id invalid: {self.id!r}")
        ensure(valid_text(self.target, 256), "invariant target invalid")
        ensure(self.version >= 1, "invariant version must be >= 1")
        ensure(
            valid_id(self.product_model_ref.object_id) and self.product_model_ref.version >= 1,
            "invariant product_model_ref invalid",
        )
        ensure(valid_text(self.statement, MAX_TEXT_BYTES), "invariant statement invalid")
        for h in self.artifact_hashes:
            ensure(valid_hash(h), f"malformed invariant artifact hash: {h!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "version": int(self.version),
            "product_model_ref": self.product_model_ref.to_dict(),
            "subjects": list(self.subjects),
            "statement": self.statement,
            "conditions": list(self.conditions),
            "requirement_source": dict(self.requirement_source),
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "updated_at_revision": int(self.updated_at_revision),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Invariant":
        return cls(
            id=str(d["id"]),
            target=str(d["target"]),
            version=int(d.get("version", 1)),
            product_model_ref=VersionedObjectRef.from_dict(d["product_model_ref"]),
            subjects=list(d.get("subjects") or []),
            statement=str(d["statement"]),
            conditions=list(d.get("conditions") or []),
            requirement_source=dict(
                d.get("requirement_source") or {"kind": "inferred_expectation"}
            ),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class ImplementationAssumption:
    id: str
    target: str
    version: int
    invariant_ref: VersionedObjectRef
    statement: str
    basis: str = CognitiveBasis.INFERRED.value
    artifact_hashes: List[str] = field(default_factory=list)
    updated_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "version": int(self.version),
            "invariant_ref": self.invariant_ref.to_dict(),
            "statement": self.statement,
            "basis": self.basis,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "updated_at_revision": int(self.updated_at_revision),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ImplementationAssumption":
        return cls(
            id=str(d["id"]),
            target=str(d["target"]),
            version=int(d.get("version", 1)),
            invariant_ref=VersionedObjectRef.from_dict(d["invariant_ref"]),
            statement=str(d["statement"]),
            basis=str(d.get("basis", CognitiveBasis.INFERRED.value)),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class EvidenceLink:
    attempt_id: str
    execution_id: str
    artifact_hash: str
    relation: str
    subject: Dict[str, Any]
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "attempt_id": self.attempt_id,
            "execution_id": self.execution_id,
            "artifact_hash": self.artifact_hash,
            "relation": self.relation,
            "subject": dict(self.subject),
        }
        if self.note is not None:
            out["note"] = self.note
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "EvidenceLink":
        return cls(
            attempt_id=str(d.get("attempt_id", "")),
            execution_id=str(d.get("execution_id", "")),
            artifact_hash=str(d.get("artifact_hash", "")),
            relation=str(d.get("relation", EvidenceRelation.SUPPORTING.value)),
            subject=dict(d.get("subject") or {}),
            note=d.get("note"),
        )


@dataclass
class Hypothesis:
    id: str
    target: str
    title: str
    mechanism: str
    status: str = HypothesisStatus.OPEN.value
    conditions: List[str] = field(default_factory=list)
    competing_hypothesis_ids: List[str] = field(default_factory=list)
    expected_observations: List[str] = field(default_factory=list)
    falsification_conditions: List[str] = field(default_factory=list)
    product_model_ref: Optional[VersionedObjectRef] = None
    invariant_ref: Optional[VersionedObjectRef] = None
    assumption_ref: Optional[VersionedObjectRef] = None
    supporting_artifacts: List[str] = field(default_factory=list)
    contrary_artifacts: List[str] = field(default_factory=list)
    deep_required: bool = False
    updated_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"hypothesis id invalid: {self.id!r}")
        ensure(valid_text(self.target, 256), "hypothesis target invalid")
        ensure(valid_text(self.title, 256), "hypothesis title invalid")
        ensure(valid_text(self.mechanism, MAX_TEXT_BYTES), "hypothesis mechanism invalid")
        for h in list(self.supporting_artifacts) + list(self.contrary_artifacts):
            ensure(valid_hash(h), f"hypothesis artifact hash malformed: {h!r}")

    def validate_evidence_backing(self, evidence_links: Sequence[EvidenceLink]) -> None:
        if self.status == HypothesisStatus.SUPPORTED.value:
            has_link = any(
                l.subject.get("kind") == "hypothesis"
                and l.subject.get("id") == self.id
                and l.relation in {
                    EvidenceRelation.SUPPORTING.value,
                    EvidenceRelation.ATTACK.value,
                    EvidenceRelation.READBACK.value,
                }
                for l in evidence_links
            )
            ensure(
                bool(self.supporting_artifacts) or has_link,
                f"Supported hypothesis '{self.id}' requires supporting artifact or EvidenceLink",
            )
        elif self.status == HypothesisStatus.REFUTED.value:
            has_link = any(
                l.subject.get("kind") == "hypothesis"
                and l.subject.get("id") == self.id
                and l.relation in {
                    EvidenceRelation.CONTRADICTING.value,
                    EvidenceRelation.NEGATIVE_CONTROL.value,
                }
                for l in evidence_links
            )
            ensure(
                bool(self.contrary_artifacts) or has_link,
                f"Refuted hypothesis '{self.id}' requires contrary artifact or Contradicting/NegativeControl EvidenceLink",
            )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "target": self.target,
            "title": self.title,
            "mechanism": self.mechanism,
            "conditions": list(self.conditions),
            "status": self.status,
            "competing_hypothesis_ids": sorted(set(self.competing_hypothesis_ids)),
            "expected_observations": list(self.expected_observations),
            "falsification_conditions": list(self.falsification_conditions),
            "supporting_artifacts": sorted(set(self.supporting_artifacts)),
            "contrary_artifacts": sorted(set(self.contrary_artifacts)),
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.product_model_ref is not None:
            out["product_model_ref"] = self.product_model_ref.to_dict()
        if self.invariant_ref is not None:
            out["invariant_ref"] = self.invariant_ref.to_dict()
        if self.assumption_ref is not None:
            out["assumption_ref"] = self.assumption_ref.to_dict()
        if self.deep_required:
            out["deep_required"] = True
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Hypothesis":
        return cls(
            id=str(d["id"]),
            target=str(d["target"]),
            title=str(d["title"]),
            mechanism=str(d["mechanism"]),
            conditions=list(d.get("conditions") or []),
            status=str(d.get("status", HypothesisStatus.OPEN.value)),
            competing_hypothesis_ids=sorted(set(d.get("competing_hypothesis_ids") or [])),
            expected_observations=list(d.get("expected_observations") or []),
            falsification_conditions=list(d.get("falsification_conditions") or []),
            product_model_ref=(
                VersionedObjectRef.from_dict(d["product_model_ref"])
                if d.get("product_model_ref")
                else None
            ),
            invariant_ref=(
                VersionedObjectRef.from_dict(d["invariant_ref"])
                if d.get("invariant_ref")
                else None
            ),
            assumption_ref=(
                VersionedObjectRef.from_dict(d["assumption_ref"])
                if d.get("assumption_ref")
                else None
            ),
            supporting_artifacts=sorted(set(d.get("supporting_artifacts") or [])),
            contrary_artifacts=sorted(set(d.get("contrary_artifacts") or [])),
            deep_required=bool(d.get("deep_required", False)),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class Goal:
    id: str
    title: str
    status: str = GoalStatus.OPEN.value
    parent_id: Optional[str] = None
    target: Optional[str] = None
    assigned_to: Optional[str] = None
    priority: int = 0
    created_by_role: Optional[str] = None
    updated_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "priority": int(self.priority),
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.parent_id is not None:
            out["parent_id"] = self.parent_id
        if self.target is not None:
            out["target"] = self.target
        if self.assigned_to is not None:
            out["assigned_to"] = self.assigned_to
        if self.created_by_role is not None:
            out["created_by_role"] = self.created_by_role
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Goal":
        return cls(
            id=str(d["id"]),
            parent_id=d.get("parent_id"),
            title=str(d["title"]),
            target=d.get("target"),
            status=str(d.get("status", GoalStatus.OPEN.value)),
            assigned_to=d.get("assigned_to"),
            priority=int(d.get("priority", 0)),
            created_by_role=d.get("created_by_role"),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class Intent:
    id: str
    title: str
    description: str
    kind: str = IntentKind.EXPLORE.value
    affinity: Dict[str, Any] = field(default_factory=lambda: {"mode": "stateless"})
    target: Optional[str] = None
    priority: int = 100
    status: str = IntentStatus.OPEN.value
    depends_on_intent_ids: List[str] = field(default_factory=list)
    required_capabilities: List[str] = field(default_factory=list)
    source_primitive_ids: List[str] = field(default_factory=list)
    fills_gap_ids: List[str] = field(default_factory=list)
    hypothesis_id: Optional[str] = None
    active_attempt_id: Optional[str] = None
    claimed_by: Optional[str] = None
    lease_expires_at_ms: Optional[int] = None
    merged_into: Optional[str] = None
    prune_reason: Optional[str] = None
    outcome_summary: Optional[str] = None
    evidence_artifact_hashes: List[str] = field(default_factory=list)
    parent_intent_id: Optional[str] = None
    lineage_capsule_hash: Optional[str] = None
    attempt_count: int = 0
    escalation_tier: int = 0
    parked_by_guard: bool = False
    goal_id: Optional[str] = None
    domain_cell: Optional[str] = None
    risk_area: Optional[str] = None
    tactical_phase: str = TacticalPhase.PHASE2_CORE_IMPACT.value
    seam_depth: int = 0
    fast_settlement_only: bool = False
    settlement_verdict: Optional[Dict[str, Any]] = None
    surface_profile: str = SurfaceProfile.HTTP_CORE.value
    mutates_shared_session: bool = False
    setup_chain: List[str] = field(default_factory=list)
    prerequisites: Optional[PrerequisiteSet] = None
    expected_yields: List[CapabilityYieldSpec] = field(default_factory=list)
    created_by_role: Optional[str] = None
    system1_origin: Optional[str] = None
    created_at_ms: int = 0
    updated_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"intent id invalid: {self.id!r}")
        ensure(valid_text(self.title, 256), "intent title invalid")
        ensure(valid_text(self.description, MAX_TEXT_BYTES), "intent description invalid")
        for dep in self.depends_on_intent_ids:
            ensure(valid_id(dep) and dep != self.id, f"invalid dependency id: {dep!r}")
        for h in self.evidence_artifact_hashes:
            ensure(valid_hash(h), f"malformed intent artifact hash: {h!r}")

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "kind": self.kind,
            "affinity": dict(self.affinity),
            "priority": int(self.priority),
            "status": self.status,
            "source_primitive_ids": sorted(set(self.source_primitive_ids)),
            "fills_gap_ids": sorted(set(self.fills_gap_ids)),
            "attempt_count": int(self.attempt_count),
            "escalation_tier": int(self.escalation_tier),
            "parked_by_guard": bool(self.parked_by_guard),
            "tactical_phase": self.tactical_phase,
            "seam_depth": int(self.seam_depth),
            "surface_profile": self.surface_profile,
            "created_at_ms": int(self.created_at_ms),
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.target is not None:
            out["target"] = self.target
        if self.depends_on_intent_ids:
            out["depends_on_intent_ids"] = sorted(set(self.depends_on_intent_ids))
        if self.required_capabilities:
            out["required_capabilities"] = sorted(set(self.required_capabilities))
        if self.hypothesis_id is not None:
            out["hypothesis_id"] = self.hypothesis_id
        if self.active_attempt_id is not None:
            out["active_attempt_id"] = self.active_attempt_id
        if self.claimed_by is not None:
            out["claimed_by"] = self.claimed_by
        if self.lease_expires_at_ms is not None:
            out["lease_expires_at_ms"] = int(self.lease_expires_at_ms)
        if self.merged_into is not None:
            out["merged_into"] = self.merged_into
        if self.prune_reason is not None:
            out["prune_reason"] = self.prune_reason
        if self.outcome_summary is not None:
            out["outcome_summary"] = self.outcome_summary
        if self.evidence_artifact_hashes:
            out["evidence_artifact_hashes"] = sorted(set(self.evidence_artifact_hashes))
        if self.parent_intent_id is not None:
            out["parent_intent_id"] = self.parent_intent_id
        if self.lineage_capsule_hash is not None:
            out["lineage_capsule_hash"] = self.lineage_capsule_hash
        if self.goal_id is not None:
            out["goal_id"] = self.goal_id
        if self.domain_cell is not None:
            out["domain_cell"] = self.domain_cell
        if self.risk_area is not None:
            out["risk_area"] = self.risk_area
        if self.fast_settlement_only:
            out["fast_settlement_only"] = True
        if self.settlement_verdict is not None:
            out["settlement_verdict"] = self.settlement_verdict
        if self.mutates_shared_session:
            out["mutates_shared_session"] = True
        if self.setup_chain:
            out["setup_chain"] = list(self.setup_chain)
        if self.prerequisites is not None and not self.prerequisites.is_empty():
            out["prerequisites"] = self.prerequisites.to_dict()
        if self.expected_yields:
            out["expected_yields"] = [y.to_dict() for y in self.expected_yields]
        if self.created_by_role is not None:
            out["created_by_role"] = self.created_by_role
        if self.system1_origin is not None:
            out["system1_origin"] = self.system1_origin
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Intent":
        raw_prereqs = d.get("prerequisites")
        prereqs = PrerequisiteSet.from_dict(raw_prereqs) if raw_prereqs else None
        if prereqs is not None and prereqs.is_empty():
            prereqs = None
        return cls(
            id=str(d["id"]),
            title=str(d["title"]),
            description=str(d["description"]),
            kind=str(d.get("kind", IntentKind.EXPLORE.value)),
            affinity=dict(d.get("affinity") or {"mode": "stateless"}),
            target=d.get("target"),
            priority=int(d.get("priority", 0)),
            status=str(d.get("status", IntentStatus.OPEN.value)),
            depends_on_intent_ids=sorted(set(d.get("depends_on_intent_ids") or [])),
            required_capabilities=sorted(set(d.get("required_capabilities") or [])),
            source_primitive_ids=sorted(set(d.get("source_primitive_ids") or [])),
            fills_gap_ids=sorted(set(d.get("fills_gap_ids") or [])),
            hypothesis_id=d.get("hypothesis_id"),
            active_attempt_id=d.get("active_attempt_id"),
            claimed_by=d.get("claimed_by"),
            lease_expires_at_ms=d.get("lease_expires_at_ms"),
            merged_into=d.get("merged_into"),
            prune_reason=d.get("prune_reason"),
            outcome_summary=d.get("outcome_summary"),
            evidence_artifact_hashes=sorted(set(d.get("evidence_artifact_hashes") or [])),
            parent_intent_id=d.get("parent_intent_id"),
            lineage_capsule_hash=d.get("lineage_capsule_hash"),
            attempt_count=int(d.get("attempt_count", 0)),
            escalation_tier=int(d.get("escalation_tier", 0)),
            parked_by_guard=bool(d.get("parked_by_guard", False)),
            goal_id=d.get("goal_id"),
            domain_cell=d.get("domain_cell"),
            risk_area=d.get("risk_area"),
            tactical_phase=str(
                d.get("tactical_phase", TacticalPhase.PHASE2_CORE_IMPACT.value)
            ),
            seam_depth=int(d.get("seam_depth", 0)),
            fast_settlement_only=bool(d.get("fast_settlement_only", False)),
            settlement_verdict=d.get("settlement_verdict"),
            surface_profile=str(d.get("surface_profile", SurfaceProfile.HTTP_CORE.value)),
            mutates_shared_session=bool(d.get("mutates_shared_session", False)),
            setup_chain=list(d.get("setup_chain") or []),
            prerequisites=prereqs,
            expected_yields=[
                CapabilityYieldSpec.from_dict(y) for y in (d.get("expected_yields") or [])
            ],
            created_by_role=d.get("created_by_role"),
            system1_origin=d.get("system1_origin"),
            created_at_ms=int(d.get("created_at_ms", 0)),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class Primitive:
    id: str
    kind: str
    target: str
    summary: str
    artifact_hashes: List[str]
    conditions: List[str] = field(default_factory=list)
    reusable_tool_id: Optional[str] = None
    verified: bool = False
    invalidated: bool = False
    invalidated_reason: Optional[str] = None
    recorded_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"primitive id invalid: {self.id!r}")
        ensure(valid_text(self.kind, 128), "primitive kind invalid")
        ensure(valid_text(self.target, 256), "primitive target invalid")
        ensure(valid_text(self.summary, MAX_SUMMARY_BYTES), "primitive summary invalid")
        ensure(
            1 <= len(self.artifact_hashes) <= MAX_ARTIFACT_REFS,
            "primitive must cite 1..=64 artifact hashes",
        )
        for h in self.artifact_hashes:
            ensure(valid_hash(h), f"malformed primitive artifact hash: {h!r}")

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "summary": self.summary,
            "conditions": list(self.conditions),
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "verified": bool(self.verified),
            "invalidated": bool(self.invalidated),
            "recorded_at_revision": int(self.recorded_at_revision),
        }
        if self.reusable_tool_id is not None:
            out["reusable_tool_id"] = self.reusable_tool_id
        if self.invalidated_reason is not None:
            out["invalidated_reason"] = self.invalidated_reason
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Primitive":
        return cls(
            id=str(d["id"]),
            kind=str(d["kind"]),
            target=str(d["target"]),
            summary=str(d["summary"]),
            conditions=list(d.get("conditions") or []),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            reusable_tool_id=d.get("reusable_tool_id"),
            verified=bool(d.get("verified", False)),
            invalidated=bool(d.get("invalidated", False)),
            invalidated_reason=d.get("invalidated_reason"),
            recorded_at_revision=int(d.get("recorded_at_revision", 0)),
        )


@dataclass
class Gap:
    id: str
    target: str
    description: str
    required_capability: str
    status: str = GapStatus.OPEN.value
    target_invariant_id: Optional[str] = None
    bridged_by_primitive_ids: List[str] = field(default_factory=list)
    updated_at_revision: int = 0

    def validate(self) -> None:
        ensure(valid_id(self.id), f"gap id invalid: {self.id!r}")
        ensure(valid_text(self.target, 256), "gap target invalid")
        ensure(valid_text(self.description, MAX_TEXT_BYTES), "gap description invalid")
        ensure(
            valid_text(self.required_capability, MAX_SUMMARY_BYTES),
            "gap required_capability invalid",
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "target": self.target,
            "description": self.description,
            "required_capability": self.required_capability,
            "status": self.status,
            "bridged_by_primitive_ids": sorted(set(self.bridged_by_primitive_ids)),
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.target_invariant_id is not None:
            out["target_invariant_id"] = self.target_invariant_id
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Gap":
        return cls(
            id=str(d["id"]),
            target=str(d["target"]),
            target_invariant_id=d.get("target_invariant_id"),
            description=str(d["description"]),
            required_capability=str(d["required_capability"]),
            status=str(d.get("status", GapStatus.OPEN.value)),
            bridged_by_primitive_ids=sorted(set(d.get("bridged_by_primitive_ids") or [])),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class DeadEnd:
    fingerprint: str
    target: str
    reason: str
    artifact_hashes: List[str] = field(default_factory=list)
    recorded_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "target": self.target,
            "reason": self.reason,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "recorded_at_revision": int(self.recorded_at_revision),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeadEnd":
        return cls(
            fingerprint=str(d["fingerprint"]),
            target=str(d["target"]),
            reason=str(d["reason"]),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            recorded_at_revision=int(d.get("recorded_at_revision", 0)),
        )


@dataclass
class CognitionNote:
    id: str
    kind: str = NoteKind.MODELING.value
    content: str = ""
    target: Optional[str] = None
    artifact_hashes: List[str] = field(default_factory=list)
    calibrated_confirmed: Optional[bool] = None
    taint_carrying: bool = False
    recorded_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "content": self.content,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "recorded_at_revision": int(self.recorded_at_revision),
        }
        if self.target is not None:
            out["target"] = self.target
        if self.calibrated_confirmed is not None:
            out["calibrated_confirmed"] = bool(self.calibrated_confirmed)
        if self.taint_carrying:
            out["taint_carrying"] = True
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "CognitionNote":
        return cls(
            id=str(d["id"]),
            kind=str(d.get("kind", NoteKind.MODELING.value)),
            target=d.get("target"),
            content=str(d.get("content", "")),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            calibrated_confirmed=d.get("calibrated_confirmed"),
            taint_carrying=bool(d.get("taint_carrying", False)),
            recorded_at_revision=int(d.get("recorded_at_revision", 0)),
        )


@dataclass
class DeferredDirection:
    id: str
    workstream: str
    reason: str
    affected_scope: str
    kind: str = DeferralKind.DEFERRED.value
    related_intent_ids: List[str] = field(default_factory=list)
    actor: str = ActorRole.LEAD.value
    created_at_ms: int = 0
    updated_at_ms: int = 0
    resolved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "workstream": self.workstream,
            "kind": self.kind,
            "reason": self.reason,
            "affected_scope": self.affected_scope,
            "actor": self.actor,
            "created_at_ms": int(self.created_at_ms),
            "updated_at_ms": int(self.updated_at_ms),
            "resolved": bool(self.resolved),
        }
        if self.related_intent_ids:
            out["related_intent_ids"] = sorted(set(self.related_intent_ids))
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeferredDirection":
        return cls(
            id=str(d["id"]),
            workstream=str(d.get("workstream", "")),
            kind=str(d.get("kind", DeferralKind.DEFERRED.value)),
            reason=str(d.get("reason", "")),
            affected_scope=str(d.get("affected_scope", "*")),
            related_intent_ids=sorted(set(d.get("related_intent_ids") or [])),
            actor=str(d.get("actor", ActorRole.LEAD.value)),
            created_at_ms=int(d.get("created_at_ms", 0)),
            updated_at_ms=int(d.get("updated_at_ms", 0)),
            resolved=bool(d.get("resolved", False)),
        )


@dataclass
class AnomalyLead:
    id: str
    kind: str
    target: str
    summary: str
    artifact_hashes: List[str] = field(default_factory=list)
    recorded_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "target": self.target,
            "summary": self.summary,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "recorded_at_revision": int(self.recorded_at_revision),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "AnomalyLead":
        return cls(
            id=str(d["id"]),
            kind=str(d.get("kind", "general")),
            target=str(d.get("target", "*")),
            summary=str(d.get("summary", "")),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            recorded_at_revision=int(d.get("recorded_at_revision", 0)),
        )


@dataclass
class Attempt:
    id: str
    intent_id: str
    worker_id: str
    actor: str = ActorRole.WORKER.value
    hypothesis_id: Optional[str] = None
    parent_attempt_id: Optional[str] = None
    model_route: str = "host-agent"
    status: str = AttemptStatus.RUNNING.value
    outcome: Optional[str] = None
    started_at_ms: int = 0
    finished_at_ms: Optional[int] = None
    turn_budget: int = 12
    token_budget: Optional[int] = None
    tokens_used: Dict[str, int] = field(
        default_factory=lambda: {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "total_tokens": 0,
        }
    )
    tool_call_count: int = 0
    lineage_capsule_hash: Optional[str] = None
    attribution_confidence: str = AttributionConfidence.EXACT.value
    updated_at_revision: int = 0

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "intent_id": self.intent_id,
            "worker_id": self.worker_id,
            "actor": self.actor,
            "model_route": self.model_route,
            "started_at_ms": int(self.started_at_ms),
            "status": self.status,
            "turn_budget": int(self.turn_budget),
            "tokens_used": dict(self.tokens_used),
            "tool_call_count": int(self.tool_call_count),
            "attribution_confidence": self.attribution_confidence,
            "updated_at_revision": int(self.updated_at_revision),
        }
        if self.hypothesis_id is not None:
            out["hypothesis_id"] = self.hypothesis_id
        if self.parent_attempt_id is not None:
            out["parent_attempt_id"] = self.parent_attempt_id
        if self.finished_at_ms is not None:
            out["finished_at_ms"] = int(self.finished_at_ms)
        if self.token_budget is not None:
            out["token_budget"] = int(self.token_budget)
        if self.lineage_capsule_hash is not None:
            out["lineage_capsule_hash"] = self.lineage_capsule_hash
        if self.outcome is not None:
            out["outcome"] = self.outcome
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Attempt":
        return cls(
            id=str(d["id"]),
            intent_id=str(d["intent_id"]),
            worker_id=str(d.get("worker_id", "host-worker")),
            actor=str(d.get("actor", ActorRole.WORKER.value)),
            hypothesis_id=d.get("hypothesis_id"),
            parent_attempt_id=d.get("parent_attempt_id"),
            model_route=str(d.get("model_route", "host-agent")),
            status=str(d.get("status", AttemptStatus.RUNNING.value)),
            outcome=d.get("outcome"),
            started_at_ms=int(d.get("started_at_ms", 0)),
            finished_at_ms=d.get("finished_at_ms"),
            turn_budget=int(d.get("turn_budget", 12)),
            token_budget=d.get("token_budget"),
            tokens_used=dict(
                d.get("tokens_used")
                or {
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "cached_tokens": 0,
                    "total_tokens": 0,
                }
            ),
            tool_call_count=int(d.get("tool_call_count", 0)),
            lineage_capsule_hash=d.get("lineage_capsule_hash"),
            attribution_confidence=str(
                d.get("attribution_confidence", AttributionConfidence.EXACT.value)
            ),
            updated_at_revision=int(d.get("updated_at_revision", 0)),
        )


@dataclass
class ArtifactMeta:
    hash: str
    media_type: str
    label: str
    byte_len: int
    captured_at_ms: int
    captured_by: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hash": self.hash,
            "media_type": self.media_type,
            "label": self.label,
            "byte_len": int(self.byte_len),
            "captured_at_ms": int(self.captured_at_ms),
            "captured_by": self.captured_by,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ArtifactMeta":
        return cls(
            hash=str(d["hash"]),
            media_type=str(d.get("media_type", "application/octet-stream")),
            label=str(d.get("label", "artifact")),
            byte_len=int(d.get("byte_len", 0)),
            captured_at_ms=int(d.get("captured_at_ms", 0)),
            captured_by=str(d.get("captured_by", "unknown")),
        )


@dataclass
class ExecutionRecord:
    id: str
    actor: str
    actor_id: str
    tool: str
    args_preview: str
    status: str = ExecutionStatus.SUCCEEDED.value
    started_at_ms: int = 0
    target: Optional[str] = None
    exit_code: Optional[int] = None
    artifact_hashes: List[str] = field(default_factory=list)
    finished_at_ms: Optional[int] = None
    intent_id: Optional[str] = None
    attempt_id: Optional[str] = None
    error: Optional[str] = None
    endpoint: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "actor": self.actor,
            "actor_id": self.actor_id,
            "tool": self.tool,
            "args_preview": self.args_preview,
            "status": self.status,
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "started_at_ms": int(self.started_at_ms),
        }
        if self.target is not None:
            out["target"] = self.target
        if self.exit_code is not None:
            out["exit_code"] = int(self.exit_code)
        if self.finished_at_ms is not None:
            out["finished_at_ms"] = int(self.finished_at_ms)
        if self.intent_id is not None:
            out["intent_id"] = self.intent_id
        if self.attempt_id is not None:
            out["attempt_id"] = self.attempt_id
        if self.error is not None:
            out["error"] = self.error
        if self.endpoint is not None:
            ep = dict(self.endpoint)
            path_tpl = str(ep.get("path_template") or ep.get("path") or "/")
            norm_ep: Dict[str, Any] = {
                "method": str(ep.get("method") or "GET").upper(),
                "origin": str(ep.get("origin") or "").rstrip("/"),
                "path": str(ep.get("path") or path_tpl),
                "path_template": path_tpl,
                "role": str(ep.get("role") or "anon"),
                "vector": str(ep.get("vector") or ""),
                "status": ep.get("status"),
                "signal": str(ep.get("signal") or EndpointSignal.ALLOWED.value),
                "body_len": int(ep.get("body_len") or 0),
                "actor": str(ep.get("actor") or self.actor),
                "on_wire": bool(ep.get("on_wire", False)),
                "observed_at_ms": int(ep.get("observed_at_ms") or self.started_at_ms or unix_millis()),
            }
            for opt_k in (
                "operation",
                "content_type",
                "execution_id",
                "artifact_hash",
                "intent_id",
                "attempt_id",
                "envelope_verdict",
                "business_code",
                "calibration_source",
            ):
                if ep.get(opt_k) is not None:
                    norm_ep[opt_k] = ep[opt_k]
            hdrs = ep.get("req_header_names") or ep.get("req_headers_present") or []
            if hdrs:
                norm_ep["req_header_names"] = sorted({str(h).lower() for h in hdrs})
            bkeys = ep.get("req_body_keys") or []
            if bkeys:
                norm_ep["req_body_keys"] = sorted({str(k) for k in bkeys})
            if ep.get("response_envelope_deny_hint"):
                norm_ep["response_envelope_deny_hint"] = True
            if ep.get("explicit_ban_signature"):
                norm_ep["explicit_ban_signature"] = True
            out["endpoint"] = norm_ep
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ExecutionRecord":
        return cls(
            id=str(d["id"]),
            actor=str(d.get("actor", ActorRole.WORKER.value)),
            actor_id=str(d.get("actor_id", "host-worker")),
            tool=str(d.get("tool", "unknown")),
            target=d.get("target"),
            args_preview=str(d.get("args_preview", "")),
            status=str(d.get("status", ExecutionStatus.SUCCEEDED.value)),
            exit_code=d.get("exit_code"),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            started_at_ms=int(d.get("started_at_ms", 0)),
            finished_at_ms=d.get("finished_at_ms"),
            intent_id=d.get("intent_id"),
            attempt_id=d.get("attempt_id"),
            error=d.get("error"),
            endpoint=d.get("endpoint"),
        )


@dataclass
class Finding:
    id: str
    title: str
    target: str
    summary: str
    impact: str
    artifact_hashes: List[str]
    verification: Dict[str, Any]
    finding_class: str = FindingClass.WEB_API.value
    severity_candidate: str = SeverityCandidate.MEDIUM.value
    status: str = FindingStatus.CANDIDATE.value
    proposed_by: str = "host-agent"
    proposed_at_revision: int = 0
    claim_kind: Optional[str] = None
    claim: Optional[str] = None
    cwe: Optional[str] = None
    remediation: Optional[str] = None
    attempt_id: Optional[str] = None
    hypothesis_id: Optional[str] = None
    primitive_ids: List[str] = field(default_factory=list)
    verifications: List[Dict[str, Any]] = field(default_factory=list)
    signoff: Optional[Dict[str, Any]] = None
    granularity: str = "endpoint_logic"
    root_cause_key: Optional[str] = None
    appends_to: Optional[str] = None
    merged_into: Optional[str] = None
    instances: List[Dict[str, Any]] = field(default_factory=list)

    def validate(self) -> None:
        ensure(valid_id(self.id), f"finding id invalid: {self.id!r}")
        ensure(valid_text(self.title, 256), "finding title invalid")
        ensure(valid_text(self.target, 256), "finding target invalid")
        ensure(valid_text(self.summary, MAX_TEXT_BYTES), "finding summary invalid")
        ensure(valid_text(self.impact, MAX_TEXT_BYTES), "finding impact invalid")
        ensure(
            1 <= len(self.artifact_hashes) <= MAX_ARTIFACT_REFS,
            "finding requires 1..=64 artifact_hashes",
        )
        for h in self.artifact_hashes:
            ensure(valid_hash(h), f"malformed finding artifact hash: {h!r}")
        ensure(
            isinstance(self.verification, dict) and bool(self.verification.get("kind")),
            "finding requires structured verification spec with 'kind'",
        )

    def verification_hash(self) -> str:
        return verification_canonical_hash(self.verification)

    def canonical_claim_hash(self) -> str:
        """Exact Rust `Finding::canonical_claim_hash` (decoupled from editorial `class` relabeling)."""
        import json
        from .ledger.blake3_pure import blake3_hex

        payload = json.dumps(
            [
                self.target.strip().lower(),
                self.claim_kind,
                self.claim or "",
                self.verification_hash(),
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return blake3_hex(b"holmes-v4.6-finding-claim-hash\0" + payload)

    def legacy_claim_hash_with_class(self) -> str:
        import json
        from .ledger.blake3_pure import blake3_hex

        payload = json.dumps(
            [
                self.finding_class,
                self.target.strip().lower(),
                self.claim_kind,
                self.claim or "",
                self.verification_hash(),
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return blake3_hex(b"holmes-v4-finding-claim-hash\0" + payload)

    def receipt_matches_current_contract(self, receipt: Dict[str, Any]) -> bool:
        vh = receipt.get("verification_hash")
        spec_ok = (vh is None) or (str(vh) == self.verification_hash())
        ch = receipt.get("claim_hash")
        cur_ch = self.canonical_claim_hash()
        claim_ok = (ch is None) or (
            str(ch) == cur_ch or str(ch) == self.legacy_claim_hash_with_class()
        )
        return spec_ok and claim_ok

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "class": self.finding_class,
            "severity_candidate": self.severity_candidate,
            "target": self.target,
            "summary": self.summary,
            "impact": self.impact,
            "primitive_ids": sorted(set(self.primitive_ids)),
            "artifact_hashes": sorted(set(self.artifact_hashes)),
            "verification": dict(self.verification),
            "status": self.status,
            "proposed_by": self.proposed_by,
            "proposed_at_revision": int(self.proposed_at_revision),
            "verifications": list(self.verifications),
            "granularity": self.granularity,
        }
        if self.claim_kind is not None:
            out["claim_kind"] = self.claim_kind
        if self.claim is not None:
            out["claim"] = self.claim
        if self.cwe is not None:
            out["cwe"] = self.cwe
        if self.remediation is not None:
            out["remediation"] = self.remediation
        if self.attempt_id is not None:
            out["attempt_id"] = self.attempt_id
        if self.hypothesis_id is not None:
            out["hypothesis_id"] = self.hypothesis_id
        if self.signoff is not None:
            out["signoff"] = self.signoff
        if self.root_cause_key is not None:
            out["root_cause_key"] = self.root_cause_key
        if self.appends_to is not None:
            out["appends_to"] = self.appends_to
        if self.merged_into is not None:
            out["merged_into"] = self.merged_into
        if self.instances:
            out["instances"] = list(self.instances)
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        return cls(
            id=str(d["id"]),
            title=str(d["title"]),
            finding_class=str(d.get("class", FindingClass.WEB_API.value)),
            severity_candidate=str(d.get("severity_candidate", SeverityCandidate.MEDIUM.value)),
            claim_kind=d.get("claim_kind"),
            claim=d.get("claim"),
            cwe=d.get("cwe"),
            target=str(d["target"]),
            summary=str(d.get("summary", "")),
            impact=str(d.get("impact", "")),
            remediation=d.get("remediation"),
            attempt_id=d.get("attempt_id"),
            hypothesis_id=d.get("hypothesis_id"),
            primitive_ids=sorted(set(d.get("primitive_ids") or [])),
            artifact_hashes=sorted(set(d.get("artifact_hashes") or [])),
            verification=dict(d.get("verification") or {}),
            status=str(d.get("status", FindingStatus.CANDIDATE.value)),
            proposed_by=str(d.get("proposed_by", "host-agent")),
            proposed_at_revision=int(d.get("proposed_at_revision", 0)),
            verifications=list(d.get("verifications") or []),
            signoff=d.get("signoff"),
            granularity=str(d.get("granularity", "endpoint_logic")),
            root_cause_key=d.get("root_cause_key"),
            appends_to=d.get("appends_to"),
            merged_into=d.get("merged_into"),
            instances=list(d.get("instances") or []),
        )


@dataclass
class ParameterDataflowGraph:
    """Vault-safe parameter & schema dataflow collector (zero plaintext secrets)."""

    entity_ids: Dict[str, List[str]] = field(default_factory=dict)
    tenant_boundary_keys: Dict[str, List[str]] = field(default_factory=dict)
    csrf_or_nonce_sources: Dict[str, str] = field(default_factory=dict)
    workflow_handles: Dict[str, List[str]] = field(default_factory=dict)
    read_keys_by_origin: Dict[str, Set[str]] = field(default_factory=dict)
    write_keys_by_origin: Dict[str, Set[str]] = field(default_factory=dict)
    secret_refs: List[Dict[str, Any]] = field(default_factory=list)

    def mass_assignment_candidates(self, origin: Optional[str] = None) -> List[str]:
        origins = [origin] if origin else sorted(self.read_keys_by_origin.keys())
        cands: Set[str] = set()
        for orig in origins:
            if not orig:
                continue
            rkeys = self.read_keys_by_origin.get(orig, set())
            wkeys = self.write_keys_by_origin.get(orig, set())
            cands.update(rkeys - wkeys)
        return sorted(cands)

    def slice_dict(self, focus_origin: Optional[str] = None) -> Dict[str, Any]:
        return {
            "entity_ids": {
                k: v[:8] for k, v in sorted(self.entity_ids.items())
                if not focus_origin or focus_origin in k
            },
            "tenant_boundary_keys": {
                k: v[:8] for k, v in sorted(self.tenant_boundary_keys.items())
                if not focus_origin or focus_origin in k
            },
            "csrf_or_nonce_sources": {
                k: v for k, v in sorted(self.csrf_or_nonce_sources.items())
                if not focus_origin or focus_origin in k
            },
            "workflow_handles": {
                k: v[:8] for k, v in sorted(self.workflow_handles.items())
                if not focus_origin or focus_origin in k
            },
            "untested_write_fields": self.mass_assignment_candidates(focus_origin)[:24],
            "secret_ref_count": len(self.secret_refs),
        }


@dataclass
class WorkflowStateGraph:
    """Tier-1 on-demand entity lifecycle state graph."""

    workflow_id: str
    entity_family: str
    states: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    transitions: List[Dict[str, Any]] = field(default_factory=list)
    invariants: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "entity_family": self.entity_family,
            "states": dict(self.states),
            "transitions": list(self.transitions),
            "invariants": list(self.invariants),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "WorkflowStateGraph":
        return cls(
            workflow_id=str(d["workflow_id"]),
            entity_family=str(d.get("entity_family", "entity")),
            states=dict(d.get("states") or {}),
            transitions=list(d.get("transitions") or []),
            invariants=list(d.get("invariants") or []),
        )


# ---------------------------------------------------------------------------
# Scope-Bounded Target & Capability Contract Matching Helpers (v4.5 / v4.6.3)
# ---------------------------------------------------------------------------

def normalize_origin_str(raw: str) -> str:
    """Normalize an HTTP(S) URL or origin to canonical `scheme://host[:non-default-port]`."""
    from urllib.parse import urlparse

    s = (raw or "").strip()
    if not s:
        return ""
    parsed = urlparse(s)
    if parsed.scheme and parsed.hostname:
        scheme = parsed.scheme.lower()
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port
        if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"
    return s.rstrip("/").lower()


def _extract_host_and_port(raw: str) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    from urllib.parse import urlparse

    s = (raw or "").strip()
    if not s:
        return None, None, None
    if "://" in s:
        p = urlparse(s)
        if not p.hostname:
            return None, None, None
        scheme = p.scheme.lower()
        host = p.hostname.lower().rstrip(".")
        port = p.port
        if port is None:
            port = 443 if scheme == "https" else (80 if scheme == "http" else None)
        return host, port, scheme
    # host[:port]
    if ":" in s and not s.startswith("["):
        h, _, prt = s.rpartition(":")
        if prt.isdigit():
            return h.lower().rstrip("."), int(prt), None
    return s.lower().rstrip("."), None, None


def domain_wildcard_matches(pattern: str, host: str, exclude_hosts: Sequence[str] = ()) -> bool:
    """Match wildcard like `*.example.com` against `host`, respecting `exclude_hosts`."""
    h = (host or "").strip().lower().rstrip(".")
    p = (pattern or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    for ex in exclude_hosts or ():
        ex_clean = str(ex).strip().lower().rstrip(".")
        if not ex_clean:
            continue
        if ex_clean.startswith("*."):
            ex_suffix = ex_clean[1:]
            if h == ex_clean[2:] or h.endswith(ex_suffix):
                return False
        elif h == ex_clean:
            return False
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p


def origin_authorized_by_case_targets(
    origin_or_url: str, targets: Dict[str, Dict[str, Any]]
) -> bool:
    """Return True iff `origin_or_url` falls within at least one authorized Case `TargetSpec`."""
    import ipaddress

    host, port, scheme = _extract_host_and_port(origin_or_url)
    if not host:
        return False
    norm = normalize_origin_str(origin_or_url)

    for spec in targets.values():
        kind = str(spec.get("kind", "")).lower()
        if kind == "web_origin":
            spec_orig = normalize_origin_str(str(spec.get("origin", "")))
            if spec_orig and norm == spec_orig:
                return True
        elif kind == "domain_wildcard":
            pattern = str(spec.get("pattern", ""))
            excludes = spec.get("exclude_hosts") or []
            if domain_wildcard_matches(pattern, host, excludes):
                return True
        elif kind == "host_port":
            shost = str(spec.get("host", "")).strip().lower().rstrip(".")
            sport = spec.get("port")
            if shost == host and (sport is None or port is None or int(sport) == int(port)):
                return True
        elif kind == "cidr":
            cidr_str = str(spec.get("cidr", "")).strip()
            try:
                ip_obj = ipaddress.ip_address(host)
                net = ipaddress.ip_network(cidr_str, strict=False)
                if ip_obj in net:
                    return True
            except ValueError:
                pass
    return False


def scope_directly_covers_target(scope: TargetScope, target: str) -> bool:
    """Check whether `scope` directly covers `target` without widening wildcards."""
    import ipaddress
    from urllib.parse import urlparse

    t = (target or "").strip()
    if not t:
        return False
    if scope.scope_kind == "exact_origin":
        s_norm = normalize_origin_str(scope.origin or "")
        t_norm = normalize_origin_str(t)
        if not s_norm or s_norm != t_norm:
            return False
        if scope.path_prefix:
            parsed = urlparse(t) if "://" in t else None
            t_path = parsed.path if parsed and parsed.path else "/"
            if not t_path.startswith(scope.path_prefix):
                return False
        return True
    if scope.scope_kind == "origin_set":
        t_norm = normalize_origin_str(t)
        return t_norm in {normalize_origin_str(o) for o in scope.origins if o}
    if scope.scope_kind == "internal_host_or_cidr":
        st = (scope.target or "").strip().lower()
        thost, _, _ = _extract_host_and_port(t)
        if not thost:
            return False
        if thost == st or t.lower() == st:
            return True
        try:
            ip_obj = ipaddress.ip_address(thost)
            net = ipaddress.ip_network(st, strict=False)
            return ip_obj in net
        except ValueError:
            return False
    # legacy_target_string: strictly non-widening
    raw = (scope.raw_target or "").strip()
    if not raw:
        return False
    if raw == t:
        return True
    if "://" in raw and "://" in t:
        return normalize_origin_str(raw) == normalize_origin_str(t)
    return raw.lower() == t.lower()


def single_hop_trust_edge_allows(
    family: CapabilityFamily,
    contract_scope: TargetScope,
    consumer_target: str,
    trust_edges: Dict[str, CrossOriginTrustEdge],
    targets: Optional[Dict[str, Dict[str, Any]]] = None,
) -> bool:
    """Check single-hop cross-origin capability propagation strictly inside authorized `targets`."""
    ct = (consumer_target or "").strip()
    if not ct:
        return False
    if targets is not None and (ct.startswith("http://") or ct.startswith("https://")):
        if not origin_authorized_by_case_targets(ct, targets):
            return False

    ct_norm = normalize_origin_str(ct)
    fam = family.family
    for edge in trust_edges.values():
        if edge.trust_kind == "idp_to_relying_party":
            if fam not in {"auth_session", "admin_privilege", "workflow_handle"}:
                continue
            if edge.idp_origin and scope_directly_covers_target(contract_scope, edge.idp_origin):
                if ct_norm in {normalize_origin_str(o) for o in edge.relying_origins}:
                    return True
        elif edge.trust_kind == "presigned_storage":
            if fam not in {"auth_session", "request_signer", "workflow_handle"}:
                continue
            if edge.issuer_origin and edge.storage_origin:
                if scope_directly_covers_target(contract_scope, edge.issuer_origin):
                    if ct_norm == normalize_origin_str(edge.storage_origin):
                        return True
        elif edge.trust_kind == "shared_auth_boundary":
            if fam not in {"auth_session", "admin_privilege"}:
                continue
            members = {normalize_origin_str(o) for o in edge.member_origins if o}
            if ct_norm in members and any(
                scope_directly_covers_target(contract_scope, m) for m in edge.member_origins
            ):
                return True
        elif edge.trust_kind == "ssrf_reachability":
            if fam != "ssrf_pivot":
                continue
            sink_orig = (edge.sink_op or {}).get("origin") if isinstance(edge.sink_op, dict) else None
            if sink_orig and scope_directly_covers_target(contract_scope, str(sink_orig)):
                thost, _, _ = _extract_host_and_port(ct)
                for rt in edge.reachable_targets:
                    r_norm = normalize_origin_str(rt)
                    if ct_norm == r_norm or (thost and thost == rt.strip().lower()):
                        return True
    return False


def contract_satisfies_predicate(
    contract: CapabilityContract,
    predicate: CapabilityPredicate,
    *,
    consumer_target: Optional[str] = None,
    trust_edges: Optional[Dict[str, CrossOriginTrustEdge]] = None,
    targets: Optional[Dict[str, Dict[str, Any]]] = None,
    current_epoch: int = 0,
    now_ms: int = 0,
) -> bool:
    """Strictly evaluate whether `contract` satisfies `predicate`.

    Enforces:
    1. Exact family match (`request_signer` and `cipher_info_leak` are disjoint).
    2. Verification stage (`verified` required when `predicate.require_verified` is True;
       never `revoked` or `expired`).
    3. Active `credential_epoch` (for epoch-bound contracts) and `expires_at_ms > now_ms`.
    4. Exact attribute satisfaction (e.g. `role`, `tenant`, `oauth_scope`, `alg`).
    5. Direct `target_scope` coverage OR authorized 1-hop `CrossOriginTrustEdge`.
    """
    if contract.family.canonical_key() != predicate.family.canonical_key():
        return False

    stage = contract.effective_stage()
    if stage in {
        CapabilityVerificationStage.REVOKED.value,
        CapabilityVerificationStage.EXPIRED.value,
    }:
        return False
    if predicate.require_verified and (not contract.verified or stage != CapabilityVerificationStage.VERIFIED.value):
        return False

    if contract.is_epoch_bound() and contract.credential_epoch < current_epoch:
        return False
    if contract.expires_at_ms is not None and now_ms > 0 and contract.expires_at_ms <= now_ms:
        return False

    for req_k, req_v in predicate.required_attributes.items():
        actual = contract.attributes.get(req_k)
        if actual is None and req_k == "principal":
            actual = contract.principal
        if actual is None or actual.strip() != req_v.strip():
            return False

    edges = trust_edges or {}

    def _covers_single(target_str: str) -> bool:
        if scope_directly_covers_target(contract.target_scope, target_str):
            return True
        return single_hop_trust_edge_allows(
            contract.family, contract.target_scope, target_str, edges, targets
        )

    if predicate.target_scope is not None:
        ps = predicate.target_scope
        if ps.scope_kind == "exact_origin":
            want = (ps.origin or "") + (ps.path_prefix or "")
            return _covers_single(want)
        if ps.scope_kind == "origin_set":
            return bool(ps.origins) and all(_covers_single(o) for o in ps.origins)
        if ps.scope_kind == "internal_host_or_cidr":
            return _covers_single(ps.target or "")
        return _covers_single(ps.raw_target or "")

    if consumer_target and consumer_target.strip() not in {"", "*"}:
        return _covers_single(consumer_target.strip())

    return True
