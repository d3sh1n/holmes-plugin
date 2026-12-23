"""Zero-ceremony symmetric experiment, batch probe, WirePlan sequence runner,
Vault credential manager, and external browser/HAR exchange bridge.

100% pure Python 3.10+ standard library (`urllib.request`, `http.client`, `ssl`,
`concurrent.futures`). Every outbound request passes Risk Gate #1 (including every
redirect hop) and atomically persists content-addressed exchange artifacts +
`ExecutionRecord` + vault-safe `ParameterDataflowGraph` updates.
"""

from __future__ import annotations

import copy
import json
import os
import random
import re
import ssl
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from ..gates import (
    check_target_egress_gate,
    url_authority_contains_random_ipv4_macro,
)
from ..ledger.blake3_pure import blake3_hex
from ..models import (
    ActorRole,
    CapabilityContract,
    CapabilityFamily,
    EndpointSignal,
    EvidenceLink,
    EvidenceRelation,
    ExecutionRecord,
    ExecutionStatus,
    KernelError,
    LedgerFormat,
    Primitive,
    TargetScope,
    ensure,
    normalize_origin_str,
    unix_millis,
)

_AUTH_IDENTITY_HEADERS: Set[str] = {
    "authorization",
    "cookie",
    "x-auth-token",
    "x-api-key",
    "x-access-token",
    "x-session-id",
    "x-session-token",
}

_UUID_SEG_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_VAR_INTERP_RE = re.compile(r"\{\{([A-Za-z0-9_.:-]+)\}\}")
_HTML_CSRF_INPUT_RE = re.compile(
    r"""<input[^>]+name=["']([^"']*(?:csrf|xsrf|_token)[^"']*)["'][^>]+value=["']([^"']+)["']""",
    re.IGNORECASE,
)
_HTML_CSRF_META_RE = re.compile(
    r"""<meta[^>]+name=["']([^"']*(?:csrf|xsrf)[^"']*)["'][^>]+content=["']([^"']+)["']""",
    re.IGNORECASE,
)
_DEFAULT_CODE_POINTERS = ("/code", "/errCode", "/error_code", "/err_code", "/status_code")


# ---------------------------------------------------------------------------
# RFC 6901 JSON Pointer Utilities & Path Templating
# ---------------------------------------------------------------------------

def resolve_json_pointer(obj: Any, pointer: str) -> Tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer against `obj`. Returns `(found, value)`."""
    if pointer == "" or pointer is None:
        return True, obj
    if not str(pointer).startswith("/"):
        return False, None
    cur = obj
    for raw_tok in str(pointer).split("/")[1:]:
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if tok not in cur:
                return False, None
            cur = cur[tok]
        elif isinstance(cur, list):
            if not tok.isdigit():
                return False, None
            idx = int(tok)
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def set_json_pointer(obj: Any, pointer: str, value: Any) -> Any:
    """Return a deep-copied JSON structure with RFC 6901 `pointer` set to `value`."""
    cloned = copy.deepcopy(obj)
    if not pointer or pointer == "/":
        return value
    ensure(pointer.startswith("/"), f"RFC 6901 JSON pointer must start with '/': {pointer!r}")
    tokens = [t.replace("~1", "/").replace("~0", "~") for t in pointer.split("/")[1:]]
    cur = cloned
    for tok in tokens[:-1]:
        if isinstance(cur, dict):
            if tok not in cur or not isinstance(cur[tok], (dict, list)):
                cur[tok] = {}
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit():
            cur = cur[int(tok)]
        else:
            raise KernelError(f"cannot traverse JSON pointer {pointer!r} at {tok!r}")
    last = tokens[-1]
    if isinstance(cur, dict):
        cur[last] = copy.deepcopy(value)
    elif isinstance(cur, list) and last.isdigit():
        cur[int(last)] = copy.deepcopy(value)
    else:
        raise KernelError(f"cannot assign JSON pointer {pointer!r} at {last!r}")
    return cloned


def diff_json_pointers(before: Any, after: Any, prefix: str = "") -> List[Dict[str, Any]]:
    """Compute structural RFC 6901 JSON Pointer diffs between two JSON values."""
    diffs: List[Dict[str, Any]] = []
    if type(before) is not type(after):
        diffs.append({"pointer": prefix or "/", "before": before, "after": after})
        return diffs
    if isinstance(before, dict):
        all_keys = sorted(set(before.keys()) | set(after.keys()))
        for k in all_keys:
            esc = str(k).replace("~", "~0").replace("/", "~1")
            p = f"{prefix}/{esc}"
            if k not in before:
                diffs.append({"pointer": p, "before": None, "after": after[k]})
            elif k not in after:
                diffs.append({"pointer": p, "before": before[k], "after": None})
            else:
                diffs.extend(diff_json_pointers(before[k], after[k], p))
    elif isinstance(before, list):
        max_len = max(len(before), len(after))
        for i in range(max_len):
            p = f"{prefix}/{i}"
            b_val = before[i] if i < len(before) else None
            a_val = after[i] if i < len(after) else None
            if b_val != a_val:
                diffs.extend(diff_json_pointers(b_val, a_val, p))
    else:
        if before != after:
            diffs.append({"pointer": prefix or "/", "before": before, "after": after})
    return diffs


def _templatize_path(path: str) -> str:
    segs = (path or "/").split("/")
    out: List[str] = []
    for seg in segs:
        if seg and (seg.isdigit() or _UUID_SEG_RE.match(seg)):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def _collect_json_keys(obj: Any, max_keys: int = 48) -> List[str]:
    keys: List[str] = []
    seen: Set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if ks not in seen:
                seen.add(ks)
                keys.append(ks)
            if isinstance(v, dict):
                for nk in v.keys():
                    nks = str(nk)
                    if nks not in seen:
                        seen.add(nks)
                        keys.append(nks)
            if len(keys) >= max_keys:
                break
    return sorted(keys)[:max_keys]


# ---------------------------------------------------------------------------
# Vault Credential Store (`<case_dir>/vault/auth_profiles.json`, `0600`)
# ---------------------------------------------------------------------------

def _vault_profiles_path(case_dir: Path) -> Path:
    return Path(case_dir) / "vault" / "auth_profiles.json"


def load_auth_profiles(case_dir: Path) -> Dict[str, Dict[str, Any]]:
    path = _vault_profiles_path(case_dir)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def get_vault_secret_values(case_dir: Path) -> List[str]:
    """Return raw secret header/cookie values stored in Vault solely for report redaction."""
    profiles = load_auth_profiles(case_dir)
    secrets: List[str] = []
    for prof in profiles.values():
        if not isinstance(prof, dict):
            continue
        for v in (prof.get("headers") or {}).values():
            sv = str(v or "").strip()
            if len(sv) >= 6:
                secrets.append(sv)
                if sv.lower().startswith("bearer ") and len(sv) > 13:
                    secrets.append(sv[7:].strip())
        for v in (prof.get("cookies") or {}).values():
            sv = str(v or "").strip()
            if len(sv) >= 6:
                secrets.append(sv)
    return sorted(set(secrets), key=len, reverse=True)


def resolve_auth_headers(
    case_dir: Path,
    profile_id: str,
    base_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Clone `base_headers`, strip prior auth identity headers, and inject `profile_id` auth from Vault."""
    out: Dict[str, str] = {}
    for k, v in (base_headers or {}).items():
        if k.lower() not in _AUTH_IDENTITY_HEADERS:
            out[k] = v

    pid = (profile_id or "").strip()
    if not pid or pid.lower() in {"anon", "none", "anonymous"}:
        return out

    profiles = load_auth_profiles(case_dir)
    prof = profiles.get(pid)
    ensure(prof is not None, f"unknown auth_profile in vault: {pid!r}")
    assert prof is not None

    for hk, hv in (prof.get("headers") or {}).items():
        out[str(hk)] = str(hv)
    cookies = prof.get("cookies") or {}
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        existing_cookie_key = next((k for k in out if k.lower() == "cookie"), None)
        if existing_cookie_key:
            out[existing_cookie_key] = f"{out[existing_cookie_key]}; {cookie_str}"
        else:
            out["Cookie"] = cookie_str
    return out


def save_auth_profile(
    store: Any,
    profile_id: str,
    origin: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    role: Optional[str] = None,
    actor_id: str = "host-runtime",
) -> Dict[str, Any]:
    """Persist credentials into `0600` Vault (ZERO plaintext in ledger!) and bind verified `auth_session`."""
    norm_origin = normalize_origin_str(origin)
    ensure(bool(profile_id.strip()), "profile_id must be non-empty")
    ensure(bool(norm_origin), "origin must be non-empty")

    vault_dir = Path(store.case_dir) / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)
    if stat.S_IMODE(os.lstat(vault_dir).st_mode) & 0o077:
        os.chmod(vault_dir, 0o700)

    profiles = load_auth_profiles(store.case_dir)
    prev = profiles.get(profile_id) or {}
    next_epoch = int(prev.get("credential_epoch", 0)) + 1
    eff_role = (role or profile_id).strip()
    hdr_map = {str(k): str(v) for k, v in (headers or {}).items()}
    cookie_map = {str(k): str(v) for k, v in (cookies or {}).items()}

    profiles[profile_id] = {
        "origin": norm_origin,
        "role": eff_role,
        "headers": hdr_map,
        "cookies": cookie_map,
        "credential_epoch": next_epoch,
        "updated_at_ms": unix_millis(),
    }

    dest = _vault_profiles_path(store.case_dir)
    fd, tmp_path = tempfile.mkstemp(prefix=".auth.", dir=str(vault_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(profiles, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    # Build vault-safe opaque fingerprints (ZERO raw credential bytes on ledger!)
    secret_refs: List[Dict[str, Any]] = []
    for k, v in hdr_map.items():
        if v:
            secret_refs.append(
                {
                    "vault_entry_id": profile_id,
                    "key_name": k,
                    "secret_fingerprint": blake3_hex(v.encode("utf-8"))[:12],
                    "origin": norm_origin,
                    "principal": eff_role,
                    "credential_epoch": next_epoch,
                }
            )
    for k, v in cookie_map.items():
        if v:
            secret_refs.append(
                {
                    "vault_entry_id": profile_id,
                    "key_name": f"cookie:{k}",
                    "secret_fingerprint": blake3_hex(v.encode("utf-8"))[:12],
                    "origin": norm_origin,
                    "principal": eff_role,
                    "credential_epoch": next_epoch,
                }
            )

    receipt_bytes = json.dumps(
        {
            "kind": "vault_auth_profile_receipt",
            "profile_id": profile_id,
            "origin": norm_origin,
            "role": eff_role,
            "credential_epoch": next_epoch,
            "secret_refs": secret_refs,
        },
        ensure_ascii=False,
        sort_keys=True,
    ).encode("utf-8")
    art = store.store_artifact(
        receipt_bytes,
        media_type="application/json",
        label=f"auth-profile-{profile_id}",
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )

    safe_pid = re.sub(r"[^A-Za-z0-9_.:-]+", "-", profile_id).strip("-") or "auth"
    prim_id = f"prim-auth-{safe_pid}"[:120]
    store.record_primitive(
        Primitive(
            id=prim_id,
            kind="auth_session",
            target=norm_origin,
            summary=f"Vault auth_profile '{profile_id}' (role={eff_role}, epoch={next_epoch})",
            artifact_hashes=[art.hash],
            verified=True,
        ),
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )
    state = store.bind_capability_contract(
        prim_id,
        CapabilityContract(
            family=CapabilityFamily("auth_session"),
            target_scope=TargetScope.exact_origin(norm_origin),
            attributes={"role": eff_role, "profile_id": profile_id},
            material_ref={"ref_kind": "vault_profile", "profile_id": profile_id},
            verified=True,
            credential_epoch=next_epoch,
            principal=eff_role,
        ),
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )
    return {
        "ok": True,
        "profile_id": profile_id,
        "origin": norm_origin,
        "role": eff_role,
        "credential_epoch": next_epoch,
        "primitive_id": prim_id,
        "artifact_hash": art.hash,
        "secret_ref_count": len(secret_refs),
        "revision": state.revision,
    }


# ---------------------------------------------------------------------------
# Gate-Protected Wire HTTP Client & Dual-Side Artifact Persistence
# ---------------------------------------------------------------------------

class _NoRedirectError(Exception):
    def __init__(self, status: int, headers: Dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body


class _GatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, state: Any, max_redirects: int = 5) -> None:
        super().__init__()
        self._state = state
        self._remaining = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if self._remaining <= 0:
            return None
        self._remaining -= 1
        abs_url = urljoin(req.full_url, newurl)
        dec = check_target_egress_gate(self._state, abs_url, method="GET")
        if not dec.allowed:
            raise KernelError(f"redirect hop blocked by Risk Gate #1 ({dec.denial_kind}): {dec.reason}")
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _classify_response(
    state: Any,
    origin: str,
    status: int,
    body_text: str,
    headers: Dict[str, str],
) -> Tuple[str, Optional[str], Optional[str], Optional[Any]]:
    """Return `(signal, business_code, envelope_verdict, parsed_json)`."""
    parsed_json: Optional[Any] = None
    try:
        parsed_json = json.loads(body_text)
    except Exception:
        parsed_json = None

    # Signal classification
    if status in {401, 403}:
        signal = EndpointSignal.AUTH_WALL.value
    elif status == 404:
        signal = EndpointSignal.NOT_FOUND.value
    elif status == 429:
        signal = EndpointSignal.WAF_BLOCK.value
    elif 400 <= status <= 499:
        signal = EndpointSignal.CLIENT_ERROR.value
    elif 500 <= status <= 599:
        signal = EndpointSignal.SERVER_ERROR.value
    else:
        signal = EndpointSignal.ALLOWED.value

    # Check calibrated Soft-404 baseline
    baseline = state.origin_baselines.get(origin)
    if baseline and status == baseline.get("status"):
        bc = baseline.get("body_contains")
        blen = baseline.get("body_len")
        if bc and str(bc) in body_text:
            signal = EndpointSignal.SOFT404.value
        elif blen is not None and abs(len(body_text.encode("utf-8")) - int(blen)) <= 16 and status == 200:
            if baseline.get("note") and "soft404" in str(baseline.get("note")).lower():
                signal = EndpointSignal.SOFT404.value

    # Extract business_code using calibrated code_pointer or common JSON envelope pointers
    bcode: Optional[str] = None
    envelope_verdict: Optional[str] = None
    if isinstance(parsed_json, dict):
        code_ptr = None
        if baseline and isinstance(baseline.get("protocol_extractors"), dict):
            code_ptr = baseline["protocol_extractors"].get("code_pointer")
        ptrs = ([code_ptr] if code_ptr else []) + list(_DEFAULT_CODE_POINTERS)
        for ptr in ptrs:
            found, val = resolve_json_pointer(parsed_json, ptr)
            if found and val is not None and not isinstance(val, (dict, list)):
                bcode = str(val)
                break

        cal = state.origin_envelope_calibrations.get(origin) or {}
        denied_codes = set(cal.get("denied_codes") or [])
        success_codes = dict(cal.get("success_codes") or {})

        if bcode is not None and bcode in denied_codes:
            envelope_verdict = "business_denied"
        elif bcode is not None and bcode in success_codes:
            envelope_verdict = "business_success"
        elif parsed_json.get("ok") is False or parsed_json.get("success") is False:
            envelope_verdict = "business_denied"
        elif 200 <= status <= 299 and signal == EndpointSignal.ALLOWED.value:
            envelope_verdict = "business_success"
    elif 200 <= status <= 299 and signal == EndpointSignal.ALLOWED.value:
        envelope_verdict = "business_success"

    return signal, bcode, envelope_verdict, parsed_json


def _extract_secret_refs_from_response(
    resp_headers: Dict[str, str],
    origin: str,
    principal: str,
    credential_epoch: int,
    execution_id: str,
) -> List[Dict[str, Any]]:
    refs: List[Dict[str, Any]] = []
    for k, v in resp_headers.items():
        if k.lower() == "set-cookie" and v:
            cname = v.split("=", 1)[0].strip() or "cookie"
            refs.append(
                {
                    "key_name": f"set-cookie:{cname}",
                    "secret_fingerprint": blake3_hex(v.encode("utf-8"))[:12],
                    "origin": origin,
                    "principal": principal,
                    "credential_epoch": credential_epoch,
                    "minted_by_execution_id": execution_id,
                }
            )
    return refs


def execute_wire_request(
    store: Any,
    *,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
    auth_profile: Optional[str] = None,
    role: Optional[str] = None,
    vector: str = "",
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    timeout_secs: float = 8.0,
    follow_redirects: bool = False,
    record_execution: bool = True,
    actor: str = ActorRole.WORKER.value,
    actor_id: str = "holmes-harness",
) -> Dict[str, Any]:
    """Execute one Risk-Gate-#1-protected HTTP request and store content-addressed wire artifact."""
    state = store.load_state()
    method_u = (method or "GET").strip().upper()
    hdrs = dict(headers or {})
    if auth_profile:
        hdrs = resolve_auth_headers(store.case_dir, auth_profile, hdrs)
    eff_role = (role or auth_profile or "anon").strip()

    # Risk Gate #1 fail-closed check BEFORE opening any socket!
    gate = check_target_egress_gate(state, url, method=method_u, body=body, headers=hdrs)
    exec_id = f"exec-{unix_millis()}-{uuid.uuid4().hex[:6]}"
    started_ms = unix_millis()
    parsed = urlparse(url)
    origin = normalize_origin_str(url)
    path = parsed.path or "/"
    path_tpl = _templatize_path(path)

    if not gate.allowed:
        if record_execution:
            store.record_execution(
                ExecutionRecord(
                    id=exec_id,
                    actor=actor,
                    actor_id=actor_id,
                    tool="holmes_harness",
                    target=url,
                    args_preview=f"{method_u} {url}",
                    status=ExecutionStatus.DENIED.value,
                    started_at_ms=started_ms,
                    finished_at_ms=unix_millis(),
                    intent_id=intent_id,
                    attempt_id=attempt_id,
                    error=f"[{gate.denial_kind}] {gate.reason}",
                ),
                actor=actor,
                actor_id=actor_id,
            )
        return {
            "ok": False,
            "denied": True,
            "denial_kind": gate.denial_kind,
            "error": gate.reason,
            "execution_id": exec_id,
        }

    req_body_keys: List[str] = []
    if body:
        try:
            jb = json.loads(body)
            if isinstance(jb, dict):
                req_body_keys = sorted(str(k) for k in jb.keys())
        except Exception:
            pass

    data_bytes = body.encode("utf-8") if body is not None else None
    req = urllib.request.Request(url=url, data=data_bytes, method=method_u)
    for hk, hv in hdrs.items():
        req.add_header(hk, str(hv))

    # Bypass system HTTP proxy (crucial for loopback 127.0.0.1 and direct probes)
    handlers: List[Any] = [urllib.request.ProxyHandler({})]
    if url.startswith("https://"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    if follow_redirects:
        handlers.append(_GatedRedirectHandler(state))
    else:
        class _StopRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
                return None
        handlers.append(_StopRedirect())

    opener = urllib.request.build_opener(*handlers)
    t0 = time.monotonic()
    status: Optional[int] = None
    resp_headers: Dict[str, str] = {}
    resp_bytes = b""
    transport_error: Optional[str] = None
    try:
        with opener.open(req, timeout=timeout_secs) as resp:
            status = int(resp.status)
            resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
            resp_bytes = resp.read()
    except urllib.error.HTTPError as he:
        status = int(he.code)
        resp_headers = {str(k): str(v) for k, v in (he.headers.items() if he.headers else [])}
        try:
            resp_bytes = he.read()
        except Exception:
            resp_bytes = b""
    except Exception as exc:
        transport_error = str(exc)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    resp_text = resp_bytes.decode("utf-8", errors="replace")

    if status is None:
        if record_execution:
            store.record_execution(
                ExecutionRecord(
                    id=exec_id,
                    actor=actor,
                    actor_id=actor_id,
                    tool="holmes_harness",
                    target=url,
                    args_preview=f"{method_u} {url}",
                    status=ExecutionStatus.FAILED.value,
                    started_at_ms=started_ms,
                    finished_at_ms=unix_millis(),
                    intent_id=intent_id,
                    attempt_id=attempt_id,
                    error=transport_error,
                ),
                actor=actor,
                actor_id=actor_id,
            )
        return {
            "ok": False,
            "error": transport_error or "transport error",
            "execution_id": exec_id,
            "elapsed_ms": elapsed_ms,
        }

    signal, bcode, env_verdict, parsed_json = _classify_response(
        state, origin, status, resp_text, resp_headers
    )
    req_header_names = sorted({k.lower() for k in hdrs.keys()})
    exchange_doc = {
        "schema": "holmes.http_exchange.v1",
        "execution_id": exec_id,
        "request": {
            "method": method_u,
            "url": url,
            "origin": origin,
            "path": path,
            "path_template": path_tpl,
            "role": eff_role,
            "headers": hdrs,
            "req_header_names": req_header_names,
            "req_body_keys": req_body_keys,
            "body": body,
        },
        "response": {
            "status": status,
            "headers": resp_headers,
            "body": resp_text,
            "body_len": len(resp_bytes),
            "signal": signal,
            "business_code": bcode,
            "envelope_verdict": env_verdict,
            "elapsed_ms": elapsed_ms,
        },
    }
    art = store.store_artifact(
        json.dumps(exchange_doc, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/vnd.holmes.http-exchange+json",
        label=f"http-{method_u.lower()}-{status}",
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )

    ep_obs: Dict[str, Any] = {
        "method": method_u,
        "origin": origin,
        "path": path,
        "path_template": path_tpl,
        "role": eff_role,
        "vector": vector,
        "status": status,
        "signal": signal,
        "content_type": next((v for k, v in resp_headers.items() if k.lower() == "content-type"), None),
        "body_len": len(resp_bytes),
        "actor": actor,
        "execution_id": exec_id,
        "artifact_hash": art.hash,
        "intent_id": intent_id,
        "attempt_id": attempt_id,
        "on_wire": True,
        "observed_at_ms": unix_millis(),
        "req_header_names": req_header_names,
        "req_body_keys": req_body_keys,
        "envelope_verdict": env_verdict,
        "business_code": bcode,
        "calibration_source": "physical_anchor",
    }

    if record_execution:
        store.record_execution(
            ExecutionRecord(
                id=exec_id,
                actor=actor,
                actor_id=actor_id,
                tool="holmes_harness",
                target=url,
                args_preview=f"{method_u} {url} [{eff_role}] -> {status}",
                status=ExecutionStatus.SUCCEEDED.value,
                artifact_hashes=[art.hash],
                started_at_ms=started_ms,
                finished_at_ms=unix_millis(),
                intent_id=intent_id,
                attempt_id=attempt_id,
                endpoint=ep_obs,
            ),
            actor=actor,
            actor_id=actor_id,
        )
        # Fold read response keys & secret refs into ParameterDataflowGraph (V4)
        if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
            resp_keys = _collect_json_keys(parsed_json) if parsed_json is not None else []
            srefs = _extract_secret_refs_from_response(
                resp_headers, origin, eff_role, state.credential_epoch, exec_id
            )
            if resp_keys or srefs:
                store.v4.append_event(
                    {
                        "type": "parameter_dataflow_observed",
                        "execution_id": exec_id,
                        "resp_body_keys": resp_keys,
                        "secret_refs": srefs,
                    },
                    actor=ActorRole.RUNTIME.value,
                    actor_id=actor_id,
                )

    return {
        "ok": True,
        "execution_id": exec_id,
        "artifact_hash": art.hash,
        "method": method_u,
        "url": url,
        "origin": origin,
        "path": path,
        "path_template": path_tpl,
        "role": eff_role,
        "status": status,
        "headers": resp_headers,
        "body": resp_text,
        "parsed_json": parsed_json,
        "body_len": len(resp_bytes),
        "signal": signal,
        "business_code": bcode,
        "envelope_verdict": env_verdict,
        "req_header_names": req_header_names,
        "req_body_keys": req_body_keys,
        "elapsed_ms": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# Channel 1: Baseline & Soft-200 Envelope Calibration
# ---------------------------------------------------------------------------

def calibrate_baseline(
    store: Any,
    origin: str,
    *,
    auth_profile: Optional[str] = None,
    denied_probe_path: Optional[str] = None,
    owner_probe_path: Optional[str] = None,
    code_pointer: Optional[str] = None,
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    actor_id: str = "holmes-harness",
) -> Dict[str, Any]:
    """Send Canary probe + optional Soft-200 denied/owner arms and persist calibrated origin baseline."""
    norm_orig = normalize_origin_str(origin)
    canary_path = f"/__holmes_canary_{uuid.uuid4().hex[:8]}"
    canary_res = execute_wire_request(
        store,
        method="GET",
        url=f"{norm_orig}{canary_path}",
        attempt_id=attempt_id,
        intent_id=intent_id,
        role="canary",
        actor_id=actor_id,
    )
    ensure(canary_res.get("ok"), f"canary calibration failed: {canary_res.get('error')}")

    canary_status = int(canary_res["status"])
    canary_len = int(canary_res["body_len"])
    canary_body = str(canary_res.get("body") or "")
    soft404_detected = (200 <= canary_status <= 299)
    body_marker = canary_body[:96].strip() if soft404_detected and canary_body.strip() else None

    eff_code_ptr = code_pointer if (code_pointer and code_pointer.startswith("/")) else None
    ev_hashes = [canary_res["artifact_hash"]]

    denied_code: Optional[str] = None
    success_code: Optional[str] = None

    if denied_probe_path:
        dpath = denied_probe_path if denied_probe_path.startswith("/") else "/" + denied_probe_path
        dres = execute_wire_request(
            store,
            method="GET",
            url=f"{norm_orig}{dpath}",
            role="anon",
            attempt_id=attempt_id,
            intent_id=intent_id,
            actor_id=actor_id,
        )
        if dres.get("ok"):
            ev_hashes.append(dres["artifact_hash"])
            pj = dres.get("parsed_json")
            if isinstance(pj, dict):
                ptrs = ([eff_code_ptr] if eff_code_ptr else []) + list(_DEFAULT_CODE_POINTERS)
                for p in ptrs:
                    found, val = resolve_json_pointer(pj, p)
                    if found and val is not None and not isinstance(val, (dict, list)):
                        eff_code_ptr = eff_code_ptr or p
                        denied_code = str(val)
                        break

    if owner_probe_path and auth_profile:
        opath = owner_probe_path if owner_probe_path.startswith("/") else "/" + owner_probe_path
        ores = execute_wire_request(
            store,
            method="GET",
            url=f"{norm_orig}{opath}",
            auth_profile=auth_profile,
            role=auth_profile,
            attempt_id=attempt_id,
            intent_id=intent_id,
            actor_id=actor_id,
        )
        if ores.get("ok"):
            ev_hashes.append(ores["artifact_hash"])
            pj = ores.get("parsed_json")
            if isinstance(pj, dict) and eff_code_ptr:
                found, val = resolve_json_pointer(pj, eff_code_ptr)
                if found and val is not None and not isinstance(val, (dict, list)):
                    success_code = str(val)

    if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
        base_ev: Dict[str, Any] = {
            "type": "origin_baseline_calibrated",
            "origin": norm_orig,
            "status": canary_status,
            "body_len": canary_len,
            "note": "soft404_catchall_detected" if soft404_detected else "standard_404_baseline",
            "evidence_hashes": sorted(set(ev_hashes)),
        }
        if body_marker:
            base_ev["body_contains"] = body_marker
        if eff_code_ptr:
            base_ev["protocol_extractors"] = {"code_pointer": eff_code_ptr}
        store.v4.append_event(base_ev, actor=ActorRole.RUNTIME.value, actor_id=actor_id)

        if denied_code is not None:
            store.v4.append_event(
                {
                    "type": "origin_envelope_calibrated",
                    "origin": norm_orig,
                    "business_code": denied_code,
                    "verdict": "business_denied",
                    "source": "physical_anchor",
                    "evidence_hashes": sorted(set(ev_hashes)),
                },
                actor=ActorRole.RUNTIME.value,
                actor_id=actor_id,
            )
        if success_code is not None and success_code != denied_code:
            store.v4.append_event(
                {
                    "type": "origin_envelope_calibrated",
                    "origin": norm_orig,
                    "business_code": success_code,
                    "verdict": "business_success",
                    "source": "physical_anchor",
                    "evidence_hashes": sorted(set(ev_hashes)),
                },
                actor=ActorRole.RUNTIME.value,
                actor_id=actor_id,
            )
    else:
        assert store.v3 is not None
        store.v3.add_lead(
            f"[BASELINE:{norm_orig}] canary={canary_status} len={canary_len} "
            f"soft404={soft404_detected} denied_code={denied_code} success_code={success_code}",
            source=actor_id,
        )

    return {
        "ok": True,
        "origin": norm_orig,
        "canary_status": canary_status,
        "canary_body_len": canary_len,
        "soft404_detected": soft404_detected,
        "code_pointer": eff_code_ptr,
        "denied_code": denied_code,
        "success_code": success_code,
        "evidence_hashes": sorted(set(ev_hashes)),
    }


# ---------------------------------------------------------------------------
# Channel 2: Controlled Concurrent Batch Probe (`<= 32` workers + WAF breaker)
# ---------------------------------------------------------------------------

def batch_probe(
    store: Any,
    probes: Sequence[Dict[str, Any]],
    *,
    max_workers: int = 8,
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    timeout_secs: float = 8.0,
    actor_id: str = "holmes-harness",
) -> Dict[str, Any]:
    """Run controlled concurrent HTTP probes with per-origin `429`/WAF circuit breaker."""
    workers = max(1, min(32, int(max_workers)))
    breaker_lock = threading.Lock()
    waf_tripped_origins: Set[str] = set()
    waf_counts: Dict[str, int] = {}

    def _run_one(spec: Dict[str, Any]) -> Dict[str, Any]:
        url = str(spec["url"])
        orig = normalize_origin_str(url)
        with breaker_lock:
            if orig in waf_tripped_origins:
                return {
                    "ok": False,
                    "url": url,
                    "skipped": True,
                    "error": f"circuit breaker open for origin {orig} after repeated 429/WAF",
                }
        res = execute_wire_request(
            store,
            method=str(spec.get("method") or "GET").upper(),
            url=url,
            headers=spec.get("headers"),
            body=spec.get("body"),
            auth_profile=spec.get("auth_profile"),
            role=spec.get("role"),
            vector=str(spec.get("vector") or ""),
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            record_execution=True,
            actor_id=actor_id,
        )
        if res.get("status") == 429 or res.get("signal") == EndpointSignal.WAF_BLOCK.value:
            with breaker_lock:
                waf_counts[orig] = waf_counts.get(orig, 0) + 1
                if waf_counts[orig] >= 3:
                    waf_tripped_origins.add(orig)
        return res

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_run_one, list(probes)))

    compact_rows = [
        {
            "method": r.get("method"),
            "url": r.get("url"),
            "status": r.get("status"),
            "signal": r.get("signal"),
            "business_code": r.get("business_code"),
            "envelope_verdict": r.get("envelope_verdict"),
            "body_len": r.get("body_len"),
            "artifact_hash": r.get("artifact_hash"),
            "error": r.get("error"),
        }
        for r in results
    ]
    return {
        "ok": True,
        "count": len(results),
        "tripped_origins": sorted(waf_tripped_origins),
        "artifact_hashes": [r["artifact_hash"] for r in results if r.get("artifact_hash")],
        "results": compact_rows,
    }


# ---------------------------------------------------------------------------
# Channel 3: Symmetric Single-Variable Differential Run + "Write-A Read-B"
# ---------------------------------------------------------------------------

def _load_exchange_by_artifact(store: Any, artifact_hash: str) -> Dict[str, Any]:
    if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
        raw = store.v4.read_artifact(artifact_hash)
        return json.loads(raw.decode("utf-8"))
    raise KernelError(f"loading baseline exchange by artifact_hash requires V4 store: {artifact_hash}")


def differential_run(
    store: Any,
    baseline_arm: Dict[str, Any],
    perturbation: Dict[str, Any],
    *,
    readback_arm: Optional[Dict[str, Any]] = None,
    hypothesis_id: Optional[str] = None,
    competing_hypothesis_ids: Sequence[str] = (),
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    timeout_secs: float = 8.0,
    actor_id: str = "holmes-harness",
) -> Dict[str, Any]:
    """Execute symmetric single-variable differential experiment with optional 'Write-A Read-B' check.

    Guarantees 100% cloning of ALL non-auth headers (e.g. `X-CSRF-Token`, `X-Tenant-Version`,
    `Content-Type`) and the full JSON body skeleton from `baseline_arm`, mutating ONLY the
    single declared perturbation variable!
    """
    # 1. Establish or load positive baseline arm
    if baseline_arm.get("artifact_hash"):
        ex = _load_exchange_by_artifact(store, str(baseline_arm["artifact_hash"]))
        base_req = ex["request"]
        base_resp = ex["response"]
        base_res: Dict[str, Any] = {
            "ok": True,
            "execution_id": ex.get("execution_id", "loaded"),
            "artifact_hash": str(baseline_arm["artifact_hash"]),
            "method": base_req["method"],
            "url": base_req["url"],
            "headers": dict(base_req.get("headers") or {}),
            "body": base_req.get("body"),
            "status": base_resp["status"],
            "resp_body": base_resp.get("body", ""),
            "parsed_json": _try_json(base_resp.get("body")),
            "signal": base_resp.get("signal"),
            "business_code": base_resp.get("business_code"),
            "envelope_verdict": base_resp.get("envelope_verdict"),
            "req_header_names": base_req.get("req_header_names") or [],
            "req_body_keys": base_req.get("req_body_keys") or [],
        }
        base_req_headers = dict(base_req.get("headers") or {})
        base_req_body = base_req.get("body")
    else:
        base_req_headers = dict(baseline_arm.get("headers") or {})
        if baseline_arm.get("auth_profile"):
            base_req_headers = resolve_auth_headers(
                store.case_dir, str(baseline_arm["auth_profile"]), base_req_headers
            )
        base_req_body = baseline_arm.get("body")
        if isinstance(base_req_body, (dict, list)):
            base_req_body = json.dumps(base_req_body, ensure_ascii=False)
        live = execute_wire_request(
            store,
            method=str(baseline_arm.get("method") or "GET").upper(),
            url=str(baseline_arm["url"]),
            headers=base_req_headers,
            body=base_req_body,
            role=str(baseline_arm.get("role") or baseline_arm.get("auth_profile") or "owner"),
            vector="baseline",
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            actor_id=actor_id,
        )
        ensure(live.get("ok"), f"baseline_arm failed: {live.get('error')}")
        base_res = dict(live)
        base_res["resp_body"] = live.get("body", "")

    # 2. Pre-perturbation readback snapshot (when `readback_arm` supplied for "Write-A Read-B")
    pre_readback: Optional[Dict[str, Any]] = None
    if readback_arm is not None:
        rb_hdrs = dict(readback_arm.get("headers") or {})
        if readback_arm.get("auth_profile"):
            rb_hdrs = resolve_auth_headers(store.case_dir, str(readback_arm["auth_profile"]), rb_hdrs)
        pre_readback = execute_wire_request(
            store,
            method=str(readback_arm.get("method") or "GET").upper(),
            url=str(readback_arm["url"]),
            headers=rb_hdrs,
            body=readback_arm.get("body"),
            role=str(readback_arm.get("role") or readback_arm.get("auth_profile") or "readback_pre"),
            vector="readback_pre",
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            actor_id=actor_id,
        )

    # 3. Construct 100% symmetric perturbed request by cloning ALL non-auth headers & body skeleton
    pert_kind = str(perturbation.get("kind") or "cross_role").strip().lower()
    pert_method = str(perturbation.get("method_override") or base_res["method"]).upper()
    pert_url = str(perturbation.get("url_override") or base_res["url"])

    # Query param override (preserving all untouched query parameters)
    if perturbation.get("query_overrides"):
        pu = urlparse(pert_url)
        qmap = dict(parse_qsl(pu.query, keep_blank_values=True))
        for qk, qv in perturbation["query_overrides"].items():
            qmap[str(qk)] = str(qv)
        pert_url = urlunparse(pu._replace(query=urlencode(qmap)))

    # Clone ALL headers from baseline; swap ONLY auth identity if `auth_profile` is specified
    if "auth_profile" in perturbation:
        pert_headers = resolve_auth_headers(
            store.case_dir, str(perturbation["auth_profile"]), base_req_headers
        )
    else:
        pert_headers = dict(base_req_headers)

    for hk, hv in (perturbation.get("headers_override") or {}).items():
        if hv is None:
            for existing_k in [k for k in pert_headers if k.lower() == hk.lower()]:
                pert_headers.pop(existing_k, None)
        else:
            pert_headers[str(hk)] = str(hv)

    # Clone full JSON body skeleton and apply ONLY declared JSON pointer overrides
    pert_body = base_req_body
    if perturbation.get("body_override") is not None:
        bo = perturbation["body_override"]
        pert_body = json.dumps(bo, ensure_ascii=False) if isinstance(bo, (dict, list)) else str(bo)
    elif perturbation.get("json_pointer_overrides"):
        ensure(pert_body is not None, "json_pointer_overrides requires a JSON baseline body")
        parsed_body = json.loads(str(pert_body))
        for ptr, val in perturbation["json_pointer_overrides"].items():
            parsed_body = set_json_pointer(parsed_body, str(ptr), val)
        pert_body = json.dumps(parsed_body, ensure_ascii=False)

    pert_role = str(
        perturbation.get("role")
        or perturbation.get("auth_profile")
        or ("attacker" if pert_kind == "cross_role" else "perturbed")
    )

    # 4. Execute perturbed arm (or concurrent barrier burst for `concurrent_race`)
    concurrency = int(perturbation.get("concurrency", 1))
    if pert_kind == "concurrent_race" and concurrency > 1:
        barrier = threading.Barrier(concurrency)

        def _race_fire(idx: int) -> Dict[str, Any]:
            try:
                barrier.wait(timeout=3.0)
            except threading.BrokenBarrierError:
                pass
            return execute_wire_request(
                store,
                method=pert_method,
                url=pert_url,
                headers=pert_headers,
                body=pert_body,
                role=f"{pert_role}_{idx}",
                vector=f"race:{idx}",
                attempt_id=attempt_id,
                intent_id=intent_id,
                timeout_secs=timeout_secs,
                actor_id=actor_id,
            )

        with ThreadPoolExecutor(max_workers=min(16, concurrency)) as pool:
            race_runs = list(pool.map(_race_fire, range(concurrency)))
        pert_res = race_runs[0]
        race_winning_count = sum(
            1
            for rr in race_runs
            if rr.get("ok")
            and rr.get("status") is not None
            and 200 <= int(rr["status"]) <= 299
            and rr.get("envelope_verdict") != "business_denied"
        )
    else:
        pert_res = execute_wire_request(
            store,
            method=pert_method,
            url=pert_url,
            headers=pert_headers,
            body=pert_body,
            role=pert_role,
            vector=f"diff:{pert_kind}",
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            actor_id=actor_id,
        )
        race_runs = [pert_res]
        race_winning_count = 1 if (
            pert_res.get("ok")
            and pert_res.get("status") is not None
            and 200 <= int(pert_res["status"]) <= 299
            and pert_res.get("envelope_verdict") != "business_denied"
        ) else 0

    ensure(pert_res.get("ok"), f"perturbation arm failed: {pert_res.get('error')}")

    # 5. Post-perturbation readback ("Write-A Read-B" persistent state verification)
    post_readback: Optional[Dict[str, Any]] = None
    readback_changed_pointers: List[Dict[str, Any]] = []
    persistent_state_mutated: Optional[bool] = None
    if readback_arm is not None:
        rb_hdrs = dict(readback_arm.get("headers") or {})
        if readback_arm.get("auth_profile"):
            rb_hdrs = resolve_auth_headers(store.case_dir, str(readback_arm["auth_profile"]), rb_hdrs)
        post_readback = execute_wire_request(
            store,
            method=str(readback_arm.get("method") or "GET").upper(),
            url=str(readback_arm["url"]),
            headers=rb_hdrs,
            body=readback_arm.get("body"),
            role=str(readback_arm.get("role") or readback_arm.get("auth_profile") or "readback_post"),
            vector="readback_post",
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            actor_id=actor_id,
        )
        if pre_readback and pre_readback.get("ok") and post_readback.get("ok"):
            if pre_readback.get("parsed_json") is not None and post_readback.get("parsed_json") is not None:
                readback_changed_pointers = diff_json_pointers(
                    pre_readback["parsed_json"], post_readback["parsed_json"]
                )
                persistent_state_mutated = len(readback_changed_pointers) > 0
            else:
                persistent_state_mutated = pre_readback.get("body") != post_readback.get("body")

    # 6. Compute compact protocol & semantic differential
    pert_succeeded = (
        pert_res.get("status") is not None
        and 200 <= int(pert_res["status"]) <= 299
        and pert_res.get("envelope_verdict") != "business_denied"
        and pert_res.get("signal") not in {EndpointSignal.SOFT404.value, EndpointSignal.SOFT500.value}
    )
    body_diffs: List[Dict[str, Any]] = []
    if base_res.get("parsed_json") is not None and pert_res.get("parsed_json") is not None:
        body_diffs = diff_json_pointers(base_res["parsed_json"], pert_res["parsed_json"])[:32]

    # Check non-auth header symmetry explicitly
    base_non_auth = sorted(h for h in base_res.get("req_header_names", []) if h not in _AUTH_IDENTITY_HEADERS)
    pert_non_auth = sorted(h for h in pert_res.get("req_header_names", []) if h not in _AUTH_IDENTITY_HEADERS)
    missing_non_auth = sorted(set(base_non_auth) - set(pert_non_auth))

    # 7. Auto-link `EvidenceLink`s to hypothesis_id and competing_hypothesis_ids
    links: List[EvidenceLink] = []
    eff_att = attempt_id or "direct-diff"
    if hypothesis_id:
        links.append(
            EvidenceLink(
                attempt_id=eff_att,
                execution_id=str(base_res["execution_id"]),
                artifact_hash=str(base_res["artifact_hash"]),
                relation=EvidenceRelation.OWNER_BASELINE.value,
                subject={"kind": "hypothesis", "id": hypothesis_id},
                note=f"Baseline {base_res['status']} ({base_res.get('envelope_verdict')})",
            )
        )
        pert_rel = (
            EvidenceRelation.ATTACK.value
            if (pert_succeeded and persistent_state_mutated is not False)
            else EvidenceRelation.NEGATIVE_CONTROL.value
        )
        links.append(
            EvidenceLink(
                attempt_id=eff_att,
                execution_id=str(pert_res["execution_id"]),
                artifact_hash=str(pert_res["artifact_hash"]),
                relation=pert_rel,
                subject={"kind": "hypothesis", "id": hypothesis_id},
                note=f"Perturbation({pert_kind}) -> {pert_res['status']} ({pert_res.get('envelope_verdict')})",
            )
        )
        if post_readback and post_readback.get("artifact_hash"):
            links.append(
                EvidenceLink(
                    attempt_id=eff_att,
                    execution_id=str(post_readback["execution_id"]),
                    artifact_hash=str(post_readback["artifact_hash"]),
                    relation=EvidenceRelation.READBACK.value,
                    subject={"kind": "hypothesis", "id": hypothesis_id},
                    note=f"Write-A Read-B persistent_state_mutated={persistent_state_mutated}",
                )
            )
        for comp_hid in competing_hypothesis_ids:
            links.append(
                EvidenceLink(
                    attempt_id=eff_att,
                    execution_id=str(pert_res["execution_id"]),
                    artifact_hash=str(pert_res["artifact_hash"]),
                    relation=(
                        EvidenceRelation.CONTRADICTING.value
                        if pert_succeeded
                        else EvidenceRelation.SUPPORTING.value
                    ),
                    subject={"kind": "hypothesis", "id": str(comp_hid)},
                    note=f"Competing hypothesis differential ({pert_kind})",
                )
            )
        if store.ledger_format == LedgerFormat.V4 and store.v4 is not None and links:
            store.v4.append_event(
                {"type": "evidence_linked", "links": [l.to_dict() for l in links]},
                actor=ActorRole.RUNTIME.value,
                actor_id=actor_id,
            )

    return {
        "ok": True,
        "perturbation_kind": pert_kind,
        "header_symmetry_preserved": len(missing_non_auth) == 0,
        "missing_non_auth_headers": missing_non_auth,
        "baseline": {
            "status": base_res["status"],
            "signal": base_res.get("signal"),
            "business_code": base_res.get("business_code"),
            "envelope_verdict": base_res.get("envelope_verdict"),
            "artifact_hash": base_res["artifact_hash"],
            "req_header_names": base_res.get("req_header_names", []),
        },
        "perturbed": {
            "status": pert_res["status"],
            "signal": pert_res.get("signal"),
            "business_code": pert_res.get("business_code"),
            "envelope_verdict": pert_res.get("envelope_verdict"),
            "business_success": pert_succeeded,
            "artifact_hash": pert_res["artifact_hash"],
            "req_header_names": pert_res.get("req_header_names", []),
            "race_winning_count": race_winning_count,
            "race_artifact_hashes": [r["artifact_hash"] for r in race_runs if r.get("artifact_hash")],
        },
        "readback": {
            "checked": readback_arm is not None,
            "persistent_state_mutated": persistent_state_mutated,
            "changed_pointers": readback_changed_pointers[:16],
            "pre_artifact_hash": pre_readback.get("artifact_hash") if pre_readback else None,
            "post_artifact_hash": post_readback.get("artifact_hash") if post_readback else None,
        },
        "body_pointer_diffs": body_diffs,
        "evidence_links_recorded": len(links),
    }


def _try_json(text: Optional[str]) -> Optional[Any]:
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Channel 4: External Browser / HAR Exchange Ingestion (`ingest_exchange`)
# ---------------------------------------------------------------------------

def ingest_exchange(
    store: Any,
    request_data: Dict[str, Any],
    response_data: Dict[str, Any],
    *,
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    on_wire: bool = True,
    role: str = "browser",
    save_as_auth_profile: Optional[str] = None,
    actor_id: str = "browser-bridge",
) -> Dict[str, Any]:
    """Bridge an external browser MCP / HAR HTTP exchange into content-addressed ledger & Vault."""
    state = store.load_state()
    method = str(request_data.get("method") or "GET").upper()
    url = str(request_data.get("url") or "").strip()
    ensure(bool(url), "ingest_exchange requires request_data.url")
    hdrs = {str(k): str(v) for k, v in (request_data.get("headers") or {}).items()}
    body = request_data.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body, ensure_ascii=False)

    gate = check_target_egress_gate(state, url, method=method, body=body, headers=hdrs)
    ensure(gate.allowed, f"ingest_exchange blocked by Risk Gate #1 ({gate.denial_kind}): {gate.reason}")

    status = int(response_data.get("status", 200))
    resp_hdrs = {str(k): str(v) for k, v in (response_data.get("headers") or {}).items()}
    resp_body = response_data.get("body") or ""
    if isinstance(resp_body, (dict, list)):
        resp_body = json.dumps(resp_body, ensure_ascii=False)
    resp_text = str(resp_body)

    origin = normalize_origin_str(url)
    path = urlparse(url).path or "/"
    path_tpl = _templatize_path(path)
    signal, bcode, env_verdict, parsed_json = _classify_response(
        state, origin, status, resp_text, resp_hdrs
    )
    exec_id = f"exec-ing-{unix_millis()}-{uuid.uuid4().hex[:6]}"
    req_header_names = sorted({k.lower() for k in hdrs.keys()})
    req_body_keys: List[str] = []
    if body:
        jb = _try_json(str(body))
        if isinstance(jb, dict):
            req_body_keys = sorted(str(k) for k in jb.keys())

    exchange_doc = {
        "schema": "holmes.http_exchange.v1",
        "source": "ingest_exchange",
        "execution_id": exec_id,
        "request": {
            "method": method,
            "url": url,
            "origin": origin,
            "path": path,
            "path_template": path_tpl,
            "role": role,
            "headers": hdrs,
            "req_header_names": req_header_names,
            "req_body_keys": req_body_keys,
            "body": body,
        },
        "response": {
            "status": status,
            "headers": resp_hdrs,
            "body": resp_text,
            "body_len": len(resp_text.encode("utf-8")),
            "signal": signal,
            "business_code": bcode,
            "envelope_verdict": env_verdict,
        },
    }
    art = store.store_artifact(
        json.dumps(exchange_doc, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/vnd.holmes.http-exchange+json",
        label=f"ingest-{method.lower()}-{status}",
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )
    store.record_execution(
        ExecutionRecord(
            id=exec_id,
            actor=ActorRole.WORKER.value,
            actor_id=actor_id,
            tool="ingest_exchange",
            target=url,
            args_preview=f"INGEST {method} {url} -> {status}",
            status=ExecutionStatus.SUCCEEDED.value,
            artifact_hashes=[art.hash],
            started_at_ms=unix_millis(),
            finished_at_ms=unix_millis(),
            intent_id=intent_id,
            attempt_id=attempt_id,
            endpoint={
                "method": method,
                "origin": origin,
                "path": path,
                "path_template": path_tpl,
                "role": role,
                "vector": "ingested",
                "status": status,
                "signal": signal,
                "body_len": len(resp_text.encode("utf-8")),
                "actor": ActorRole.WORKER.value,
                "execution_id": exec_id,
                "artifact_hash": art.hash,
                "intent_id": intent_id,
                "attempt_id": attempt_id,
                "on_wire": bool(on_wire),
                "observed_at_ms": unix_millis(),
                "req_header_names": req_header_names,
                "req_body_keys": req_body_keys,
                "envelope_verdict": env_verdict,
                "business_code": bcode,
                "calibration_source": "physical_anchor" if on_wire else None,
            },
        ),
        actor=ActorRole.RUNTIME.value,
        actor_id=actor_id,
    )

    if store.ledger_format == LedgerFormat.V4 and store.v4 is not None:
        resp_keys = _collect_json_keys(parsed_json) if parsed_json is not None else []
        srefs = _extract_secret_refs_from_response(
            resp_hdrs, origin, role, state.credential_epoch, exec_id
        )
        if resp_keys or srefs:
            store.v4.append_event(
                {
                    "type": "parameter_dataflow_observed",
                    "execution_id": exec_id,
                    "resp_body_keys": resp_keys,
                    "secret_refs": srefs,
                },
                actor=ActorRole.RUNTIME.value,
                actor_id=actor_id,
            )

    auth_saved: Optional[Dict[str, Any]] = None
    if save_as_auth_profile:
        extracted_hdrs: Dict[str, str] = {}
        extracted_cookies: Dict[str, str] = {}
        for k, v in hdrs.items():
            if k.lower() in {"authorization", "x-api-key", "x-auth-token", "x-access-token"}:
                extracted_hdrs[k] = v
            elif k.lower() == "cookie":
                for seg in v.split(";"):
                    if "=" in seg:
                        ck, cv = seg.split("=", 1)
                        extracted_cookies[ck.strip()] = cv.strip()
        for k, v in resp_hdrs.items():
            if k.lower() == "set-cookie":
                pair = v.split(";", 1)[0]
                if "=" in pair:
                    ck, cv = pair.split("=", 1)
                    extracted_cookies[ck.strip()] = cv.strip()
        if isinstance(parsed_json, dict):
            for tok_k in ("access_token", "token", "jwt"):
                if isinstance(parsed_json.get(tok_k), str) and parsed_json[tok_k]:
                    extracted_hdrs.setdefault("Authorization", f"Bearer {parsed_json[tok_k]}")
        if extracted_hdrs or extracted_cookies:
            auth_saved = save_auth_profile(
                store,
                save_as_auth_profile,
                origin,
                headers=extracted_hdrs,
                cookies=extracted_cookies,
                role=role if role != "browser" else save_as_auth_profile,
                actor_id=actor_id,
            )

    return {
        "ok": True,
        "execution_id": exec_id,
        "artifact_hash": art.hash,
        "status": status,
        "signal": signal,
        "business_code": bcode,
        "envelope_verdict": env_verdict,
        "auth_profile_saved": auth_saved,
    }


# ---------------------------------------------------------------------------
# Channel 5: Lightweight Declarative `WirePlanSpec` / `HttpSequence` Runner
# ---------------------------------------------------------------------------

def _interpolate_vars(text: str, vars_bag: Dict[str, Any], run_macros: Dict[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in run_macros:
            return run_macros[key]
        if key in vars_bag:
            val = vars_bag[key]
            return val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        return match.group(0)

    return _VAR_INTERP_RE.sub(_repl, text)


def execute_http_sequence(
    store: Any,
    steps: Sequence[Dict[str, Any]],
    *,
    max_steps: int = 12,
    attempt_id: Optional[str] = None,
    intent_id: Optional[str] = None,
    clean_cookie_jar: bool = True,
    record_execution: bool = True,
    timeout_secs: float = 8.0,
    initial_vars: Optional[Dict[str, Any]] = None,
    actor_id: str = "holmes-wireplan",
) -> Dict[str, Any]:
    """Execute a bounded (`1..=12` steps) declarative `WirePlanSpec` / `HttpSequence`."""
    step_list = list(steps)
    ensure(1 <= len(step_list) <= max_steps, f"sequence requires 1..={max_steps} steps (got {len(step_list)})")

    run_macros = {
        "random_slug": f"hlm-{uuid.uuid4().hex[:8]}",
        "random_uuid": str(uuid.uuid4()),
        "random_ipv4": f"198.51.100.{random.randint(2, 250)}",
        "random_ipv4_2": f"203.0.113.{random.randint(2, 250)}",
    }
    vars_bag: Dict[str, Any] = dict(initial_vars or {})
    cookie_jar: Dict[str, str] = {} if clean_cookie_jar else {}

    step_reports: List[Dict[str, Any]] = []
    artifact_hashes: List[str] = []

    for idx, st in enumerate(step_list):
        sid = str(st.get("step_id") or f"step{idx}")
        raw_url = str(st.get("url") or "")
        if url_authority_contains_random_ipv4_macro(raw_url):
            return {
                "passed": False,
                "summary": f"step '{sid}' placed random_ipv4 macro inside URL authority",
                "failure_reason": "random_ipv4 forbidden in URL authority",
                "artifact_hashes": artifact_hashes,
                "steps": step_reports,
                "extracted_vars": vars_bag,
            }

        url = _interpolate_vars(raw_url, vars_bag, run_macros)
        method = str(st.get("method") or "GET").upper()
        hdrs: Dict[str, str] = {}
        for hk, hv in (st.get("headers") or {}).items():
            hdrs[str(hk)] = _interpolate_vars(str(hv), vars_bag, run_macros)

        if st.get("auth_profile"):
            hdrs = resolve_auth_headers(store.case_dir, str(st["auth_profile"]), hdrs)

        # Inject carried session cookies from earlier steps unless overridden
        if cookie_jar and not any(k.lower() == "cookie" for k in hdrs):
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookie_jar.items())

        raw_body = st.get("body")
        if isinstance(raw_body, (dict, list)):
            raw_body = json.dumps(raw_body, ensure_ascii=False)
        body = _interpolate_vars(str(raw_body), vars_bag, run_macros) if raw_body is not None else None

        res = execute_wire_request(
            store,
            method=method,
            url=url,
            headers=hdrs,
            body=body,
            role=str(st.get("auth_profile") or f"seq:{sid}"),
            vector=f"seq:{sid}",
            attempt_id=attempt_id,
            intent_id=intent_id,
            timeout_secs=timeout_secs,
            record_execution=record_execution,
            actor_id=actor_id,
        )
        if res.get("artifact_hash"):
            artifact_hashes.append(res["artifact_hash"])

        if not res.get("ok"):
            step_reports.append({"step_id": sid, "ok": False, "error": res.get("error")})
            return {
                "passed": False,
                "summary": f"step '{sid}' failed transport/gate: {res.get('error')}",
                "failure_reason": str(res.get("error")),
                "artifact_hashes": artifact_hashes,
                "steps": step_reports,
                "extracted_vars": vars_bag,
            }

        # Update cookie jar from Set-Cookie
        for k, v in (res.get("headers") or {}).items():
            if k.lower() == "set-cookie":
                pair = v.split(";", 1)[0]
                if "=" in pair:
                    ck, cv = pair.split("=", 1)
                    cookie_jar[ck.strip()] = cv.strip()

        resp_body = str(res.get("body") or "")
        resp_hdrs = {str(k).lower(): str(v) for k, v in (res.get("headers") or {}).items()}
        pjson = res.get("parsed_json")

        # Extract JSON pointers
        for var_name, ptr in (st.get("extract_json_pointers") or {}).items():
            found, val = resolve_json_pointer(pjson, str(ptr))
            if found:
                vars_bag[str(var_name)] = val
                vars_bag[f"{sid}.{var_name}"] = val

        # Extract headers if declared (`extract_headers`: {var_name: header_name})
        for var_name, hname in (st.get("extract_headers") or {}).items():
            if str(hname).lower() in resp_hdrs:
                val = resp_hdrs[str(hname).lower()]
                vars_bag[str(var_name)] = val
                vars_bag[f"{sid}.{var_name}"] = val

        # Auto-extract HTML CSRF tokens if requested or present
        if st.get("extract_html_csrf"):
            m = _HTML_CSRF_INPUT_RE.search(resp_body) or _HTML_CSRF_META_RE.search(resp_body)
            if m:
                var_name = str(st["extract_html_csrf"]) if isinstance(st["extract_html_csrf"], str) else "csrf_token"
                vars_bag[var_name] = m.group(2)
                vars_bag[f"{sid}.{var_name}"] = m.group(2)

        # Evaluate deterministic step assertions
        failure: Optional[str] = None
        if st.get("expect_status") is not None and res["status"] != int(st["expect_status"]):
            failure = f"step '{sid}' status={res['status']}, expected {st['expect_status']}"
        elif st.get("expect_body_contains"):
            want = _interpolate_vars(str(st["expect_body_contains"]), vars_bag, run_macros)
            if want not in resp_body:
                failure = f"step '{sid}' body missing {want!r}"
        elif st.get("expect_body_not_contains"):
            forbid = _interpolate_vars(str(st["expect_body_not_contains"]), vars_bag, run_macros)
            if forbid in resp_body:
                failure = f"step '{sid}' body unexpectedly contained {forbid!r}"
        elif st.get("expect_header_contains"):
            want_h = _interpolate_vars(str(st["expect_header_contains"]), vars_bag, run_macros).lower()
            if not any(want_h in f"{k}: {v}".lower() for k, v in resp_hdrs.items()):
                failure = f"step '{sid}' headers missing {want_h!r}"

        if failure is None and st.get("expect_json_pointer_equals"):
            for ptr, expected_val in st["expect_json_pointer_equals"].items():
                if isinstance(expected_val, str):
                    expected_val = _interpolate_vars(expected_val, vars_bag, run_macros)
                found, actual = resolve_json_pointer(pjson, str(ptr))
                if not found or actual != expected_val:
                    failure = f"step '{sid}' pointer {ptr!r} expected {expected_val!r}, got {actual!r}"
                    break

        if failure is None and st.get("expect_json_pointer_ne_var"):
            for ptr, ref_var in st["expect_json_pointer_ne_var"].items():
                found, actual = resolve_json_pointer(pjson, str(ptr))
                if not found:
                    failure = f"step '{sid}' pointer {ptr!r} not found for ne_var check"
                    break
                if ref_var not in vars_bag:
                    failure = f"step '{sid}' ne_var reference {ref_var!r} was not extracted"
                    break
                if actual == vars_bag[ref_var]:
                    failure = (
                        f"step '{sid}' persistent state unchanged: pointer {ptr!r} stayed "
                        f"equal to {ref_var!r} ({actual!r})"
                    )
                    break

        step_reports.append(
            {
                "step_id": sid,
                "status": res["status"],
                "signal": res["signal"],
                "envelope_verdict": res.get("envelope_verdict"),
                "artifact_hash": res.get("artifact_hash"),
                "passed": failure is None,
                "failure": failure,
            }
        )
        if failure is not None:
            return {
                "passed": False,
                "summary": failure,
                "failure_reason": failure,
                "artifact_hashes": artifact_hashes,
                "steps": step_reports,
                "extracted_vars": vars_bag,
            }

    return {
        "passed": True,
        "summary": f"http_sequence passed all {len(step_list)} steps",
        "failure_reason": None,
        "artifact_hashes": artifact_hashes,
        "steps": step_reports,
        "extracted_vars": vars_bag,
    }
