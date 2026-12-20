"""Jarvis JCS V2 normative schema, registry, canonicalization, and digest module.

Implements docs/security/JARVIS_JCS_V2.md without altering any V1 canonicalization,
digest, or HMAC verification behavior.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, Union

JCS_V2_SCHEME = "jarvis-jcs-sha256-v2"

# Closed initial V2 registry (JARVIS_JCS_V2.md §2)
V2_LOCATOR_STRATEGY = "window_identity"
V2_LOCATOR_VERSION = "1.0"
V2_OPERATION = "ui.window_activate"
V2_OPERATION_VERSION = "1.0"
V2_PREDICATE_ID = "ui.window_foreground"
V2_PREDICATE_VERSION = "1.0"
V2_NOTEPAD_OPERATION = "notepad.create_and_save"
V2_NOTEPAD_OPERATION_VERSION = "1.0"
V2_FILE_PREDICATE_ID = "fs.content_sha256_equals"
V2_FILE_PREDICATE_VERSION = "1.0"

V2_DIGEST_DOMAINS: FrozenSet[str] = frozenset(
    {
        "target",
        "arguments",
        "expected_effects",
        "action",
        "task",
        "approval_binding",
    }
)

# Numeric & resource bounds (JARVIS_JCS_V2.md §3, §4, §5, §9)
MAX_SAFE_INT = (1 << 53) - 1  # 9_007_199_254_740_991
MIN_SAFE_INT = -MAX_SAFE_INT
MAX_RAW_JSON_BYTES = 1_048_576  # 1 MiB
MAX_CANONICAL_OUTPUT_BYTES = 1_048_576  # 1 MiB
MAX_NESTING_DEPTH = 64
MAX_TOTAL_JSON_VALUES = 10_000
MAX_OBJECT_MEMBERS = 1_024
MAX_ARRAY_ELEMENTS = 4_096
MAX_DECODED_STRING_BYTES = 65_536  # 64 KiB
MAX_AGGREGATE_STRING_BYTES = 524_288  # 512 KiB
MAX_WORKER_REQUEST_BYTES = 1_048_576  # 1 MiB

MIN_TIMEOUT_MS = 1
MAX_TIMEOUT_MS = 60_000
MIN_MAX_ATTEMPTS = 1
MAX_MAX_ATTEMPTS = 3
MIN_FRESHNESS_TTL_MS = 1
MAX_FRESHNESS_TTL_MS = 60_000

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HWND_RE = re.compile(r"^0x(?:0|[1-9a-f][0-9a-f]{0,15})$")
_UTC_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
)

_RISK_CLASSES = frozenset({"low", "medium", "high", "critical"})
_IDEMPOTENCY_CLASSES = frozenset({"idempotent", "non_idempotent", "unknown"})


class JcsV2Error(ValueError):
    """Base error for V2 parsing, schema, resource-limit, and JCS failures."""


class JcsV2ResourceLimitError(JcsV2Error):
    """Raised when a document or constructed value exceeds §5 resource bounds."""


class JcsV2SchemaError(JcsV2Error):
    """Raised when a value violates V2 registry, type, or schema constraints."""


class JcsV2ProvenanceError(JcsV2Error):
    """Raised when V1/V2 record provenance is missing, unknown, or conflicting."""


class _FloatToken:
    """Preserves raw JSON floating-point token distinction until schema validation."""

    __slots__ = ("value",)

    def __init__(self, value: float) -> None:
        if not math.isfinite(value):
            raise JcsV2SchemaError("Non-finite float token is rejected")
        self.value = value


def _ensure_valid_unicode_scalar_str(s: str, *, context: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JcsV2SchemaError(f"Invalid Unicode scalar sequence (lone surrogate) in {context}") from exc
    return s


def _parse_json_float_token(raw: str) -> _FloatToken:
    val = float(raw)
    return _FloatToken(val)


def _parse_json_int_token(raw: str) -> int:
    val = int(raw, 10)
    if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
        raise JcsV2SchemaError(f"Integer token out of safe range [-(2^53-1), +(2^53-1)]: {raw}")
    return val


def _unwrap_tokens(value: Any) -> Any:
    if isinstance(value, _FloatToken):
        return value.value
    if isinstance(value, list):
        return [_unwrap_tokens(v) for v in value]
    if isinstance(value, dict):
        return {k: _unwrap_tokens(v) for k, v in value.items()}
    return value


def _check_structural_limits(
    value: Any,
    *,
    depth: int,
    state: Dict[str, int],
) -> None:
    if depth > MAX_NESTING_DEPTH:
        raise JcsV2ResourceLimitError(f"Nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}")
    state["values"] += 1
    if state["values"] > MAX_TOTAL_JSON_VALUES:
        raise JcsV2ResourceLimitError(
            f"Total JSON values exceeded limit {MAX_TOTAL_JSON_VALUES}"
        )

    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            raise JcsV2SchemaError(f"Integer {value} out of safe range")
        return
    if isinstance(value, _FloatToken):
        if not math.isfinite(value.value):
            raise JcsV2SchemaError("Non-finite float is rejected")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise JcsV2SchemaError("Non-finite float is rejected")
        return
    if isinstance(value, str):
        _ensure_valid_unicode_scalar_str(value, context="string")
        b = len(value.encode("utf-8"))
        if b > MAX_DECODED_STRING_BYTES:
            raise JcsV2ResourceLimitError(
                f"String byte length {b} exceeds limit {MAX_DECODED_STRING_BYTES}"
            )
        state["str_bytes"] += b
        if state["str_bytes"] > MAX_AGGREGATE_STRING_BYTES:
            raise JcsV2ResourceLimitError(
                f"Aggregate string bytes exceeded limit {MAX_AGGREGATE_STRING_BYTES}"
            )
        return
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_ARRAY_ELEMENTS:
            raise JcsV2ResourceLimitError(
                f"Array length {len(value)} exceeds limit {MAX_ARRAY_ELEMENTS}"
            )
        for item in value:
            _check_structural_limits(item, depth=depth + 1, state=state)
        return
    if isinstance(value, Mapping):
        if len(value) > MAX_OBJECT_MEMBERS:
            raise JcsV2ResourceLimitError(
                f"Object member count {len(value)} exceeds limit {MAX_OBJECT_MEMBERS}"
            )
        for k, v in value.items():
            if not isinstance(k, str):
                raise JcsV2SchemaError(f"Object key must be string, got {type(k).__name__}")
            _ensure_valid_unicode_scalar_str(k, context="object_key")
            kb = len(k.encode("utf-8"))
            if kb > MAX_DECODED_STRING_BYTES:
                raise JcsV2ResourceLimitError(
                    f"Key byte length {kb} exceeds limit {MAX_DECODED_STRING_BYTES}"
                )
            state["str_bytes"] += kb
            if state["str_bytes"] > MAX_AGGREGATE_STRING_BYTES:
                raise JcsV2ResourceLimitError(
                    f"Aggregate string/key bytes exceeded limit {MAX_AGGREGATE_STRING_BYTES}"
                )
            _check_structural_limits(v, depth=depth + 1, state=state)
        return
    raise JcsV2SchemaError(f"Unsupported runtime value type: {type(value).__name__}")


def parse_v2_json_bytes(raw_bytes: bytes) -> Any:
    """Parse raw UTF-8 JSON bytes with duplicate-key, token-kind, and resource-limit checks."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise JcsV2SchemaError("Raw JSON input must be bytes")
    if len(raw_bytes) > MAX_RAW_JSON_BYTES:
        raise JcsV2ResourceLimitError(
            f"Raw JSON document {len(raw_bytes)} bytes exceeds limit {MAX_RAW_JSON_BYTES}"
        )
    try:
        text = bytes(raw_bytes).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise JcsV2SchemaError(f"Invalid UTF-8 in JSON document: {exc}") from exc

    def _reject_dup_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            _ensure_valid_unicode_scalar_str(k, context="json_key")
            if k in out:
                raise JcsV2SchemaError(f"Duplicate JSON object key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(c: str) -> Any:
        raise JcsV2SchemaError(f"Non-standard JSON constant rejected: {c!r}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_float=_parse_json_float_token,
            parse_int=_parse_json_int_token,
            parse_constant=_reject_constant,
        )
    except JcsV2Error:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise JcsV2SchemaError(f"Malformed JSON document: {exc}") from exc

    _check_structural_limits(parsed, depth=1, state={"values": 0, "str_bytes": 0})
    return parsed


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme (JCS)
# ---------------------------------------------------------------------------


def format_jcs_number(num: Union[int, float]) -> str:
    """Format an int or finite IEEE 754 binary64 float per RFC 8785 §3.2.2.3 (ECMA-262)."""
    if isinstance(num, bool):
        raise JcsV2SchemaError("Boolean cannot be formatted as a JCS number")
    if isinstance(num, int):
        if num < MIN_SAFE_INT or num > MAX_SAFE_INT:
            raise JcsV2SchemaError(f"Integer {num} out of safe range")
        return str(num)
    if not isinstance(num, float) or not math.isfinite(num):
        raise JcsV2SchemaError(f"Non-finite or non-float number rejected: {num!r}")
    if num == 0.0:
        return "0"

    sign = "-" if num < 0.0 else ""
    ax = abs(num)
    s = repr(ax)
    if "e" in s or "E" in s:
        mant_s, exp_s = s.lower().split("e")
        exp = int(exp_s)
    else:
        mant_s = s
        exp = 0

    if "." in mant_s:
        int_p, frac_p = mant_s.split(".")
        if int_p == "0":
            stripped = frac_p.lstrip("0")
            leading_zeros = len(frac_p) - len(stripped)
            digits = stripped.rstrip("0")
            n = -leading_zeros
        else:
            digits = (int_p + frac_p).rstrip("0")
            n = len(int_p)
    else:
        digits = mant_s.rstrip("0")
        n = len(mant_s) + exp

    if ("e" in s or "E" in s) and "." in mant_s:
        if mant_s.startswith("0."):
            n += exp
        else:
            n += exp

    k = len(digits)
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        e = n - 1
        e_sign = "+" if e >= 0 else "-"
        body = f"{mant}e{e_sign}{abs(e)}"
    return f"{sign}{body}"


def _escape_jcs_string(s: str) -> str:
    _ensure_valid_unicode_scalar_str(s, context="jcs_string")
    out: List[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x09:
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs_inner(value: Any, parts: List[str]) -> None:
    if value is None:
        parts.append("null")
    elif isinstance(value, bool):
        parts.append("true" if value else "false")
    elif isinstance(value, _FloatToken):
        parts.append(format_jcs_number(value.value))
    elif isinstance(value, (int, float)):
        parts.append(format_jcs_number(value))
    elif isinstance(value, str):
        parts.append(_escape_jcs_string(value))
    elif isinstance(value, (list, tuple)):
        parts.append("[")
        for idx, item in enumerate(value):
            if idx:
                parts.append(",")
            _serialize_jcs_inner(item, parts)
        parts.append("]")
    elif isinstance(value, Mapping):
        parts.append("{")
        sorted_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        for idx, k in enumerate(sorted_keys):
            if idx:
                parts.append(",")
            parts.append(_escape_jcs_string(k))
            parts.append(":")
            _serialize_jcs_inner(value[k], parts)
        parts.append("}")
    else:
        raise JcsV2SchemaError(f"Unsupported type for JCS serialization: {type(value).__name__}")


def jcs_canonicalize(value: Any) -> bytes:
    """Validate structural limits and serialize *value* to canonical RFC 8785 UTF-8 bytes."""
    _check_structural_limits(value, depth=1, state={"values": 0, "str_bytes": 0})
    parts: List[str] = []
    _serialize_jcs_inner(value, parts)
    out = "".join(parts).encode("utf-8")
    if len(out) > MAX_CANONICAL_OUTPUT_BYTES:
        raise JcsV2ResourceLimitError(
            f"Canonical JCS output {len(out)} bytes exceeds limit {MAX_CANONICAL_OUTPUT_BYTES}"
        )
    return out


def compute_v2_digest(domain: str, payload: Any) -> str:
    """Compute jarvis-jcs-sha256-v2 digest for *domain* and *payload*."""
    if domain not in V2_DIGEST_DOMAINS:
        raise JcsV2SchemaError(f"Invalid V2 digest domain: {domain!r}")
    canonical = jcs_canonicalize(payload)
    prefix = f"Jarvis\0{JCS_V2_SCHEME}\0{domain}\0".encode("ascii")
    return f"sha256:{hashlib.sha256(prefix + canonical).hexdigest()}"


# ---------------------------------------------------------------------------
# Strict typed validators (shared by raw JSON parsers & direct constructors)
# ---------------------------------------------------------------------------


def _require_mapping_exact(
    obj: Any, *, required_keys: FrozenSet[str], context: str
) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise JcsV2SchemaError(f"{context} must be a JSON object")
    keys = set(obj.keys())
    if keys != required_keys:
        missing = sorted(required_keys - keys)
        extra = sorted(keys - required_keys)
        raise JcsV2SchemaError(f"{context} schema mismatch missing={missing} extra={extra}")
    return obj


def _require_bool(val: Any, *, field: str) -> bool:
    if not isinstance(val, bool):
        raise JcsV2SchemaError(f"{field} must be a JSON boolean")
    return val


def _require_int_token(val: Any, *, field: str, min_val: int, max_val: int) -> int:
    if isinstance(val, (bool, _FloatToken, float)) or not isinstance(val, int):
        raise JcsV2SchemaError(f"{field} must be an integer token (not bool/float)")
    if val < min_val or val > max_val:
        raise JcsV2SchemaError(f"{field}={val} out of range [{min_val}, {max_val}]")
    return val


def _require_nonempty_str(
    val: Any,
    *,
    field: str,
    max_utf8_bytes: int = 4096,
    no_leading_trailing_ws: bool = False,
) -> str:
    if not isinstance(val, str):
        raise JcsV2SchemaError(f"{field} must be a string")
    _ensure_valid_unicode_scalar_str(val, context=field)
    b = len(val.encode("utf-8"))
    if b == 0 or b > max_utf8_bytes:
        raise JcsV2SchemaError(f"{field} UTF-8 length {b} out of range [1, {max_utf8_bytes}]")
    if not val.strip():
        raise JcsV2SchemaError(f"{field} must not be whitespace-only")
    if no_leading_trailing_ws and val != val.strip():
        raise JcsV2SchemaError(f"{field} must not have leading/trailing whitespace")
    return val


def _require_utc_rfc3339(val: Any, *, field: str) -> str:
    s = _require_nonempty_str(val, field=field, max_utf8_bytes=64)
    if not _UTC_RFC3339_RE.match(s):
        raise JcsV2SchemaError(f"{field} must be UTC RFC 3339 ending in 'Z': {s!r}")
    try:
        datetime.fromisoformat(s[:-1] + "+00:00")
    except ValueError as exc:
        raise JcsV2SchemaError(f"{field} is not a valid UTC timestamp: {exc}") from exc
    return s


@dataclass(frozen=True, slots=True)
class V2DigestEnvelope:
    digest_scheme: str
    digest_domain: str
    digest: str

    def __post_init__(self) -> None:
        if self.digest_scheme != JCS_V2_SCHEME:
            raise JcsV2SchemaError(f"Unsupported digest_scheme: {self.digest_scheme!r}")
        if self.digest_domain not in V2_DIGEST_DOMAINS:
            raise JcsV2SchemaError(f"Unsupported digest_domain: {self.digest_domain!r}")
        if not isinstance(self.digest, str) or not _DIGEST_RE.match(self.digest):
            raise JcsV2SchemaError(f"Malformed V2 digest: {self.digest!r}")

    def to_dict(self) -> Dict[str, str]:
        return {
            "digest_scheme": self.digest_scheme,
            "digest_domain": self.digest_domain,
            "digest": self.digest,
        }


def validate_v2_digest_envelope(raw: Any, *, expected_domain: Optional[str] = None) -> V2DigestEnvelope:
    m = _require_mapping_exact(
        raw,
        required_keys=frozenset({"digest_scheme", "digest_domain", "digest"}),
        context="digest_envelope",
    )
    env = V2DigestEnvelope(
        digest_scheme=_require_nonempty_str(m["digest_scheme"], field="digest_scheme", max_utf8_bytes=64),
        digest_domain=_require_nonempty_str(m["digest_domain"], field="digest_domain", max_utf8_bytes=64),
        digest=_require_nonempty_str(m["digest"], field="digest", max_utf8_bytes=128),
    )
    if expected_domain is not None and env.digest_domain != expected_domain:
        raise JcsV2SchemaError(
            f"digest_domain mismatch: got {env.digest_domain!r}, expected {expected_domain!r}"
        )
    return env


@dataclass(frozen=True, slots=True)
class V2WindowSelector:
    title_exact: str
    require_visible: bool
    require_enabled: bool

    def __post_init__(self) -> None:
        t = _require_nonempty_str(
            self.title_exact,
            field="window_selector.title_exact",
            max_utf8_bytes=1024,
            no_leading_trailing_ws=True,
        )
        if len(t) < 1 or len(t) > 256:
            raise JcsV2SchemaError("window_selector.title_exact scalar length must be 1..256")
        _require_bool(self.require_visible, field="window_selector.require_visible")
        _require_bool(self.require_enabled, field="window_selector.require_enabled")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title_exact": self.title_exact,
            "require_visible": self.require_visible,
            "require_enabled": self.require_enabled,
        }


def validate_v2_locator(raw: Any) -> V2WindowSelector:
    outer = _require_mapping_exact(
        raw, required_keys=frozenset({"window_selector"}), context="semantic_locator"
    )
    ws = _require_mapping_exact(
        outer["window_selector"],
        required_keys=frozenset({"title_exact", "require_visible", "require_enabled"}),
        context="window_selector",
    )
    return V2WindowSelector(
        title_exact=ws["title_exact"],
        require_visible=ws["require_visible"],
        require_enabled=ws["require_enabled"],
    )


def validate_v2_target_payload(raw: Any) -> Dict[str, Any]:
    m = _require_mapping_exact(
        raw,
        required_keys=frozenset({"target_id", "adapter_namespace", "strategy", "semantic_locator", "version"}),
        context="target",
    )
    strategy = _require_nonempty_str(m["strategy"], field="target.strategy", max_utf8_bytes=64)
    version = _require_nonempty_str(m["version"], field="target.version", max_utf8_bytes=32)
    if strategy == "filesystem_path" and version == "1.0":
        if m["adapter_namespace"] != "windows.filesystem":
            raise JcsV2SchemaError("filesystem_path@1.0 requires adapter_namespace='windows.filesystem'")
        locator = _require_mapping_exact(m["semantic_locator"], required_keys=frozenset({"path", "allowed_root"}), context="target.semantic_locator")
        path = _require_nonempty_str(locator["path"], field="target.semantic_locator.path", max_utf8_bytes=4096)
        allowed_root = _require_nonempty_str(locator["allowed_root"], field="target.semantic_locator.allowed_root", max_utf8_bytes=4096)
        if path != path.strip() or allowed_root != allowed_root.strip() or "\x00" in path + allowed_root:
            raise JcsV2SchemaError("target paths must be trimmed and contain no NUL")
        return {
            "target_id": _require_nonempty_str(m["target_id"], field="target.target_id", max_utf8_bytes=256),
            "adapter_namespace": "windows.filesystem",
            "strategy": strategy,
            "semantic_locator": {"path": path, "allowed_root": allowed_root},
            "version": version,
        }
    if strategy != V2_LOCATOR_STRATEGY or version != V2_LOCATOR_VERSION:
        raise JcsV2SchemaError(f"Unregistered V2 locator: {strategy}@{version}")
    ws = validate_v2_locator(m["semantic_locator"])
    return {
        "target_id": _require_nonempty_str(m["target_id"], field="target.target_id", max_utf8_bytes=256),
        "adapter_namespace": _require_nonempty_str(
            m["adapter_namespace"], field="target.adapter_namespace", max_utf8_bytes=128
        ),
        "strategy": strategy,
        "semantic_locator": {"window_selector": ws.to_dict()},
        "version": version,
    }


def validate_v2_arguments_payload(raw: Any) -> Dict[str, Any]:
    m = _require_mapping_exact(raw, required_keys=frozenset({"payload"}), context="arguments")
    raw_payload = m["payload"]
    if isinstance(raw_payload, Mapping) and set(raw_payload) == {"output_path", "allowed_root", "text", "content_sha256"}:
        payload = _require_mapping_exact(
            raw_payload,
            required_keys=frozenset({"output_path", "allowed_root", "text", "content_sha256"}),
            context="arguments.payload",
        )
        output_path = _require_nonempty_str(payload["output_path"], field="arguments.payload.output_path", max_utf8_bytes=4096)
        allowed_root = _require_nonempty_str(payload["allowed_root"], field="arguments.payload.allowed_root", max_utf8_bytes=4096)
        text = _require_nonempty_str(payload["text"], field="arguments.payload.text", max_utf8_bytes=65536)
        digest = _require_nonempty_str(payload["content_sha256"], field="arguments.payload.content_sha256", max_utf8_bytes=71)
        if output_path != output_path.strip() or allowed_root != allowed_root.strip() or "\x00" in output_path + allowed_root:
            raise JcsV2SchemaError("Notepad paths must be trimmed and contain no NUL")
        if not _DIGEST_RE.fullmatch(digest):
            raise JcsV2SchemaError("arguments.payload.content_sha256 must be sha256:<64 lowercase hex>")
        return {"payload": {"output_path": output_path, "allowed_root": allowed_root, "text": text, "content_sha256": digest}}
    p = _require_mapping_exact(
        m["payload"], required_keys=frozenset({"require_visible"}), context="arguments.payload"
    )
    req_vis = _require_bool(p["require_visible"], field="arguments.payload.require_visible")
    return {"payload": {"require_visible": req_vis}}


def validate_v2_expected_effects_payload(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, (list, tuple)) or len(raw) != 1:
        raise JcsV2SchemaError("expected_effects must be an array with exactly 1 V2 effect")
    eff = _require_mapping_exact(
        raw[0],
        required_keys=frozenset(
            {"effect_id", "predicate_id", "predicate_version", "target_id", "parameters", "required", "version"}
        ),
        context="expected_effects[0]",
    )
    pred_id = _require_nonempty_str(eff["predicate_id"], field="predicate_id", max_utf8_bytes=128)
    pred_ver = _require_nonempty_str(eff["predicate_version"], field="predicate_version", max_utf8_bytes=32)
    if pred_id == V2_PREDICATE_ID and pred_ver == V2_PREDICATE_VERSION:
        params = _require_mapping_exact(eff["parameters"], required_keys=frozenset({"expected"}), context="expected_effects[0].parameters")
        expected_val = _require_bool(params["expected"], field="expected_effects[0].parameters.expected")
        if expected_val is not True:
            raise JcsV2SchemaError("ui.window_foreground@1.0 requires parameters.expected == true")
        normalized_params = {"expected": True}
    elif pred_id == V2_FILE_PREDICATE_ID and pred_ver == V2_FILE_PREDICATE_VERSION:
        params = _require_mapping_exact(eff["parameters"], required_keys=frozenset({"sha256"}), context="expected_effects[0].parameters")
        digest = _require_nonempty_str(params["sha256"], field="expected_effects[0].parameters.sha256", max_utf8_bytes=71)
        if not _DIGEST_RE.fullmatch(digest):
            raise JcsV2SchemaError("fs.content_sha256_equals@1.0 requires sha256:<64 lowercase hex>")
        normalized_params = {"sha256": digest}
    else:
        raise JcsV2SchemaError(f"Unregistered V2 predicate: {pred_id}@{pred_ver}")
    return [
        {
            "effect_id": _require_nonempty_str(eff["effect_id"], field="effect_id", max_utf8_bytes=256),
            "predicate_id": pred_id,
            "predicate_version": pred_ver,
            "target_id": _require_nonempty_str(eff["target_id"], field="target_id", max_utf8_bytes=256),
            "parameters": normalized_params,
            "required": _require_bool(eff["required"], field="required"),
            "version": _require_nonempty_str(eff["version"], field="version", max_utf8_bytes=32),
        }
    ]


def validate_v2_action_payload(raw: Any) -> Dict[str, Any]:
    req_keys = frozenset(
        {
            "task_id",
            "action_id",
            "sequence_index",
            "depends_on",
            "operation",
            "operation_version",
            "target_digest",
            "arguments_digest",
            "risk_class",
            "idempotency",
            "required",
            "externally_consequential",
            "preconditions",
            "expected_effects_digest",
            "timeout_ms",
            "max_attempts",
            "target_freshness_ttl_ms",
            "version",
        }
    )
    m = _require_mapping_exact(raw, required_keys=req_keys, context="action")
    op = _require_nonempty_str(m["operation"], field="action.operation", max_utf8_bytes=128)
    op_ver = _require_nonempty_str(m["operation_version"], field="action.operation_version", max_utf8_bytes=32)
    if (op, op_ver) not in {(V2_OPERATION, V2_OPERATION_VERSION), (V2_NOTEPAD_OPERATION, V2_NOTEPAD_OPERATION_VERSION)}:
        raise JcsV2SchemaError(f"Unregistered V2 operation: {op}@{op_ver}")
    if not isinstance(m["preconditions"], (list, tuple)) or len(m["preconditions"]) != 0:
        raise JcsV2SchemaError("action.preconditions must be an empty array in initial V2 registry")
    if not isinstance(m["depends_on"], (list, tuple)):
        raise JcsV2SchemaError("action.depends_on must be an array")
    deps = [_require_nonempty_str(d, field="action.depends_on[]", max_utf8_bytes=256) for d in m["depends_on"]]
    if len(set(deps)) != len(deps):
        raise JcsV2SchemaError("action.depends_on must not contain duplicates")
    risk = _require_nonempty_str(m["risk_class"], field="action.risk_class", max_utf8_bytes=32)
    if risk not in _RISK_CLASSES:
        raise JcsV2SchemaError(f"Invalid risk_class: {risk!r}")
    idem = _require_nonempty_str(m["idempotency"], field="action.idempotency", max_utf8_bytes=32)
    if idem not in _IDEMPOTENCY_CLASSES:
        raise JcsV2SchemaError(f"Invalid idempotency: {idem!r}")
    if op == V2_NOTEPAD_OPERATION:
        if risk != "high" or idem != "non_idempotent" or m["externally_consequential"] is not True:
            raise JcsV2SchemaError("notepad.create_and_save@1.0 requires high, non_idempotent, externally consequential policy")

    return {
        "task_id": _require_nonempty_str(m["task_id"], field="action.task_id", max_utf8_bytes=256),
        "action_id": _require_nonempty_str(m["action_id"], field="action.action_id", max_utf8_bytes=256),
        "sequence_index": _require_int_token(
            m["sequence_index"], field="action.sequence_index", min_val=0, max_val=MAX_SAFE_INT
        ),
        "depends_on": deps,
        "operation": op,
        "operation_version": op_ver,
        "target_digest": validate_v2_digest_envelope(m["target_digest"], expected_domain="target").to_dict(),
        "arguments_digest": validate_v2_digest_envelope(
            m["arguments_digest"], expected_domain="arguments"
        ).to_dict(),
        "risk_class": risk,
        "idempotency": idem,
        "required": _require_bool(m["required"], field="action.required"),
        "externally_consequential": _require_bool(
            m["externally_consequential"], field="action.externally_consequential"
        ),
        "preconditions": [],
        "expected_effects_digest": validate_v2_digest_envelope(
            m["expected_effects_digest"], expected_domain="expected_effects"
        ).to_dict(),
        "timeout_ms": _require_int_token(
            m["timeout_ms"], field="action.timeout_ms", min_val=MIN_TIMEOUT_MS, max_val=MAX_TIMEOUT_MS
        ),
        "max_attempts": _require_int_token(
            m["max_attempts"], field="action.max_attempts", min_val=MIN_MAX_ATTEMPTS, max_val=MAX_MAX_ATTEMPTS
        ),
        "target_freshness_ttl_ms": _require_int_token(
            m["target_freshness_ttl_ms"],
            field="action.target_freshness_ttl_ms",
            min_val=MIN_FRESHNESS_TTL_MS,
            max_val=MAX_FRESHNESS_TTL_MS,
        ),
        "version": _require_nonempty_str(m["version"], field="action.version", max_utf8_bytes=32),
    }


def validate_v2_task_payload(raw: Any) -> Dict[str, Any]:
    m = _require_mapping_exact(raw, required_keys=frozenset({"task_id", "actions"}), context="task")
    task_id = _require_nonempty_str(m["task_id"], field="task.task_id", max_utf8_bytes=256)
    actions_raw = m["actions"]
    if not isinstance(actions_raw, (list, tuple)) or len(actions_raw) == 0:
        raise JcsV2SchemaError("task.actions must be a non-empty array")
    actions: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    prev_seq = -1
    for idx, item in enumerate(actions_raw):
        entry = _require_mapping_exact(
            item,
            required_keys=frozenset({"action_id", "sequence_index", "depends_on", "action_digest"}),
            context=f"task.actions[{idx}]",
        )
        aid = _require_nonempty_str(entry["action_id"], field=f"task.actions[{idx}].action_id", max_utf8_bytes=256)
        if aid in seen_ids:
            raise JcsV2SchemaError(f"Duplicate action_id in task: {aid!r}")
        seq = _require_int_token(
            entry["sequence_index"],
            field=f"task.actions[{idx}].sequence_index",
            min_val=0,
            max_val=MAX_SAFE_INT,
        )
        if seq <= prev_seq:
            raise JcsV2SchemaError("task.actions must be strictly ordered by sequence_index")
        prev_seq = seq
        if not isinstance(entry["depends_on"], (list, tuple)):
            raise JcsV2SchemaError(f"task.actions[{idx}].depends_on must be an array")
        deps = [
            _require_nonempty_str(d, field=f"task.actions[{idx}].depends_on[]", max_utf8_bytes=256)
            for d in entry["depends_on"]
        ]
        if len(set(deps)) != len(deps):
            raise JcsV2SchemaError("task.actions[].depends_on must contain unique IDs")
        for d in deps:
            if d not in seen_ids:
                raise JcsV2SchemaError(f"task.actions[{idx}] depends_on unknown/non-earlier action {d!r}")
        seen_ids.add(aid)
        env = validate_v2_digest_envelope(entry["action_digest"], expected_domain="action").to_dict()
        actions.append(
            {
                "action_id": aid,
                "sequence_index": seq,
                "depends_on": deps,
                "action_digest": env,
            }
        )
    return {"task_id": task_id, "actions": actions}


def validate_v2_approval_binding_payload(raw: Any) -> Dict[str, Any]:
    m = _require_mapping_exact(
        raw,
        required_keys=frozenset(
            {"task_id", "action_id", "task_digest", "action_digest", "authorized_target_identity", "one_time"}
        ),
        context="approval_binding",
    )
    one_time = _require_bool(m["one_time"], field="approval_binding.one_time")
    if one_time is not True:
        raise JcsV2SchemaError("approval_binding.one_time must be true")
    tid_raw = m["authorized_target_identity"]
    if isinstance(tid_raw, Mapping) and tid_raw.get("identity_type") == "filesystem_path":
        tid = _require_mapping_exact(tid_raw, required_keys=frozenset({"identity_type", "path", "allowed_root", "parent_identity"}), context="authorized_target_identity")
        parent = _require_mapping_exact(tid["parent_identity"], required_keys=frozenset({"device", "inode"}), context="authorized_target_identity.parent_identity")
        device = _require_int_token(parent["device"], field="authorized_target_identity.parent_identity.device", min_val=1, max_val=MAX_SAFE_INT)
        inode = _require_int_token(parent["inode"], field="authorized_target_identity.parent_identity.inode", min_val=1, max_val=MAX_SAFE_INT)
        path = _require_nonempty_str(tid["path"], field="authorized_target_identity.path", max_utf8_bytes=4096)
        root = _require_nonempty_str(tid["allowed_root"], field="authorized_target_identity.allowed_root", max_utf8_bytes=4096)
        authorized_identity = {"identity_type": "filesystem_path", "path": path, "allowed_root": root, "parent_identity": {"device": device, "inode": inode}}
    else:
        tid = _require_mapping_exact(
            tid_raw,
            required_keys=frozenset({"hwnd", "process_id", "process_created_at_utc", "executable_name", "class_name"}),
            context="authorized_target_identity",
        )
        hwnd = _require_nonempty_str(tid["hwnd"], field="authorized_target_identity.hwnd", max_utf8_bytes=32)
        if not _HWND_RE.match(hwnd):
            raise JcsV2SchemaError(f"Invalid canonical HWND: {hwnd!r}")
        pid = _require_int_token(
            tid["process_id"], field="authorized_target_identity.process_id", min_val=1, max_val=4_294_967_295
        )
        authorized_identity = {
            "hwnd": hwnd,
            "process_id": pid,
            "process_created_at_utc": _require_utc_rfc3339(tid["process_created_at_utc"], field="authorized_target_identity.process_created_at_utc"),
            "executable_name": _require_nonempty_str(tid["executable_name"], field="authorized_target_identity.executable_name", max_utf8_bytes=4096),
            "class_name": _require_nonempty_str(tid["class_name"], field="authorized_target_identity.class_name", max_utf8_bytes=4096),
        }
    return {
        "task_id": _require_nonempty_str(m["task_id"], field="approval_binding.task_id", max_utf8_bytes=256),
        "action_id": _require_nonempty_str(m["action_id"], field="approval_binding.action_id", max_utf8_bytes=256),
        "task_digest": validate_v2_digest_envelope(m["task_digest"], expected_domain="task").to_dict(),
        "action_digest": validate_v2_digest_envelope(m["action_digest"], expected_domain="action").to_dict(),
        "authorized_target_identity": authorized_identity,
        "one_time": True,
    }


def validate_v2_payload(domain: str, raw: Any) -> Any:
    """Validate *raw* against the V2 schema for *domain* and return unwrapped JSON values."""
    if domain == "target":
        return validate_v2_target_payload(raw)
    if domain == "arguments":
        return validate_v2_arguments_payload(raw)
    if domain == "expected_effects":
        return validate_v2_expected_effects_payload(raw)
    if domain == "action":
        return validate_v2_action_payload(raw)
    if domain == "task":
        return validate_v2_task_payload(raw)
    if domain == "approval_binding":
        return validate_v2_approval_binding_payload(raw)
    raise JcsV2SchemaError(f"Unknown V2 digest domain: {domain!r}")


def parse_and_digest_v2(domain: str, raw_bytes: bytes) -> Tuple[Any, str]:
    """Parse raw JSON bytes, validate V2 schema before canonicalization, and compute V2 digest."""
    parsed = parse_v2_json_bytes(raw_bytes)
    validated = validate_v2_payload(domain, parsed)
    return validated, compute_v2_digest(domain, validated)


def discriminate_record_version(
    record: Mapping[str, Any],
    *,
    provenance: Optional[str] = None,
) -> str:
    """Explicitly discriminate V1 vs V2 records; fail closed on missing/conflicting provenance."""
    if not isinstance(record, Mapping):
        raise JcsV2ProvenanceError("Record must be a mapping")
    scheme = record.get("digest_scheme")
    has_v1_alias = "action_plan_digest" in record

    if provenance == "v1_legacy_provenance":
        if scheme is not None:
            raise JcsV2ProvenanceError("Conflicting V1 provenance with digest_scheme present")
        return "v1"
    if provenance is not None and provenance != JCS_V2_SCHEME:
        raise JcsV2ProvenanceError(f"Unknown record provenance: {provenance!r}")

    if scheme == JCS_V2_SCHEME:
        if has_v1_alias:
            raise JcsV2ProvenanceError("V1 action_plan_digest is forbidden in V2 records")
        return "v2"
    raise JcsV2ProvenanceError(
        "Missing or untrusted record provenance: V1 requires explicit trusted provenance"
    )
