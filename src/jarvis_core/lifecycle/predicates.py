"""Trusted, versioned, allowlisted verification predicate registry."""

from __future__ import annotations

from dataclasses import dataclass
import uuid
from typing import Callable, Dict, Mapping, Optional, Tuple

from jarvis_core.contracts.action import ExpectedEffect, Precondition
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    JsonValue,
    utc_now_iso,
)
from jarvis_core.contracts.observation import ObservationCompleteness, ObservationRecord
from jarvis_core.contracts.verification import (
    PredicateEvaluation,
    VerificationOutcome,
    VerificationPhase,
    VerificationRecord,
)
from jarvis_core.ports.executor import EvidenceStorePort

PredicateFn = Callable[
    [ExpectedEffect, ObservationRecord, EvidenceStorePort],
    Tuple[VerificationOutcome, str],
]


@dataclass(frozen=True, slots=True)
class RegisteredPredicate:
    predicate_id: str
    version: str
    evaluator_id: str
    fn: PredicateFn


class TrustedPredicateRegistry:
    """Allowlisted predicate registry that enforces independent observation."""

    def __init__(self) -> None:
        self._predicates: Dict[Tuple[str, str], RegisteredPredicate] = {}
        self._register_defaults()

    def register(
        self, predicate_id: str, version: str, evaluator_id: str, fn: PredicateFn
    ) -> None:
        self._predicates[(predicate_id, version)] = RegisteredPredicate(
            predicate_id=predicate_id,
            version=version,
            evaluator_id=evaluator_id,
            fn=fn,
        )

    def has(self, predicate_id: str, version: str) -> bool:
        return (predicate_id, version) in self._predicates

    def evaluate_preconditions(
        self,
        *,
        adapter_id: str,
        action_id: str,
        preflight_check_id: str,
        preconditions: Tuple[Precondition, ...],
        observation: ObservationRecord,
        evidence_store: EvidenceStorePort,
        verification_id: Optional[str] = None,
    ) -> Tuple[Optional[FailureRecord], VerificationRecord]:
        """Evaluate all declared preconditions against a fresh independent observation."""
        ver_id = verification_id or f"ver-{uuid.uuid4().hex[:12]}"
        if not preconditions:
            ver = VerificationRecord(
                verification_id=ver_id,
                attempt_id=None,
                action_id=action_id,
                task_id=observation.task_id,
                outcome=VerificationOutcome.VERIFIED,
                independent_observer_verified=observation.observer_trust == EvidenceSourceTrust.INDEPENDENT_TRUSTED,
                observation_ids=(observation.observation_id,),
                verified_at_utc=utc_now_iso(),
                phase=VerificationPhase.PRECONDITION,
                preflight_check_id=preflight_check_id,
                trace_id=observation.trace_id,
            )
            return None, ver

        effects = tuple(
            ExpectedEffect(
                effect_id=f"pre-{idx}",
                predicate_id=p.predicate_id,
                predicate_version=p.predicate_version,
                target_id=p.target_id,
                parameters=p.parameters,
                required=True,
            )
            for idx, p in enumerate(preconditions)
        )
        ver = self.evaluate_effects(
            verification_id=ver_id,
            attempt_id=None,
            action_id=action_id,
            task_id=observation.task_id,
            adapter_id=adapter_id,
            expected_effects=effects,
            observations=(observation,),
            evidence_store=evidence_store,
            trace_id=observation.trace_id,
            phase=VerificationPhase.PRECONDITION,
            preflight_check_id=preflight_check_id,
        )
        if ver.outcome == VerificationOutcome.VERIFIED:
            return None, ver
        reason = ver.failure.message if ver.failure else "Precondition not satisfied"
        return (
            FailureRecord(
                category=FailureCategory.PRECONDITION_FAILED,
                code="precondition_failed",
                message=reason,
                retryable=False,
                requires_reconciliation=False,
            ),
            ver,
        )

    def evaluate_effects(
        self,
        *,
        verification_id: str,
        attempt_id: Optional[str],
        action_id: str,
        task_id: str,
        adapter_id: str,
        expected_effects: Tuple[ExpectedEffect, ...],
        observations: Tuple[ObservationRecord, ...],
        evidence_store: EvidenceStorePort,
        trace_id: str,
        phase: VerificationPhase = VerificationPhase.POST_EXECUTION,
        preflight_check_id: Optional[str] = None,
    ) -> VerificationRecord:
        """Evaluate expected effects strictly against independent, integrity-checked observations."""
        # 1. Enforce independent observation path
        trusted_obs = [
            obs
            for obs in observations
            if obs.observer_trust == EvidenceSourceTrust.INDEPENDENT_TRUSTED
            and obs.observer_id != adapter_id
        ]
        if not trusted_obs:
            return VerificationRecord(
                verification_id=verification_id,
                attempt_id=attempt_id,
                action_id=action_id,
                task_id=task_id,
                outcome=VerificationOutcome.UNVERIFIED,
                independent_observer_verified=False,
                observation_ids=tuple(o.observation_id for o in observations),
                verified_at_utc=utc_now_iso(),
                failure=FailureRecord(
                    category=FailureCategory.UNTRUSTED_EVIDENCE,
                    code="no_independent_observation",
                    message="No independent trusted observation available; adapter self-reports cannot prove outcomes.",
                    retryable=False,
                    requires_reconciliation=True,
                ),
                phase=phase,
                preflight_check_id=preflight_check_id,
                trace_id=trace_id,
            )

        primary_obs = trusted_obs[-1]

        # 2. Verify evidence integrity in EvidenceStorePort
        for ref in primary_obs.evidence_refs:
            try:
                evidence_store.get(ref)
            except Exception as exc:
                return VerificationRecord(
                    verification_id=verification_id,
                    attempt_id=attempt_id,
                    action_id=action_id,
                    task_id=task_id,
                    outcome=VerificationOutcome.UNVERIFIED,
                    independent_observer_verified=False,
                    observation_ids=(primary_obs.observation_id,),
                    verified_at_utc=utc_now_iso(),
                    failure=FailureRecord(
                        category=FailureCategory.UNTRUSTED_EVIDENCE,
                        code="evidence_integrity_failed",
                        message=f"Evidence integrity check failed for {ref.evidence_id}: {exc}",
                        retryable=False,
                        requires_reconciliation=True,
                    ),
                    phase=phase,
                preflight_check_id=preflight_check_id,
                trace_id=trace_id,
                )

        if primary_obs.completeness == ObservationCompleteness.UNAVAILABLE:
            return VerificationRecord(
                verification_id=verification_id,
                attempt_id=attempt_id,
                action_id=action_id,
                task_id=task_id,
                outcome=VerificationOutcome.UNVERIFIED,
                independent_observer_verified=False,
                observation_ids=(primary_obs.observation_id,),
                verified_at_utc=utc_now_iso(),
                failure=FailureRecord(
                    category=FailureCategory.OBSERVATION_FAILURE,
                    code="observation_unavailable",
                    message="Independent observation was unavailable.",
                    retryable=False,
                    requires_reconciliation=True,
                ),
                phase=phase,
                preflight_check_id=preflight_check_id,
                trace_id=trace_id,
            )

        if not expected_effects:
            return VerificationRecord(
                verification_id=verification_id,
                attempt_id=attempt_id,
                action_id=action_id,
                task_id=task_id,
                outcome=VerificationOutcome.UNVERIFIED,
                independent_observer_verified=True,
                observation_ids=(primary_obs.observation_id,),
                verified_at_utc=utc_now_iso(),
                failure=FailureRecord(
                    category=FailureCategory.VERIFICATION_INCONCLUSIVE,
                    code="no_expected_effects",
                    message="Action declared no expected effects to verify.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                phase=phase,
                preflight_check_id=preflight_check_id,
                trace_id=trace_id,
            )

        # 3. Evaluate each expected effect with allowlisted predicate
        evals: list[PredicateEvaluation] = []
        any_required_failed = False
        any_required_unverified = False

        for effect in expected_effects:
            reg = self._predicates.get((effect.predicate_id, effect.predicate_version))
            if reg is None:
                outcome = VerificationOutcome.FAILED
                reason = f"Unregistered or untrusted predicate {effect.predicate_id}@{effect.predicate_version}"
                evaluator_id = "registry:reject"
            else:
                outcome, reason = reg.fn(effect, primary_obs, evidence_store)
                evaluator_id = reg.evaluator_id

            evals.append(
                PredicateEvaluation(
                    effect_id=effect.effect_id,
                    predicate_id=effect.predicate_id,
                    predicate_version=effect.predicate_version,
                    evaluator_id=evaluator_id,
                    outcome=outcome,
                    evidence_ids=tuple(r.evidence_id for r in primary_obs.evidence_refs),
                    reason=reason,
                )
            )
            if effect.required:
                if outcome == VerificationOutcome.FAILED:
                    any_required_failed = True
                elif outcome == VerificationOutcome.UNVERIFIED:
                    any_required_unverified = True

        if any_required_failed:
            overall = VerificationOutcome.FAILED
            failure = FailureRecord(
                category=FailureCategory.VERIFICATION_FAILURE,
                code="expected_effect_failed",
                message="One or more required expected effects were conclusively contradicted.",
                retryable=False,
                requires_reconciliation=False,
            )
        elif any_required_unverified:
            overall = VerificationOutcome.UNVERIFIED
            failure = FailureRecord(
                category=FailureCategory.VERIFICATION_INCONCLUSIVE,
                code="expected_effect_unverified",
                message="One or more required expected effects could not be conclusively verified.",
                retryable=False,
                requires_reconciliation=True,
            )
        else:
            overall = VerificationOutcome.VERIFIED
            failure = None

        return VerificationRecord(
            verification_id=verification_id,
            attempt_id=attempt_id,
            action_id=action_id,
            task_id=task_id,
            outcome=overall,
            independent_observer_verified=True,
            predicate_evaluations=tuple(evals),
            observation_ids=(primary_obs.observation_id,),
            verified_at_utc=utc_now_iso(),
            failure=failure,
            phase=phase,
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )

    def _register_defaults(self) -> None:
        self.register("fs.file_exists", "1.0", "builtin:fs:1.0", _eval_file_exists)
        self.register(
            "fs.content_sha256_equals",
            "1.0",
            "builtin:fs:1.0",
            _eval_content_sha256_equals,
        )
        self.register("ui.window_exists", "1.0", "builtin:ui:1.0", _eval_window_exists)
        self.register("ui.window_foreground", "1.0", "builtin:ui:1.0", _eval_window_foreground)
        self.register(
            "ui.control_value_equals",
            "1.0",
            "builtin:ui:1.0",
            _eval_control_value_equals,
        )
        self.register("ui.control_exists", "1.0", "builtin:ui:1.0", _eval_control_exists)
        self.register(
            "ui.control_toggle_state",
            "1.0",
            "builtin:ui:1.0",
            _eval_control_toggle_state,
        )
        self.register("ui.control_selected", "1.0", "builtin:ui:1.0", _eval_control_selected)
        self.register(
            "ui.control_expand_state",
            "1.0",
            "builtin:ui:1.0",
            _eval_control_expand_state,
        )
        self.register(
            "ui.control_scroll_position",
            "1.0",
            "builtin:ui:1.0",
            _eval_control_scroll_position,
        )


def _eval_file_exists(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state: Mapping[str, JsonValue] = obs.structured_state
    if "file_exists" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'file_exists'"
    expected = bool(effect.parameters.get("expected", True))
    actual = bool(state["file_exists"])
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"file_exists == {expected}"
    return VerificationOutcome.FAILED, f"Expected file_exists={expected}, observed {actual}"


def _eval_content_sha256_equals(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if not state.get("file_exists", False):
        return VerificationOutcome.FAILED, "Target file does not exist"
    actual_hash = state.get("content_sha256")
    if not isinstance(actual_hash, str):
        return VerificationOutcome.UNVERIFIED, "Observation missing 'content_sha256'"
    expected_hash = effect.parameters.get("sha256")
    if actual_hash == expected_hash:
        return VerificationOutcome.VERIFIED, "File SHA-256 matches expected content"
    return VerificationOutcome.FAILED, f"SHA-256 mismatch: expected {expected_hash}, got {actual_hash}"


def _eval_window_exists(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "window_exists" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'window_exists'"
    expected = bool(effect.parameters.get("expected", True))
    actual = bool(state["window_exists"])
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"window_exists == {expected}"
    return VerificationOutcome.FAILED, f"Expected window_exists={expected}, observed {actual}"


def _eval_window_foreground(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "is_foreground" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'is_foreground'"
    expected = bool(effect.parameters.get("expected", True))
    actual = bool(state["is_foreground"])
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"is_foreground == {expected}"
    return VerificationOutcome.FAILED, f"Expected is_foreground={expected}, observed {actual}"


def _eval_control_value_equals(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "control_value" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'control_value'"
    expected = effect.parameters.get("expected_value")
    actual = state["control_value"]
    if actual == expected:
        return VerificationOutcome.VERIFIED, "Control value matches expected"
    return VerificationOutcome.FAILED, f"Control value mismatch: expected {expected!r}, got {actual!r}"


def _eval_control_exists(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "control_exists" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'control_exists'"
    expected = bool(effect.parameters.get("expected", True))
    actual = bool(state["control_exists"])
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"control_exists == {expected}"
    return VerificationOutcome.FAILED, f"Expected control_exists={expected}, observed {actual}"


def _eval_control_toggle_state(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "toggle_state" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'toggle_state'"
    expected = effect.parameters.get("expected_state")
    actual = state["toggle_state"]
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"toggle_state == {expected!r}"
    return VerificationOutcome.FAILED, f"Toggle state mismatch: expected {expected!r}, got {actual!r}"


def _eval_control_selected(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "is_selected" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'is_selected'"
    expected = bool(effect.parameters.get("expected", True))
    actual = bool(state["is_selected"])
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"is_selected == {expected}"
    return VerificationOutcome.FAILED, f"Selection mismatch: expected {expected}, got {actual}"


def _eval_control_expand_state(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    if "expand_collapse_state" not in state:
        return VerificationOutcome.UNVERIFIED, "Observation missing 'expand_collapse_state'"
    expected = effect.parameters.get("expected_state")
    actual = state["expand_collapse_state"]
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"expand_collapse_state == {expected!r}"
    return (
        VerificationOutcome.FAILED,
        f"ExpandCollapse state mismatch: expected {expected!r}, got {actual!r}",
    )


def _eval_control_scroll_position(
    effect: ExpectedEffect,
    obs: ObservationRecord,
    _store: EvidenceStorePort,
) -> Tuple[VerificationOutcome, str]:
    state = obs.structured_state
    axis = str(effect.parameters.get("axis", "vertical"))
    key = "v_scroll_pct" if axis == "vertical" else "h_scroll_pct"
    if key not in state:
        return VerificationOutcome.UNVERIFIED, f"Observation missing {key!r}"
    expected = effect.parameters.get("expected_pct")
    actual = state[key]
    if actual == expected:
        return VerificationOutcome.VERIFIED, f"{key} == {expected!r}"
    return VerificationOutcome.FAILED, f"Scroll position mismatch: expected {expected!r}, got {actual!r}"
