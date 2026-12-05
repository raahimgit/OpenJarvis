"""Lifecycle coordinator, state machine, policy, predicates, and recovery."""

from jarvis_core.lifecycle.coordinator import (
    AdapterCrashOrTimeoutError,
    JarvisCoordinator,
    TargetResolutionError,
)
from jarvis_core.lifecycle.policy import (
    DEFAULT_RISK_LIMITS,
    ApprovalPolicyEngine,
    RiskApprovalLimits,
    sign_decision,
)
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry
from jarvis_core.lifecycle.recovery import RecoveryCoordinator, StaleReconciliationError
from jarvis_core.lifecycle.state_machine import InvalidTransitionError

__all__ = [
    "AdapterCrashOrTimeoutError",
    "ApprovalPolicyEngine",
    "DEFAULT_RISK_LIMITS",
    "InvalidTransitionError",
    "JarvisCoordinator",
    "RecoveryCoordinator",
    "RiskApprovalLimits",
    "StaleReconciliationError",
    "TargetResolutionError",
    "TrustedPredicateRegistry",
    "sign_decision",
]
