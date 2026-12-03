"""Lifecycle coordinator, state machine, policy, predicates, and recovery."""

from jarvis_core.lifecycle.coordinator import (
    AdapterCrashOrTimeoutError,
    JarvisCoordinator,
    TargetResolutionError,
)
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine, sign_decision
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry
from jarvis_core.lifecycle.recovery import RecoveryCoordinator
from jarvis_core.lifecycle.state_machine import InvalidTransitionError

__all__ = [
    "AdapterCrashOrTimeoutError",
    "ApprovalPolicyEngine",
    "InvalidTransitionError",
    "JarvisCoordinator",
    "RecoveryCoordinator",
    "TargetResolutionError",
    "TrustedPredicateRegistry",
    "sign_decision",
]
