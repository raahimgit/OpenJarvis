"""Milestone 5 tests: V2 approval challenge state machine, HMAC-SHA-256, and atomic consumption."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemorySigningKeyProvider
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, V2DigestEnvelope
from jarvis_core.contracts.jcs_v2_approval import (
    V2_CHALLENGE_VERSION,
    V2_HMAC_DECISION_VERSION,
    SqliteV2ApprovalStore,
    V2ApprovalChallenge,
    V2ApprovalDecisionPayload,
    V2ApprovalError,
    V2ApprovalLifetimePolicy,
    V2ChallengeState,
    generate_v2_challenge_nonce,
    sign_v2_decision,
    utc_rfc3339,
)
from jarvis_core.contracts.permission import KeyStatus, SigningKeyMaterial

_T0 = datetime(2026, 12, 14, 18, 0, 0, tzinfo=timezone.utc)


def _key_provider() -> InMemorySigningKeyProvider:
    return InMemorySigningKeyProvider(
        b"test-v2-hmac-secret-key-32-bytes",
        key_id="k-v2-1",
    )


def _make_challenge(
    *,
    cid: str = "ch-1",
    ttl_s: int = 120,
    principal: str = "S-1-5-21-1-2-3-1002",
) -> V2ApprovalChallenge:
    return V2ApprovalChallenge(
        challenge_version=V2_CHALLENGE_VERSION,
        challenge_id=cid,
        proposal_id="prop-1",
        task_id="task-1",
        action_id="act-1",
        task_digest=V2DigestEnvelope(JCS_V2_SCHEME, "task", "sha256:" + ("a" * 64)),
        action_digest=V2DigestEnvelope(JCS_V2_SCHEME, "action", "sha256:" + ("b" * 64)),
        approval_binding_digest=V2DigestEnvelope(
            JCS_V2_SCHEME, "approval_binding", "sha256:" + ("c" * 64)
        ),
        principal_id=principal,
        nonce=generate_v2_challenge_nonce(),
        created_at_utc=utc_rfc3339(_T0),
        expires_at_utc=utc_rfc3339(_T0 + timedelta(seconds=ttl_s)),
        state=V2ChallengeState.PENDING,
    )


def _make_decision(
    ch: V2ApprovalChallenge,
    *,
    outcome: str = "approved",
    principal: Optional[str] = None,
    method: str = "native_dialog",
    key_id: str = "k-v2-1",
    nonce: Optional[str] = None,
    binding_digest: Optional[str] = None,
) -> V2ApprovalDecisionPayload:
    return V2ApprovalDecisionPayload(
        decision_version=V2_HMAC_DECISION_VERSION,
        permission_decision_id=f"pd-{ch.challenge_id}",
        permission_request_id=f"pr-{ch.challenge_id}",
        challenge_id=ch.challenge_id,
        challenge_nonce=ch.nonce if nonce is None else nonce,
        task_id=ch.task_id,
        action_id=ch.action_id,
        outcome=outcome,
        approval_binding_digest=ch.approval_binding_digest.digest
        if binding_digest is None
        else binding_digest,
        approving_principal=ch.principal_id if principal is None else principal,
        principal_authenticated=True,
        approval_method=method,
        decided_at_utc=utc_rfc3339(_T0 + timedelta(seconds=10)),
        expires_at_utc=ch.expires_at_utc,
        one_time=True,
        max_uses=1,
        reauth_verified=True,
        key_id=key_id,
    )


class TestJcsV2ApprovalSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = V2ApprovalLifetimePolicy()
        self.kp = _key_provider()

    def test_valid_approval_restart_and_replay_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "app.db"
            store = SqliteV2ApprovalStore(db)
            ch = _make_challenge()
            store.create_challenge(ch, policy=self.policy)
            dec, sig = sign_v2_decision(_make_decision(ch), key_provider=self.kp)
            st = store.record_decision(
                payload=dec,
                signature=sig,
                key_provider=self.kp,
                policy=self.policy,
                now_utc=_T0 + timedelta(seconds=15),
            )
            self.assertEqual(st, V2ChallengeState.APPROVED)

            consumed = store.consume_approved_atomically(
                challenge_id=ch.challenge_id,
                attempt_id="att-1",
                expected_task_digest=ch.task_digest,
                expected_action_digest=ch.action_digest,
                expected_binding_digest=ch.approval_binding_digest,
                key_provider=self.kp,
                policy=self.policy,
                now_utc=_T0 + timedelta(seconds=20),
            )
            self.assertEqual(consumed.state, V2ChallengeState.CONSUMED)
            store.close()

            # Process restart: reopen DB and attempt replay / reuse for attempt att-2
            store2 = SqliteV2ApprovalStore(db)
            try:
                with self.assertRaises(V2ApprovalError):
                    store2.consume_approved_atomically(
                        challenge_id=ch.challenge_id,
                        attempt_id="att-2",
                        expected_task_digest=ch.task_digest,
                        expected_action_digest=ch.action_digest,
                        expected_binding_digest=ch.approval_binding_digest,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=25),
                    )
            finally:
                store2.close()

    def test_denial_expiry_principal_method_key_hmac_and_intent_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SqliteV2ApprovalStore(Path(tmpdir) / "sec.db")
            try:
                # 1. Explicit denial cannot be consumed
                ch_den = _make_challenge(cid="ch-den")
                store.create_challenge(ch_den, policy=self.policy)
                dec_den, sig_den = sign_v2_decision(
                    _make_decision(ch_den, outcome="denied"), key_provider=self.kp
                )
                st_den = store.record_decision(
                    payload=dec_den,
                    signature=sig_den,
                    key_provider=self.kp,
                    policy=self.policy,
                    now_utc=_T0 + timedelta(seconds=15),
                )
                self.assertEqual(st_den, V2ChallengeState.DENIED)
                with self.assertRaises(V2ApprovalError):
                    store.consume_approved_atomically(
                        challenge_id="ch-den",
                        attempt_id="att-1",
                        expected_task_digest=ch_den.task_digest,
                        expected_action_digest=ch_den.action_digest,
                        expected_binding_digest=ch_den.approval_binding_digest,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=20),
                    )

                # 2. Expired challenge rejected
                ch_exp = _make_challenge(cid="ch-exp", ttl_s=60)
                store.create_challenge(ch_exp, policy=self.policy)
                dec_exp, sig_exp = sign_v2_decision(_make_decision(ch_exp), key_provider=self.kp)
                with self.assertRaises(V2ApprovalError):
                    store.record_decision(
                        payload=dec_exp,
                        signature=sig_exp,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=61),
                    )

                # 3. Wrong principal, wrong auth method, wrong key_id, invalid HMAC
                ch_v = _make_challenge(cid="ch-val")
                store.create_challenge(ch_v, policy=self.policy)

                dec_wp, sig_wp = sign_v2_decision(
                    _make_decision(ch_v, principal="S-1-5-21-999"), key_provider=self.kp
                )
                with self.assertRaises(V2ApprovalError):
                    store.record_decision(
                        payload=dec_wp, signature=sig_wp, key_provider=self.kp, policy=self.policy, now_utc=_T0
                    )

                dec_wm, sig_wm = sign_v2_decision(
                    _make_decision(ch_v, method="webview_click"), key_provider=self.kp
                )
                with self.assertRaises(V2ApprovalError):
                    store.record_decision(
                        payload=dec_wm, signature=sig_wm, key_provider=self.kp, policy=self.policy, now_utc=_T0
                    )

                dec_ok, sig_ok = sign_v2_decision(_make_decision(ch_v), key_provider=self.kp)
                with self.assertRaises(V2ApprovalError):
                    store.record_decision(
                        payload=dec_ok,
                        signature="hmac-sha256:" + ("0" * 64),
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0,
                    )

                wrong_kp = InMemorySigningKeyProvider(
                    b"other-secret-key-32-bytes-minimum",
                    key_id="unknown-k",
                )
                dec_wk, sig_wk = sign_v2_decision(
                    _make_decision(ch_v, key_id="unknown-k"), key_provider=wrong_kp
                )
                with self.assertRaises(V2ApprovalError):
                    store.record_decision(
                        payload=dec_wk, signature=sig_wk, key_provider=self.kp, policy=self.policy, now_utc=_T0
                    )

                # 4. Valid decision recorded, then modified task/action/target binding rejected at consume
                store.record_decision(
                    payload=dec_ok,
                    signature=sig_ok,
                    key_provider=self.kp,
                    policy=self.policy,
                    now_utc=_T0 + timedelta(seconds=15),
                )
                wrong_task = V2DigestEnvelope(JCS_V2_SCHEME, "task", "sha256:" + ("1" * 64))
                wrong_bind = V2DigestEnvelope(
                    JCS_V2_SCHEME, "approval_binding", "sha256:" + ("2" * 64)
                )
                with self.assertRaises(V2ApprovalError):
                    store.consume_approved_atomically(
                        challenge_id="ch-val",
                        attempt_id="att-bad-task",
                        expected_task_digest=wrong_task,
                        expected_action_digest=ch_v.action_digest,
                        expected_binding_digest=ch_v.approval_binding_digest,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=20),
                    )
                with self.assertRaises(V2ApprovalError):
                    store.consume_approved_atomically(
                        challenge_id="ch-val",
                        attempt_id="att-bad-bind",
                        expected_task_digest=ch_v.task_digest,
                        expected_action_digest=ch_v.action_digest,
                        expected_binding_digest=wrong_bind,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=20),
                    )
            finally:
                store.close()

    def test_db_interruption_and_concurrent_consumption(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SqliteV2ApprovalStore(Path(tmpdir) / "conc.db")
            try:
                ch = _make_challenge(cid="ch-conc")
                store.create_challenge(ch, policy=self.policy)
                dec, sig = sign_v2_decision(_make_decision(ch), key_provider=self.kp)
                store.record_decision(
                    payload=dec,
                    signature=sig,
                    key_provider=self.kp,
                    policy=self.policy,
                    now_utc=_T0 + timedelta(seconds=15),
                )

                # DB interruption rolls back cleanly; challenge stays APPROVED
                with self.assertRaises(V2ApprovalError):
                    store.consume_approved_atomically(
                        challenge_id="ch-conc",
                        attempt_id="att-fail",
                        expected_task_digest=ch.task_digest,
                        expected_action_digest=ch.action_digest,
                        expected_binding_digest=ch.approval_binding_digest,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=20),
                        _fail_before_commit=True,
                    )
                self.assertEqual(store.get_challenge("ch-conc").state, V2ChallengeState.APPROVED)  # type: ignore[union-attr]

                # Concurrent consumption race: exactly 1 of 6 threads succeeds
                winners: list[str] = []
                failures: list[Exception] = []
                lock = threading.Lock()

                def _race(idx: int) -> None:
                    try:
                        store.consume_approved_atomically(
                            challenge_id="ch-conc",
                            attempt_id=f"att-race-{idx}",
                            expected_task_digest=ch.task_digest,
                            expected_action_digest=ch.action_digest,
                            expected_binding_digest=ch.approval_binding_digest,
                            key_provider=self.kp,
                            policy=self.policy,
                            now_utc=_T0 + timedelta(seconds=21),
                        )
                        with lock:
                            winners.append(f"att-race-{idx}")
                    except V2ApprovalError as exc:
                        with lock:
                            failures.append(exc)

                threads = [threading.Thread(target=_race, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5.0)
                self.assertEqual(len(winners), 1)
                self.assertEqual(len(failures), 5)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
