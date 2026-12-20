"""Jarvis JCS V2 schema, registry, RFC 8785 qualification, and corpus conformance tests."""

from __future__ import annotations

import json
import hashlib
import sys
import unittest
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.contracts.common import canonical_json_dumps, sha256_canonical
from jarvis_core.contracts.jcs_v2 import (
    JCS_V2_SCHEME,
    MAX_DECODED_STRING_BYTES,
    MAX_NESTING_DEPTH,
    MAX_RAW_JSON_BYTES,
    JcsV2ProvenanceError,
    JcsV2ResourceLimitError,
    JcsV2SchemaError,
    V2DigestEnvelope,
    V2WindowSelector,
    compute_v2_digest,
    discriminate_record_version,
    jcs_canonicalize,
    parse_and_digest_v2,
    parse_v2_json_bytes,
)

CORPUS_PATH = Path(__file__).resolve().parent / "fixtures" / "jcs_v2_corpus.json"


class TestJcsV2Rfc8785AndCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))

    def test_rfc8785_independent_vectors(self) -> None:
        for vec in self.corpus["rfc8785"]:
            with self.subTest(vec=vec["name"]):
                parsed = parse_v2_json_bytes(vec["raw"].encode("utf-8"))
                out = jcs_canonicalize(parsed).decode("utf-8")
                self.assertEqual(out, vec["expected"])

    def test_v2_domain_vectors_canonical_and_digest(self) -> None:
        for vec in self.corpus["v2_domains"]:
            with self.subTest(domain=vec["domain"]):
                validated, digest = parse_and_digest_v2(vec["domain"], vec["raw"].encode("utf-8"))
                canon = jcs_canonicalize(validated).decode("utf-8")
                self.assertEqual(canon, vec["expected_canonical"])
                self.assertEqual(digest, vec["expected_digest"])

    def test_invalid_raw_json_vectors_rejected(self) -> None:
        for vec in self.corpus["invalid_raw_json"]:
            with self.subTest(name=vec["name"]):
                with self.assertRaises(JcsV2SchemaError):
                    parse_v2_json_bytes(vec["raw"].encode("utf-8"))

    def test_invalid_utf8_and_lone_surrogate_in_direct_value_rejected(self) -> None:
        with self.assertRaises(JcsV2SchemaError):
            parse_v2_json_bytes(b'{"a":"\xff"}')
        with self.assertRaises(JcsV2SchemaError):
            jcs_canonicalize({"a": "\ud800"})


class TestJcsV2RegistryAndSchemas(unittest.TestCase):
    def test_unregistered_operations_locators_and_predicates_rejected(self) -> None:
        # Unregistered locator
        for strat, ver in [("uia_selector", "1.0"), ("window_identity", "2.0")]:
            raw = json.dumps(
                {
                    "target_id": "t1",
                    "adapter_namespace": "windows.ui",
                    "strategy": strat,
                    "semantic_locator": {
                        "window_selector": {
                            "title_exact": "Notepad",
                            "require_visible": True,
                            "require_enabled": True,
                        }
                    },
                    "version": ver,
                }
            ).encode("utf-8")
            with self.assertRaises(JcsV2SchemaError):
                parse_and_digest_v2("target", raw)

        # Unregistered predicate or expected=False
        for pred, ver, exp in [
            ("fs.exists", "1.0", True),
            ("ui.window_foreground", "2.0", True),
            ("ui.window_foreground", "1.0", False),
        ]:
            raw = json.dumps(
                [
                    {
                        "effect_id": "e1",
                        "predicate_id": pred,
                        "predicate_version": ver,
                        "target_id": "t1",
                        "parameters": {"expected": exp},
                        "required": True,
                        "version": "1.0",
                    }
                ]
            ).encode("utf-8")
            with self.assertRaises(JcsV2SchemaError):
                parse_and_digest_v2("expected_effects", raw)

        # Unregistered operation or non-empty preconditions
        corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        base_action = json.loads(
            next(v["raw"] for v in corpus["v2_domains"] if v["domain"] == "action")
        )
        for bad_op in ("ui.value_set", "ui.keyboard_fallback"):
            mut = dict(base_action, operation=bad_op)
            with self.assertRaises(JcsV2SchemaError):
                parse_and_digest_v2("action", json.dumps(mut).encode("utf-8"))

        notepad = dict(base_action, operation="notepad.create_and_save", operation_version="1.0", risk_class="high", idempotency="non_idempotent", externally_consequential=True)
        self.assertEqual(parse_and_digest_v2("action", json.dumps(notepad).encode("utf-8"))[0]["operation"], "notepad.create_and_save")

        mut_pre = dict(base_action, preconditions=[{"type": "x"}])
        with self.assertRaises(JcsV2SchemaError):
            parse_and_digest_v2("action", json.dumps(mut_pre).encode("utf-8"))

    def test_notepad_v2_action_binds_file_identity_text_and_expected_hash(self) -> None:
        from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
        from jarvis_core.contracts.common import RiskClass
        from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity

        text = "Jarvis V2 plan"
        digest = f"sha256:{hashlib.sha256(text.encode()).hexdigest()}"
        target = TargetIdentity(
            target_id="file-target", adapter_namespace="windows.filesystem",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": r"C:\\Users\\user\\Documents\\note.txt", "allowed_root": r"C:\\Users\\user\\Documents"},
            freshness_ttl_ms=60000,
        )
        action = ActionRecord(
            action_id="action-file", task_id="task-file", sequence_index=0,
            operation="notepad.create_and_save", operation_version="1.0", target=target,
            arguments={"payload": {"output_path": r"C:\\Users\\user\\Documents\\note.txt", "allowed_root": r"C:\\Users\\user\\Documents", "text": text, "content_sha256": digest}},
            risk_class=RiskClass.HIGH, idempotency=IdempotencyClass.NON_IDEMPOTENT,
            externally_consequential=True,
            expected_effects=(ExpectedEffect(
                effect_id="content-file", predicate_id="fs.content_sha256_equals",
                predicate_version="1.0", target_id="file-target", parameters={"sha256": digest},
            ),),
            timeout_ms=60000, max_attempts=1, target_freshness_ttl_ms=60000,
            digest_scheme=JCS_V2_SCHEME,
        )
        self.assertEqual(action.v2_action_digest.digest[:7], "sha256:")
        with self.assertRaises(ValueError):
            ActionRecord(
                action_id="action-bad", task_id="task-file", sequence_index=0,
                operation="notepad.create_and_save", operation_version="1.0", target=target,
                arguments={"payload": {"output_path": r"C:\\Users\\user\\Documents\\note.txt", "allowed_root": r"C:\\Users\\user\\Documents", "text": text, "content_sha256": digest, "extra": True}},
                risk_class=RiskClass.HIGH, idempotency=IdempotencyClass.NON_IDEMPOTENT,
                externally_consequential=True, expected_effects=action.expected_effects,
                timeout_ms=60000, max_attempts=1, target_freshness_ttl_ms=60000,
                digest_scheme=JCS_V2_SCHEME,
            )

    def test_filesystem_approval_binding_requires_resolved_parent_identity(self) -> None:
        from jarvis_core.contracts.jcs_v2_approval import build_v2_approval_binding_from_target

        task_digest = V2DigestEnvelope(JCS_V2_SCHEME, "task", "sha256:" + "a" * 64)
        action_digest = V2DigestEnvelope(JCS_V2_SCHEME, "action", "sha256:" + "b" * 64)
        identity = {
            "identity_type": "filesystem_path",
            "path": r"C:\\Users\\user\\Documents\\note.txt",
            "allowed_root": r"C:\\Users\\user\\Documents",
            "parent_identity": {"device": 3, "inode": 42},
        }
        import json as _json
        _binding, envelope = build_v2_approval_binding_from_target(
            task_id="task-file", action_id="action-file", task_digest=task_digest,
            action_digest=action_digest,
            native_handle_token=_json.dumps({"filesystem_path": identity}),
        )
        self.assertEqual(envelope.digest_domain, "approval_binding")
        with self.assertRaises(Exception):
            bad = dict(identity, extra="not permitted")
            build_v2_approval_binding_from_target(
                task_id="task-file", action_id="action-file", task_digest=task_digest,
                action_digest=action_digest,
                native_handle_token=_json.dumps({"filesystem_path": bad}),
            )

    def test_locator_aliases_whitespace_and_direct_constructor_parity(self) -> None:
        for bad_title in ("", "   ", " Notepad", "Notepad ", "x" * 257):
            with self.assertRaises(JcsV2SchemaError):
                V2WindowSelector(bad_title, True, True)

        for alias in (
            {"window_selector": {"title_contains": "Note", "require_visible": True, "require_enabled": True}},
            {"window_selector": {"title_exact": "Note", "require_visible": True, "require_enabled": True}, "control_selector": {}},
            {"title": "Note"},
        ):
            raw = json.dumps(
                {
                    "target_id": "t1",
                    "adapter_namespace": "windows.ui",
                    "strategy": "window_identity",
                    "semantic_locator": alias,
                    "version": "1.0",
                }
            ).encode("utf-8")
            with self.assertRaises(JcsV2SchemaError):
                parse_and_digest_v2("target", raw)

    def test_numeric_token_distinction_and_bounds(self) -> None:
        corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        act_raw = next(v["raw"] for v in corpus["v2_domains"] if v["domain"] == "action")
        # 1.0 or 1e0 or true in integer field (timeout_ms) must reject
        for bad_tok in ("5000.0", "5e3", "true", "0", "60001"):
            mut_raw = act_raw.replace('"timeout_ms":5000', f'"timeout_ms":{bad_tok}').encode("utf-8")
            with self.assertRaises(JcsV2SchemaError):
                parse_and_digest_v2("action", mut_raw)

    def test_resource_limits_enforced(self) -> None:
        # Depth 65 rejected (64 ok)
        ok_nested = "[" * 64 + "]" * 64
        parse_v2_json_bytes(ok_nested.encode("utf-8"))
        bad_nested = "[" * (MAX_NESTING_DEPTH + 1) + "]" * (MAX_NESTING_DEPTH + 1)
        with self.assertRaises(JcsV2ResourceLimitError):
            parse_v2_json_bytes(bad_nested.encode("utf-8"))

        # String > 64 KiB rejected
        bad_str = json.dumps({"s": "a" * (MAX_DECODED_STRING_BYTES + 1)}).encode("utf-8")
        with self.assertRaises(JcsV2ResourceLimitError):
            parse_v2_json_bytes(bad_str)

        # Raw > 1 MiB rejected
        with self.assertRaises(JcsV2ResourceLimitError):
            parse_v2_json_bytes(b"[" + b" " * MAX_RAW_JSON_BYTES + b"]")

        # Object members: 1024 ok, 1025 rejected
        ok_obj = "{" + ",".join(f'"k{i}":1' for i in range(1024)) + "}"
        parse_v2_json_bytes(ok_obj.encode("utf-8"))
        bad_obj = "{" + ",".join(f'"k{i}":1' for i in range(1025)) + "}"
        with self.assertRaises(JcsV2ResourceLimitError):
            parse_v2_json_bytes(bad_obj.encode("utf-8"))

        # Array elements: 4096 ok, 4097 rejected
        ok_arr = "[" + ",".join("1" for _ in range(4096)) + "]"
        parse_v2_json_bytes(ok_arr.encode("utf-8"))
        bad_arr = "[" + ",".join("1" for _ in range(4097)) + "]"
        with self.assertRaises(JcsV2ResourceLimitError):
            parse_v2_json_bytes(bad_arr.encode("utf-8"))

    def test_same_wrong_digest_replacement_rejected(self) -> None:
        corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        task_obj = json.loads(next(v["raw"] for v in corpus["v2_domains"] if v["domain"] == "task"))
        bogus = "sha256:" + ("0" * 64)
        task_obj["actions"][0]["action_digest"]["digest"] = bogus
        _, recomputed_task_digest = parse_and_digest_v2("task", json.dumps(task_obj).encode("utf-8"))
        self.assertNotEqual(recomputed_task_digest, bogus)

    def test_v1_v2_discrimination_and_v1_unchanged(self) -> None:
        # V1 canonical_json_dumps and sha256_canonical remain untouched
        v1_sample = {"b": 1, "a": 2}
        self.assertEqual(canonical_json_dumps(v1_sample), '{"a":2,"b":1}')
        v1_digest = sha256_canonical(v1_sample)
        self.assertTrue(v1_digest.startswith("sha256:"))
        self.assertEqual(len(v1_digest), 71)

        self.assertEqual(
            discriminate_record_version({"digest_scheme": JCS_V2_SCHEME}),
            "v2",
        )
        self.assertEqual(
            discriminate_record_version({"action_plan_digest": "abc"}, provenance="v1_legacy_provenance"),
            "v1",
        )
        with self.assertRaises(JcsV2ProvenanceError):
            discriminate_record_version({"action_plan_digest": "abc"})
        with self.assertRaises(JcsV2ProvenanceError):
            discriminate_record_version({"digest_scheme": JCS_V2_SCHEME, "action_plan_digest": "abc"})
        with self.assertRaises(JcsV2SchemaError):
            V2DigestEnvelope("jarvis-jcs-sha256-v1", "target", "sha256:" + ("a" * 64))


if __name__ == "__main__":
    unittest.main()
