import base64
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import verify_authorization_history as verifier


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
HISTORY = EXAMPLES / "authorization-history.synthetic.json"
REGISTRY = EXAMPLES / "authorization-key-registry.synthetic.json"
EXPECTED_DIGEST = "sha256:9fb33d5173a132838e547313624ab65b7707d31326f5004d06134446938bff1b"


def fixture_key(label):
    seed = hashlib.sha256(label).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class AuthorizationHistoryTests(unittest.TestCase):
    def load(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def resign_checkpoint(self, history, *, event_signer=False):
        checkpoint = history["checkpoint"]
        if event_signer:
            checkpoint["signer"] = {
                "principal_ref": "prn_aaaaaaaaaaaaaaaa",
                "key_id": "key_bbbbbbbbbbbbbbbb",
            }
            checkpoint["signature"]["key_id"] = "key_bbbbbbbbbbbbbbbb"
            key = fixture_key(b"corvyn synthetic authorization fixture key v0.1")
        else:
            key = fixture_key(b"corvyn synthetic checkpoint fixture key v0.1")
        checkpoint["signature"]["value"] = encode(key.sign(rfc8785.dumps(verifier.checkpoint_payload(checkpoint))))
        return verifier.checkpoint_digest(checkpoint)

    def resign_event_and_checkpoint(self, history, index):
        event = history["events"][index]
        key = fixture_key(b"corvyn synthetic authorization fixture key v0.1")
        payload = {name: value for name, value in event.items() if name != "signature"}
        event["signature"]["value"] = encode(key.sign(rfc8785.dumps(payload)))
        reference = history["checkpoint"]["event_refs"][index]
        reference["event_id"] = event["event_id"]
        reference["event_digest"] = verifier.digest_value(event)
        return self.resign_checkpoint(history)

    def codes(self, history, expected=EXPECTED_DIGEST, registry=None):
        registry = registry or self.load(REGISTRY)
        return {item.code for item in verifier.verify_history(history, registry, expected)}

    def test_complete_current_history_verifies(self):
        self.assertEqual(verifier.verify_history(self.load(HISTORY), self.load(REGISTRY), EXPECTED_DIGEST), [])

    def test_valid_but_stale_truncated_checkpoint_is_rejected(self):
        history = self.load(HISTORY)
        history["events"] = history["events"][:1]
        history["checkpoint"]["event_count"] = 1
        history["checkpoint"]["event_refs"] = history["checkpoint"]["event_refs"][:1]
        history["checkpoint"]["generated_at"] = "2026-11-30T20:31:00Z"
        stale_digest = self.resign_checkpoint(history)

        self.assertEqual(verifier.verify_history(history, self.load(REGISTRY), stale_digest), [])
        self.assertIn("STALE_OR_UNEXPECTED_CHECKPOINT", self.codes(history, EXPECTED_DIGEST))

    def test_dropping_event_without_new_checkpoint_breaks_count_and_binding(self):
        history = self.load(HISTORY)
        history["events"].pop()
        self.assertIn("EVENT_COUNT_MISMATCH", self.codes(history))

    def test_checkpoint_signature_and_event_binding_are_verified(self):
        history = self.load(HISTORY)
        history["checkpoint"]["signature"]["value"] = "A" * 86
        self.assertIn("INVALID_CHECKPOINT_SIGNATURE", self.codes(history, verifier.checkpoint_digest(history["checkpoint"])))

        history = self.load(HISTORY)
        history["events"][0]["purpose_ref"] = "pur_changed_after_checkpoint"
        codes = self.codes(history)
        self.assertIn("EVENT_BINDING_MISMATCH", codes)
        self.assertIn("INVALID_EVENT_INVALID_SIGNATURE", codes)

    def test_checkpoint_and_event_signing_roles_are_separate(self):
        history = self.load(HISTORY)
        digest = self.resign_checkpoint(history, event_signer=True)
        self.assertIn("KEY_USAGE_NOT_ALLOWED", self.codes(history, digest))

        registry = self.load(REGISTRY)
        registry["keys"][1]["usages"] = ["authorization_event"]
        self.assertIn("KEY_USAGE_NOT_ALLOWED", self.codes(self.load(HISTORY), EXPECTED_DIGEST, registry))

        registry = self.load(REGISTRY)
        registry["keys"][1]["public_key"] = registry["keys"][0]["public_key"]
        self.assertIn("KEY_MATERIAL_REUSED_ACROSS_ROLES", self.codes(self.load(HISTORY), EXPECTED_DIGEST, registry))

    def test_duplicate_nonce_and_noncontiguous_sequence_are_rejected(self):
        history = self.load(HISTORY)
        history["events"][1]["nonce"] = history["events"][0]["nonce"]
        history["events"][1]["sequence"] = 3
        digest = self.resign_event_and_checkpoint(history, 1)
        codes = self.codes(history, digest)
        self.assertIn("DUPLICATE_NONCE", codes)
        self.assertIn("SEQUENCE_GAP_OR_REPLAY", codes)

    def test_reordered_lineage_is_rejected_even_with_new_checkpoint(self):
        history = self.load(HISTORY)
        history["events"].reverse()
        history["checkpoint"]["event_refs"].reverse()
        digest = self.resign_checkpoint(history)
        codes = self.codes(history, digest)
        self.assertIn("EVENT_ORDER_INVALID", codes)
        self.assertIn("INVALID_EVENT_LINEAGE", codes)

    def test_lineage_authority_envelope_must_match(self):
        history = self.load(HISTORY)
        history["events"][1]["purpose_ref"] = "pur_different_authority"
        digest = self.resign_event_and_checkpoint(history, 1)
        self.assertIn("AUTHORITY_ENVELOPE_MISMATCH", self.codes(history, digest))

    def test_event_after_checkpoint_is_rejected(self):
        history = self.load(HISTORY)
        history["checkpoint"]["generated_at"] = "2026-12-01T00:00:00Z"
        digest = self.resign_checkpoint(history)
        self.assertIn("EVENT_AFTER_CHECKPOINT", self.codes(history, digest))

    def test_invalid_event_shape_fails_without_crashing(self):
        history = self.load(HISTORY)
        history["events"][1] = {}
        codes = self.codes(history)
        self.assertTrue(any(code.startswith("INVALID_EVENT_SCHEMA_") for code in codes))

    def test_cli_reports_only_bounded_references(self):
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "verify_authorization_history.py"),
                str(HISTORY),
                str(REGISTRY),
                "--expected-checkpoint-digest",
                "sha256:" + "0" * 64,
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("STALE_OR_UNEXPECTED_CHECKPOINT", completed.stdout)
        self.assertNotIn("pur_continuity_testing", completed.stdout)
        self.assertNotIn("prn_aaaaaaaaaaaaaaaa", completed.stdout)


if __name__ == "__main__":
    unittest.main()
