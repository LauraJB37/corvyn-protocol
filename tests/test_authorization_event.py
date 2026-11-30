import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import verify_authorization_event as verifier


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
REGISTRY = EXAMPLES / "authorization-key-registry.synthetic.json"
GRANT = EXAMPLES / "authorization-grant.synthetic.json"
REVOCATION = EXAMPLES / "authorization-revocation.synthetic.json"
TAMPERED = EXAMPLES / "authorization-tampered.synthetic.json"


class AuthorizationEventTests(unittest.TestCase):
    def load(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def codes(self, event, registry=None):
        registry = registry or self.load(REGISTRY)
        return {issue.code for issue in verifier.verify_event(event, registry)}

    def test_signed_grant_and_revocation_verify(self):
        self.assertEqual(verifier.verify_event(self.load(GRANT), self.load(REGISTRY)), [])
        self.assertEqual(verifier.verify_event(self.load(REVOCATION), self.load(REGISTRY)), [])

    def test_tampered_purpose_invalidates_signature(self):
        self.assertIn("INVALID_SIGNATURE", self.codes(self.load(TAMPERED)))

    def test_json_member_order_does_not_change_verification(self):
        event = self.load(GRANT)
        reordered = dict(reversed(list(event.items())))
        reordered["issuer"] = dict(reversed(list(reordered["issuer"].items())))
        self.assertEqual(verifier.verify_event(reordered, self.load(REGISTRY)), [])

    def test_unknown_revoked_and_wrong_principal_keys_fail_closed(self):
        event = self.load(GRANT)

        unknown = copy.deepcopy(event)
        unknown["issuer"]["key_id"] = "key_9999999999999999"
        unknown["signature"]["key_id"] = "key_9999999999999999"
        self.assertIn("UNKNOWN_KEY", self.codes(unknown))

        revoked_registry = self.load(REGISTRY)
        revoked_registry["keys"][0]["status"] = "revoked"
        self.assertIn("REVOKED_KEY", self.codes(event, revoked_registry))

        wrong_principal_registry = self.load(REGISTRY)
        wrong_principal_registry["keys"][0]["principal_ref"] = "prn_9999999999999999"
        self.assertIn("PRINCIPAL_KEY_MISMATCH", self.codes(event, wrong_principal_registry))

    def test_signature_key_must_match_issuer_key(self):
        event = self.load(GRANT)
        event["signature"]["key_id"] = "key_9999999999999999"
        self.assertIn("SIGNING_KEY_MISMATCH", self.codes(event))

    def test_duplicate_registry_key_is_rejected(self):
        registry = self.load(REGISTRY)
        registry["keys"].append(copy.deepcopy(registry["keys"][0]))
        self.assertIn("DUPLICATE_KEY_ID", self.codes(self.load(GRANT), registry))

    def test_invalid_event_and_key_time_windows_fail(self):
        event = self.load(GRANT)
        event["not_before"] = "2026-11-30T20:29:59Z"
        self.assertIn("RETROACTIVE_EFFECT", self.codes(event))

        event = self.load(GRANT)
        event["expires_at"] = event["not_before"]
        self.assertIn("INVALID_VALIDITY_WINDOW", self.codes(event))

        registry = self.load(REGISTRY)
        registry["keys"][0]["not_before"] = "2026-12-01T00:00:00Z"
        self.assertIn("KEY_NOT_VALID_AT_ISSUE_TIME", self.codes(self.load(GRANT), registry))

    def test_self_revocation_and_self_supersession_fail(self):
        event = self.load(REVOCATION)
        event["revokes_event_ids"] = [event["event_id"]]
        self.assertIn("SELF_REVOCATION", self.codes(event))

        event = self.load(REVOCATION)
        event["supersedes_event_id"] = event["event_id"]
        self.assertIn("SELF_SUPERSESSION", self.codes(event))

    def test_real_data_mode_and_unsigned_event_are_rejected_by_schema(self):
        event = self.load(GRANT)
        event["data_policy"]["mode"] = "real_data"
        self.assertIn("SCHEMA_CONST", self.codes(event))

        event = self.load(GRANT)
        del event["signature"]
        self.assertIn("SCHEMA_REQUIRED", self.codes(event))

    def test_noncanonical_or_wrong_length_encoding_fails(self):
        event = self.load(GRANT)
        event["signature"]["value"] = event["signature"]["value"][:-1] + "="
        self.assertIn("SCHEMA_PATTERN", self.codes(event))

        registry = self.load(REGISTRY)
        registry["keys"][0]["public_key"] = "A" * 43
        self.assertIn("INVALID_SIGNATURE", self.codes(self.load(GRANT), registry))

    def test_cli_returns_bounded_codes_without_echoing_event_values(self):
        completed = subprocess.run(
            [sys.executable, str(ROOT / "verify_authorization_event.py"), str(TAMPERED), str(REGISTRY)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("INVALID_SIGNATURE", completed.stdout)
        self.assertNotIn("pur_unauthorized_export", completed.stdout)
        self.assertNotIn("prn_aaaaaaaaaaaaaaaa", completed.stdout)

    def test_strict_loader_rejects_ambiguous_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "event.json"
            path.write_text('{"event_id":"one","event_id":"two"}', encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, str(ROOT / "verify_authorization_event.py"), str(path), str(REGISTRY)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertEqual(completed.returncode, 2)
        self.assertNotIn("one", completed.stdout)
        self.assertNotIn("two", completed.stdout)


if __name__ == "__main__":
    unittest.main()
