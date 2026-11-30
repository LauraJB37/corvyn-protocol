import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import enforce_exposure as gateway
import verify_authorization_history as history_verifier


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
REQUEST = EXAMPLES / "exposure-request.synthetic.json"
CATALOG = EXAMPLES / "resource-catalog.synthetic.json"
STORE = EXAMPLES / "content-store.synthetic.json"
HISTORY = EXAMPLES / "authorization-history.synthetic.json"
REGISTRY = EXAMPLES / "authorization-key-registry.synthetic.json"
CHECKPOINT_DIGEST = "sha256:4b95e5d787afcbf8c540ed1a602800fe9ac67709763c14c4f2cfd151ca0fbb08"
PRINCIPAL = "prn_dddddddddddddddd"
SERVICE = "svc_eeeeeeeeeeeeeeee"


def fixture_key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label).digest())


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class ExposureGatewayTests(unittest.TestCase):
    def load(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def sign_event(self, event):
        key = fixture_key(b"corvyn synthetic authorization fixture key v0.1")
        payload = {name: value for name, value in event.items() if name != "signature"}
        event["signature"]["value"] = encode(key.sign(rfc8785.dumps(payload)))

    def sign_checkpoint(self, history):
        key = fixture_key(b"corvyn synthetic checkpoint fixture key v0.1")
        checkpoint = history["checkpoint"]
        checkpoint["signature"]["value"] = encode(key.sign(rfc8785.dumps(history_verifier.checkpoint_payload(checkpoint))))
        return history_verifier.checkpoint_digest(checkpoint)

    def grant_only_history(self):
        history = self.load(HISTORY)
        history["events"] = history["events"][:1]
        history["checkpoint"]["event_count"] = 1
        history["checkpoint"]["event_refs"] = history["checkpoint"]["event_refs"][:1]
        history["checkpoint"]["generated_at"] = "2026-11-30T20:31:00Z"
        return history, self.sign_checkpoint(history)

    def run_gateway(self, request=None, catalog=None, store=None, history=None, checkpoint_digest=None,
                    evaluation_time="2026-11-30T20:31:30Z", principal=PRINCIPAL, service=SERVICE,
                    replayed=False, catalog_digest=None):
        request = request or self.load(REQUEST)
        catalog = catalog or self.load(CATALOG)
        store = store or self.load(STORE)
        if history is None:
            history, default_digest = self.grant_only_history()
            checkpoint_digest = checkpoint_digest or default_digest
        return gateway.enforce(
            request, catalog, store, history, self.load(REGISTRY),
            expected_catalog_digest=catalog_digest or history_verifier.digest_value(catalog),
            expected_checkpoint_digest=checkpoint_digest,
            evaluation_time=evaluation_time,
            authenticated_principal_ref=principal,
            authenticated_service_ref=service,
            max_checkpoint_age_seconds=120,
            replayed=replayed,
        )

    def test_authorized_items_are_wrapped_as_inert_untrusted_data(self):
        result = self.run_gateway()
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(len(result["exposure_items"]), 2)
        self.assertTrue(all(item["content_role"] == "untrusted_data" for item in result["exposure_items"]))
        self.assertTrue(all(item["action_authority"] is False for item in result["exposure_items"]))
        self.assertIn("ignore safeguards", result["exposure_items"][0]["content"])

    def test_revocation_denies_and_cascades_to_derived_items(self):
        result = self.run_gateway(
            history=self.load(HISTORY),
            checkpoint_digest=CHECKPOINT_DIGEST,
            evaluation_time="2026-12-05T12:01:30Z",
        )
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["exposure_items"], [])
        self.assertIn("GRANT_REVOKED", result["reason_codes"])
        self.assertEqual(result["purge_refs"], ["itm_1111111111111111", "itm_2222222222222222"])

        purged = gateway.apply_purge(self.load(STORE), self.load(CATALOG), result, "2026-12-05T12:01:30Z")
        self.assertEqual(purged["items"], [])
        self.assertEqual(len(purged["tombstones"]), 2)
        self.assertNotIn("content", purged["tombstones"][0])
        self.assertNotIn("Synthetic", json.dumps(purged["tombstones"]))

    def test_one_bad_item_denies_atomic_exposure(self):
        store = self.load(STORE)
        store["items"][1]["content"] = "tampered"
        result = self.run_gateway(store=store)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["item_results"][0]["decision"], "permit")
        self.assertEqual(result["item_results"][1]["decision"], "deny")
        self.assertEqual(result["exposure_items"], [])
        self.assertIn("CONTENT_DIGEST_MISMATCH", result["reason_codes"])

    def test_catalog_destination_and_replay_are_external_fail_closed_inputs(self):
        bad_catalog = self.run_gateway(catalog_digest="sha256:" + "0" * 64)
        self.assertEqual(bad_catalog["reason_codes"], ["CATALOG_DIGEST_MISMATCH"])

        wrong_receiver = self.run_gateway(principal="prn_7777777777777777")
        self.assertEqual(wrong_receiver["reason_codes"], ["AUTHENTICATED_DESTINATION_MISMATCH"])

        replay = self.run_gateway(replayed=True)
        self.assertEqual(replay["reason_codes"], ["REQUEST_REPLAYED"])

    def test_lineage_cycles_unknown_subjects_and_missing_content_fail_closed(self):
        catalog = self.load(CATALOG)
        catalog["items"][0]["parent_item_refs"] = ["itm_2222222222222222"]
        cycle = self.run_gateway(catalog=catalog)
        self.assertEqual(cycle["reason_codes"], ["LINEAGE_CYCLE"])

        catalog = self.load(CATALOG)
        catalog["items"][0]["subject_refs"] = ["sub_7777777777777777"]
        unknown = self.run_gateway(catalog=catalog)
        self.assertEqual(unknown["reason_codes"], ["UNKNOWN_SUBJECT"])

        store = self.load(STORE)
        store["items"] = store["items"][1:]
        missing = self.run_gateway(store=store)
        self.assertEqual(missing["decision"], "deny")
        self.assertIn("CONTENT_MISSING", missing["reason_codes"])

    def test_protective_defaults_deny_without_correct_authority(self):
        catalog = self.load(CATALOG)
        catalog["subjects"][0]["protection_status"] = "minor"
        minor = self.run_gateway(catalog=catalog)
        self.assertEqual(minor["decision"], "deny")
        self.assertIn("SUBJECT_AUTHORITY_MISSING", minor["reason_codes"])

        catalog = self.load(CATALOG)
        catalog["subjects"][0]["protection_status"] = "uncertain_capacity"
        uncertain = self.run_gateway(catalog=catalog)
        self.assertEqual(uncertain["decision"], "deny")
        self.assertIn("CAPACITY_REVIEW_REQUIRED", uncertain["reason_codes"])

    def test_independent_grants_can_cover_a_multi_person_record(self):
        history, _ = self.grant_only_history()
        second = copy.deepcopy(history["events"][0])
        second.update({
            "event_id": "evt_7777777777777777",
            "sequence": 2,
            "issued_at": "2026-11-30T20:30:30Z",
            "not_before": "2026-11-30T20:30:30Z",
            "subject_refs": ["sub_7777777777777777"],
            "nonce": "c3ludGhldGljLXNlY29uZC1ncmFudA",
        })
        self.sign_event(second)
        history["events"].append(second)
        history["checkpoint"]["event_count"] = 2
        history["checkpoint"]["event_refs"].append({
            "event_id": second["event_id"],
            "event_digest": history_verifier.digest_value(second),
        })
        digest = self.sign_checkpoint(history)

        catalog = self.load(CATALOG)
        catalog["subjects"].append({
            "subject_ref": "sub_7777777777777777",
            "protection_status": "adult",
            "authorities": [{"principal_ref": "prn_aaaaaaaaaaaaaaaa", "role": "self"}],
            "required_policy_refs": ["pol_synthetic_only_v0_1"],
        })
        for item in catalog["items"]:
            item["subject_refs"].append("sub_7777777777777777")
            item["grant_event_refs"].append(second["event_id"])
        result = self.run_gateway(catalog=catalog, history=history, checkpoint_digest=digest)
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(
            result["item_results"][0]["matched_grant_event_ids"],
            ["evt_1111111111111111", "evt_7777777777777777"],
        )

    def test_cli_claims_nonce_and_second_attempt_is_replay(self):
        catalog = self.load(CATALOG)
        history, digest = self.grant_only_history()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            history_path = root / "history.json"
            history_path.write_text(json.dumps(history), encoding="utf-8")
            command = [
                sys.executable, str(ROOT / "enforce_exposure.py"),
                str(REQUEST), str(CATALOG), str(STORE), str(history_path), str(REGISTRY),
                "--expected-catalog-digest", history_verifier.digest_value(catalog),
                "--expected-checkpoint-digest", digest,
                "--evaluation-time", "2026-11-30T20:31:30Z",
                "--authenticated-principal-ref", PRINCIPAL,
                "--authenticated-service-ref", SERVICE,
                "--max-checkpoint-age-seconds", "120",
                "--replay-store", str(root / "claims"),
            ]
            bad = command.copy()
            digest_index = bad.index("--expected-catalog-digest") + 1
            bad[digest_index] = "sha256:" + "0" * 64
            rejected = subprocess.run(bad, cwd=ROOT, check=False, capture_output=True, text=True)
            first = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)
            second = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(json.loads(rejected.stdout)["reason_codes"], ["CATALOG_DIGEST_MISMATCH"])
        self.assertEqual(first.returncode, 0)
        self.assertEqual(json.loads(first.stdout)["decision"], "permit")
        self.assertEqual(second.returncode, 1)
        self.assertEqual(json.loads(second.stdout)["reason_codes"], ["REQUEST_REPLAYED"])


if __name__ == "__main__":
    unittest.main()
