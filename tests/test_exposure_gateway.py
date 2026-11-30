import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import enforce_exposure as gateway
import purge_revoked_content as purge
import verify_authorization_history as history_verifier


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
REQUEST = EXAMPLES / "exposure-request.synthetic.json"
CATALOG = EXAMPLES / "resource-catalog.synthetic.json"
STORE = EXAMPLES / "content-store.synthetic.json"
HISTORY = EXAMPLES / "authorization-history.synthetic.json"
REGISTRY = EXAMPLES / "authorization-key-registry.synthetic.json"
CHECKPOINT_DIGEST = "sha256:320289fde191e079769289dbf331e54717c5691e82f52651a3a52362fff7028e"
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
                    replayed=False, catalog_digest=None, registry=None):
        request = request or self.load(REQUEST)
        catalog = catalog or self.load(CATALOG)
        store = store or self.load(STORE)
        if history is None:
            history, default_digest = self.grant_only_history()
            checkpoint_digest = checkpoint_digest or default_digest
        registry = registry or self.load(REGISTRY)
        arguments = dict(
            expected_catalog_digest=catalog_digest or history_verifier.digest_value(catalog),
            expected_checkpoint_digest=checkpoint_digest,
            evaluation_time=evaluation_time,
            authenticated_principal_ref=principal,
            authenticated_service_ref=service,
            max_checkpoint_age_seconds=120,
        )
        if replayed:
            return gateway.evaluate_exposure(
                request, catalog, store, history, registry, replayed=True, **arguments
            )
        with tempfile.TemporaryDirectory() as temporary:
            return gateway.release_exposure(
                request, catalog, store, history, registry,
                replay_store=Path(temporary) / "claims", **arguments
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
        catalog["items"][0]["kind"] = "summary"
        catalog["items"][0]["parent_item_refs"] = ["itm_2222222222222222"]
        catalog["items"][1]["parent_item_refs"] = ["itm_1111111111111111"]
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

        store = self.load(STORE)
        store["tombstones"].append({
            "item_ref": "itm_1111111111111111",
            "content_digest": self.load(CATALOG)["items"][0]["content_digest"],
            "deleted_at": "2026-11-30T20:31:00Z",
            "reason_codes": ["GRANT_REVOKED"],
        })
        conflict = self.run_gateway(store=store)
        self.assertEqual(conflict["reason_codes"], ["ACTIVE_TOMBSTONE_CONFLICT"])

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
        second_key = fixture_key(b"corvyn synthetic second subject key v0.1")
        second.update({
            "event_id": "evt_7777777777777777",
            "sequence": 1,
            "issued_at": "2026-11-30T20:30:30Z",
            "not_before": "2026-11-30T20:30:30Z",
            "subject_refs": ["sub_7777777777777777"],
            "issuer": {"principal_ref": "prn_7777777777777777", "key_id": "key_7777777777777777"},
            "nonce": "c3ludGhldGljLXNlY29uZC1ncmFudA",
        })
        second["signature"]["key_id"] = "key_7777777777777777"
        payload = {name: value for name, value in second.items() if name != "signature"}
        second["signature"]["value"] = encode(second_key.sign(rfc8785.dumps(payload)))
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
            "authorities": [{"principal_ref": "prn_7777777777777777", "role": "self"}],
            "required_policy_refs": ["pol_synthetic_only_v0_1"],
        })
        for item in catalog["items"]:
            item["subject_refs"].append("sub_7777777777777777")
            item["grant_event_refs"].append(second["event_id"])
        registry = self.load(REGISTRY)
        registry["keys"].append({
            "key_id": "key_7777777777777777", "principal_ref": "prn_7777777777777777",
            "algorithm": "Ed25519",
            "public_key": encode(second_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
            "usages": ["authorization_event"], "status": "active",
            "not_before": "2026-11-01T00:00:00Z", "expires_at": "2027-01-01T00:00:00Z",
        })
        result = self.run_gateway(catalog=catalog, history=history, checkpoint_digest=digest, registry=registry)
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(
            result["item_results"][0]["matched_grant_event_ids"],
            ["evt_1111111111111111", "evt_7777777777777777"],
        )

    def test_decision_callable_never_returns_plaintext_without_nonce_claim(self):
        history, digest = self.grant_only_history()
        catalog = self.load(CATALOG)
        result = gateway.evaluate_exposure(
            self.load(REQUEST), catalog, self.load(STORE), history, self.load(REGISTRY),
            expected_catalog_digest=history_verifier.digest_value(catalog),
            expected_checkpoint_digest=digest,
            evaluation_time="2026-11-30T20:31:30Z",
            authenticated_principal_ref=PRINCIPAL,
            authenticated_service_ref=SERVICE,
            max_checkpoint_age_seconds=120,
        )
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(result["exposure_items"], [])

    def test_release_uses_one_detached_validated_snapshot(self):
        history, digest = self.grant_only_history()
        request = self.load(REQUEST)
        catalog = self.load(CATALOG)
        store = self.load(STORE)
        original_content = store["items"][0]["content"]

        def mutate_after_decision(_directory, _nonce, _request_ref):
            request["item_refs"] = ["itm_7777777777777777"]
            catalog["items"][0]["media_type"] = "application/json"
            store["items"][0]["content"] = "mutated after validation"
            return True

        with patch.object(gateway, "claim_nonce", side_effect=mutate_after_decision):
            result = gateway.release_exposure(
                request, catalog, store, history, self.load(REGISTRY), replay_store=Path("unused"),
                expected_catalog_digest=history_verifier.digest_value(catalog),
                expected_checkpoint_digest=digest,
                evaluation_time="2026-11-30T20:31:30Z",
                authenticated_principal_ref=PRINCIPAL,
                authenticated_service_ref=SERVICE,
                max_checkpoint_age_seconds=120,
            )
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(result["exposure_items"][0]["item_ref"], "itm_1111111111111111")
        self.assertEqual(result["exposure_items"][0]["media_type"], "text/plain")
        self.assertEqual(result["exposure_items"][0]["content"], original_content)

    def test_item_authorization_context_must_match_request(self):
        request = self.load(REQUEST)
        request["purpose_ref"] = "pur_other_testing"
        result = self.run_gateway(request=request)
        self.assertEqual(result["decision"], "deny")
        self.assertIn("ITEM_CONTEXT_MISMATCH", result["reason_codes"])

    def test_privileged_purge_is_in_place_and_preserves_unrelated_authorized_record(self):
        history = self.load(HISTORY)
        unrelated_content = "Unrelated synthetic record."
        unrelated_grant = copy.deepcopy(history["events"][0])
        unrelated_grant.update({
            "event_id": "evt_7777777777777777",
            "sequence": 3,
            "issued_at": "2026-12-05T12:00:30Z",
            "not_before": "2026-12-05T12:00:30Z",
            "destination": {"principal_ref": "prn_7777777777777777", "service_ref": "svc_7777777777777777"},
            "purpose_ref": "pur_unrelated_testing",
            "resource_bindings": [{
                "resource_ref": "res_ba7cfc0685e07196",
                "content_digest": gateway.content_digest(unrelated_content),
            }],
            "nonce": "dW5yZWxhdGVkLXN5bnRoZXRpYy1ncmFudA",
        })
        self.sign_event(unrelated_grant)
        history["events"].append(unrelated_grant)
        history["checkpoint"]["event_count"] = 3
        history["checkpoint"]["event_refs"].append({
            "event_id": unrelated_grant["event_id"],
            "event_digest": history_verifier.digest_value(unrelated_grant),
        })
        checkpoint_digest = self.sign_checkpoint(history)

        catalog = self.load(CATALOG)
        catalog["items"].append({
            "item_ref": "itm_7777777777777777", "kind": "source",
            "content_digest": gateway.content_digest(unrelated_content), "media_type": "text/plain",
            "subject_refs": ["sub_cccccccccccccccc"],
            "grant_event_refs": ["evt_1111111111111111", unrelated_grant["event_id"]],
            "policy_refs": ["pol_synthetic_only_v0_1"],
            "authorization_context": {
                "destination": unrelated_grant["destination"],
                "purpose_ref": unrelated_grant["purpose_ref"], "scope": "retrieve",
            },
            "parent_item_refs": [], "import_trust": "untrusted", "instruction_boundary": "data_only",
        })
        store = self.load(STORE)
        store["items"].append({"item_ref": "itm_7777777777777777", "content": unrelated_content})
        with tempfile.TemporaryDirectory() as temporary:
            store_path = Path(temporary) / "store.json"
            store_path.write_text(json.dumps(store), encoding="utf-8")
            result = purge.purge_store_in_place(
                store_path, catalog, history, self.load(REGISTRY),
                expected_catalog_digest=history_verifier.digest_value(catalog),
                expected_checkpoint_digest=checkpoint_digest,
                evaluation_time="2026-12-05T12:01:30Z",
                max_checkpoint_age_seconds=120,
            )
            updated = json.loads(store_path.read_text(encoding="utf-8"))
            repeated = purge.purge_store_in_place(
                store_path, catalog, history, self.load(REGISTRY),
                expected_catalog_digest=history_verifier.digest_value(catalog),
                expected_checkpoint_digest=checkpoint_digest,
                evaluation_time="2026-12-05T12:01:30Z",
                max_checkpoint_age_seconds=120,
            )
            repeated_store = json.loads(store_path.read_text(encoding="utf-8"))
        self.assertEqual(result["generation_before"], 1)
        self.assertEqual(result["generation_after"], 2)
        self.assertEqual([item["item_ref"] for item in updated["items"]], ["itm_7777777777777777"])
        self.assertEqual(len(updated["tombstones"]), 2)
        self.assertNotIn("Synthetic", json.dumps(updated["tombstones"]))
        self.assertEqual(repeated["purged_items"], [])
        self.assertEqual(repeated["generation_before"], 2)
        self.assertEqual(repeated["generation_after"], 2)
        self.assertEqual(repeated_store, updated)

    def test_tombstone_capacity_cannot_block_plaintext_purge(self):
        store = self.load(STORE)
        store["tombstones"] = [{
            "item_ref": f"itm_{index:016x}",
            "content_digest": "sha256:" + "0" * 64,
            "deleted_at": "2026-01-01T00:00:00Z",
            "reason_codes": ["GRANT_REVOKED"],
        } for index in range(1000)]
        updated = purge.build_updated_store(
            store, self.load(CATALOG), {
                "itm_1111111111111111": ["GRANT_REVOKED"],
                "itm_2222222222222222": ["ANCESTOR_REVOKED"],
            }, "2026-12-05T12:01:30Z",
        )
        self.assertEqual(updated["items"], [])
        self.assertEqual(len(updated["tombstones"]), 1000)
        refs = {item["item_ref"] for item in updated["tombstones"]}
        self.assertIn("itm_1111111111111111", refs)
        self.assertIn("itm_2222222222222222", refs)

    def test_purge_honors_revocation_after_expiry_or_authority_change_and_rejects_stale_history(self):
        history = self.load(HISTORY)
        catalog = self.load(CATALOG)
        catalog["subjects"][0]["authorities"] = [{
            "principal_ref": "prn_7777777777777777", "role": "self",
        }]
        reasons = purge.plan_purge(
            catalog, self.load(STORE), history, self.load(REGISTRY),
            expected_catalog_digest=history_verifier.digest_value(catalog),
            expected_checkpoint_digest=CHECKPOINT_DIGEST,
            evaluation_time="2027-01-01T00:00:00Z",
            max_checkpoint_age_seconds=10_000_000,
        )
        self.assertEqual(reasons["itm_1111111111111111"], ["GRANT_REVOKED"])
        self.assertEqual(reasons["itm_2222222222222222"], ["GRANT_REVOKED"])

        protected_catalog = self.load(CATALOG)
        protected_catalog["subjects"][0]["protection_status"] = "minor"
        protected_catalog["subjects"][0]["authorities"][0]["role"] = "guardian"
        protected_reasons = purge.plan_purge(
            protected_catalog, self.load(STORE), history, self.load(REGISTRY),
            expected_catalog_digest=history_verifier.digest_value(protected_catalog),
            expected_checkpoint_digest=CHECKPOINT_DIGEST,
            evaluation_time="2026-12-05T12:01:30Z",
            max_checkpoint_age_seconds=120,
        )
        self.assertEqual(protected_reasons["itm_1111111111111111"], ["GRANT_REVOKED"])

        with self.assertRaises(ValueError):
            purge.plan_purge(
                catalog, self.load(STORE), history, self.load(REGISTRY),
                expected_catalog_digest=history_verifier.digest_value(catalog),
                expected_checkpoint_digest=CHECKPOINT_DIGEST,
                evaluation_time="2026-12-05T12:10:00Z",
                max_checkpoint_age_seconds=120,
            )

    def test_only_currently_authorized_alternative_grant_can_suppress_withdrawal(self):
        def history_with_alternative(*, authorized):
            history = self.load(HISTORY)
            alternative = copy.deepcopy(history["events"][0])
            alternative.update({
                "event_id": "evt_7777777777777777",
                "sequence": 3 if authorized else 1,
                "issued_at": "2026-12-05T12:00:30Z",
                "not_before": "2026-12-05T12:00:30Z",
                "expires_at": "2027-01-31T23:59:59Z",
                "supersedes_event_id": None,
                "revokes_event_ids": [],
                "nonce": "c3ludGhldGljLWFsdGVybmF0aXZlLWdyYW50",
            })
            registry = self.load(REGISTRY)
            if authorized:
                self.sign_event(alternative)
            else:
                second_key = fixture_key(b"corvyn synthetic unauthorized alternative key v0.1")
                alternative["issuer"] = {
                    "principal_ref": "prn_7777777777777777",
                    "key_id": "key_7777777777777777",
                }
                alternative["signature"]["key_id"] = "key_7777777777777777"
                payload = {name: value for name, value in alternative.items() if name != "signature"}
                alternative["signature"]["value"] = encode(second_key.sign(rfc8785.dumps(payload)))
                registry["keys"].append({
                    "key_id": "key_7777777777777777",
                    "principal_ref": "prn_7777777777777777",
                    "algorithm": "Ed25519",
                    "public_key": encode(second_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
                    "usages": ["authorization_event"],
                    "status": "active",
                    "not_before": "2026-11-01T00:00:00Z",
                    "expires_at": "2027-02-01T00:00:00Z",
                })
            history["events"].append(alternative)
            history["checkpoint"]["event_count"] = 3
            history["checkpoint"]["event_refs"].append({
                "event_id": alternative["event_id"],
                "event_digest": history_verifier.digest_value(alternative),
            })
            return history, registry, self.sign_checkpoint(history)

        catalog = self.load(CATALOG)
        for item in catalog["items"]:
            item["grant_event_refs"] = ["evt_7777777777777777"]

        history, registry, digest = history_with_alternative(authorized=True)
        permitted = purge.plan_purge(
            catalog, self.load(STORE), history, registry,
            expected_catalog_digest=history_verifier.digest_value(catalog),
            expected_checkpoint_digest=digest,
            evaluation_time="2026-12-05T12:01:30Z",
            max_checkpoint_age_seconds=120,
        )
        self.assertEqual(permitted, {})

        history, registry, digest = history_with_alternative(authorized=False)
        withdrawn = purge.plan_purge(
            catalog, self.load(STORE), history, registry,
            expected_catalog_digest=history_verifier.digest_value(catalog),
            expected_checkpoint_digest=digest,
            evaluation_time="2026-12-05T12:01:30Z",
            max_checkpoint_age_seconds=120,
        )
        self.assertEqual(withdrawn["itm_1111111111111111"], ["GRANT_REVOKED"])
        self.assertEqual(withdrawn["itm_2222222222222222"], ["GRANT_REVOKED"])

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
