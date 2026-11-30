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

import decide_authorization as engine
import verify_authorization_history as history_verifier


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
REQUEST = EXAMPLES / "authorization-request.synthetic.json"
HISTORY = EXAMPLES / "authorization-history.synthetic.json"
REGISTRY = EXAMPLES / "authorization-key-registry.synthetic.json"
CURRENT_DIGEST = "sha256:320289fde191e079769289dbf331e54717c5691e82f52651a3a52362fff7028e"
PRINCIPAL = "prn_dddddddddddddddd"
SERVICE = "svc_eeeeeeeeeeeeeeee"


def fixture_key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label).digest())


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class AuthorizationDecisionTests(unittest.TestCase):
    def load(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def sign_checkpoint(self, history):
        checkpoint = history["checkpoint"]
        key = fixture_key(b"corvyn synthetic checkpoint fixture key v0.1")
        payload = history_verifier.checkpoint_payload(checkpoint)
        checkpoint["signature"]["value"] = encode(key.sign(rfc8785.dumps(payload)))
        return history_verifier.checkpoint_digest(checkpoint)

    def sign_event(self, event):
        key = fixture_key(b"corvyn synthetic authorization fixture key v0.1")
        payload = {name: value for name, value in event.items() if name != "signature"}
        event["signature"]["value"] = encode(key.sign(rfc8785.dumps(payload)))

    def grant_only_history(self):
        history = self.load(HISTORY)
        history["events"] = history["events"][:1]
        history["checkpoint"]["event_count"] = 1
        history["checkpoint"]["event_refs"] = history["checkpoint"]["event_refs"][:1]
        history["checkpoint"]["generated_at"] = "2026-11-30T20:31:00Z"
        return history, self.sign_checkpoint(history)

    def decide(self, request=None, history=None, digest=None, evaluation_time="2026-11-30T20:31:30Z",
               principal=PRINCIPAL, service=SERVICE, max_age=120):
        request = request or self.load(REQUEST)
        if history is None:
            history, default_digest = self.grant_only_history()
            digest = digest or default_digest
        return engine.decide(
            request,
            history,
            self.load(REGISTRY),
            expected_checkpoint_digest=digest,
            evaluation_time=evaluation_time,
            authenticated_principal_ref=principal,
            authenticated_service_ref=service,
            max_checkpoint_age_seconds=max_age,
        )

    def test_active_exact_grant_permits(self):
        result = self.decide()
        self.assertEqual(result["decision"], "permit")
        self.assertEqual(result["reason_codes"], ["PERMIT"])
        self.assertEqual(result["resource_results"][0]["matched_grant_event_ids"], ["evt_1111111111111111"])

    def test_effective_revocation_denies(self):
        result = self.decide(
            history=self.load(HISTORY),
            digest=CURRENT_DIGEST,
            evaluation_time="2026-12-05T12:01:30Z",
        )
        self.assertEqual(result["decision"], "deny")
        self.assertIn("GRANT_REVOKED", result["reason_codes"])

    def test_authenticated_destination_cannot_come_from_request(self):
        result = self.decide(principal="prn_7777777777777777")
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason_codes"], ["AUTHENTICATED_DESTINATION_MISMATCH"])

    def test_subject_purpose_scope_policy_and_destination_must_match(self):
        mutations = [
            lambda request: request["resources"][0].update(resource_ref="res_7777777777777777"),
            lambda request: request["resources"][0].update(content_digest="sha256:" + "7" * 64),
            lambda request: request["resources"][0].update(subject_refs=["sub_7777777777777777"]),
            lambda request: request.update(purpose_ref="pur_other_testing"),
            lambda request: request.update(scope="export"),
            lambda request: request["resources"][0].update(policy_refs=["pol_other_policy"]),
            lambda request: request["destination"].update(service_ref="svc_7777777777777777"),
        ]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                request = self.load(REQUEST)
                mutate(request)
                if request["destination"]["service_ref"] != SERVICE:
                    result = self.decide(request=request, service=request["destination"]["service_ref"])
                else:
                    result = self.decide(request=request)
                self.assertEqual(result["decision"], "deny")
                self.assertIn("GRANT_MISMATCH", result["reason_codes"])

    def test_not_yet_effective_and_expired_grants_deny(self):
        history, _ = self.grant_only_history()
        grant = history["events"][0]
        grant["not_before"] = "2026-11-30T21:00:00Z"
        self.sign_event(grant)
        history["checkpoint"]["event_refs"][0]["event_digest"] = history_verifier.digest_value(grant)
        digest = self.sign_checkpoint(history)
        result = self.decide(history=history, digest=digest)
        self.assertIn("GRANT_NOT_YET_EFFECTIVE", result["reason_codes"])

        history, digest = self.grant_only_history()
        result = self.decide(
            history=history,
            digest=digest,
            evaluation_time="2027-01-01T00:00:00Z",
            max_age=10_000_000,
        )
        self.assertIn("GRANT_EXPIRED", result["reason_codes"])

    def test_stale_future_or_invalid_checkpoint_denies_before_grants(self):
        history, digest = self.grant_only_history()
        stale = self.decide(history=history, digest=digest, evaluation_time="2026-11-30T21:00:00Z", max_age=60)
        self.assertEqual(stale["reason_codes"], ["CHECKPOINT_TOO_OLD"])

        future = self.decide(history=history, digest=digest, evaluation_time="2026-11-30T20:30:30Z")
        self.assertEqual(future["reason_codes"], ["CHECKPOINT_FROM_FUTURE"])

        invalid = self.decide(history=history, digest="sha256:" + "0" * 64)
        self.assertEqual(invalid["reason_codes"], ["INVALID_HISTORY"])

    def test_every_resource_must_be_permitted(self):
        request = self.load(REQUEST)
        denied_resource = copy.deepcopy(request["resources"][0])
        denied_resource["resource_ref"] = "res_6666666666666666"
        denied_resource["grant_event_refs"] = ["evt_9999999999999999"]
        request["resources"].append(denied_resource)
        result = self.decide(request=request)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["resource_results"][0]["decision"], "permit")
        self.assertEqual(result["resource_results"][1]["decision"], "deny")
        self.assertIn("INVALID_GRANT_REFERENCE", result["reason_codes"])

    def test_independent_grants_must_cover_every_subject(self):
        request = self.load(REQUEST)
        request["resources"][0]["subject_refs"].append("sub_7777777777777777")
        incomplete = self.decide(request=request)
        self.assertEqual(incomplete["decision"], "deny")
        self.assertIn("SUBJECT_AUTHORITY_INCOMPLETE", incomplete["reason_codes"])

    def test_invalid_request_fails_closed(self):
        request = self.load(REQUEST)
        request["data_policy"]["mode"] = "real_data"
        result = self.decide(request=request)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason_codes"], ["INVALID_REQUEST"])

        request = self.load(REQUEST)
        duplicate = copy.deepcopy(request["resources"][0])
        duplicate["grant_event_refs"] = ["evt_9999999999999999"]
        request["resources"].append(duplicate)
        result = self.decide(request=request)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason_codes"], ["INVALID_REQUEST"])
        self.assertEqual(result["resource_results"], [])

    def test_cli_denial_is_exit_one_and_does_not_echo_content(self):
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "decide_authorization.py"),
                str(REQUEST), str(HISTORY), str(REGISTRY),
                "--expected-checkpoint-digest", CURRENT_DIGEST,
                "--evaluation-time", "2026-12-05T12:01:30Z",
                "--authenticated-principal-ref", PRINCIPAL,
                "--authenticated-service-ref", SERVICE,
                "--max-checkpoint-age-seconds", "120",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 1)
        result = json.loads(completed.stdout)
        self.assertEqual(result["decision"], "deny")
        self.assertNotIn("continuity_testing", completed.stdout)
        self.assertNotIn("Synthetic", completed.stdout)


if __name__ == "__main__":
    unittest.main()
