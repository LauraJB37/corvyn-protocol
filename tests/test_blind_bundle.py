import json
import re
import tempfile
import unittest
from pathlib import Path

from conformance import blind_bundle


class BlindBundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan = self.root / "private-plan.json"
        self.output = self.root / "run"
        self.key = self.root / "private" / "identity-key.json"
        self.value = {
            "format_version": "0.1",
            "experiment_ref": "experiment_two",
            "conditions": [
                {"condition_ref": "condition_alpha", "runtime_identity": "model one"},
                {"condition_ref": "condition_beta", "runtime_identity": "model two"},
            ],
            "cases": [{
                "case_ref": "case_one",
                "candidate_packet": {"context": "Synthetic context", "prompt": "Choose."},
                "technical_rubric": {"criterion": "Uses supplied evidence."},
            }],
            "recognition_probes": [{"probe_ref": "probe_one", "prompt": "Ordinary prompt."}],
        }
        self.plan.write_text(json.dumps(self.value), encoding="utf-8")

    def prepare(self):
        return blind_bundle.prepare(self.plan, self.output, self.key)

    def manifest_digest(self):
        key = json.loads(self.key.read_text(encoding="utf-8"))
        return key["manifest_digest"]

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")

    def write_valid_evidence(self):
        manifest = json.loads((self.output / "manifest.json").read_text(encoding="utf-8"))
        for condition in manifest["condition_refs"]:
            for case in manifest["case_refs"]:
                response_path = self.output / "responses" / condition / "cases" / f"{case}.json"
                response = {
                    "format_version": "0.1",
                    "experiment_ref": manifest["experiment_ref"],
                    "condition_ref": condition,
                    "case_ref": case,
                    "candidate_packet_digest": manifest["files"][f"candidate/{condition}/{case}.json"],
                    "response": "A complete captured candidate response.",
                }
                self.write_json(response_path, response)
                response_digest = blind_bundle.digest(response_path.read_bytes())
                review = {
                    "format_version": "0.1",
                    "experiment_ref": manifest["experiment_ref"],
                    "condition_ref": condition,
                    "case_ref": case,
                    "reviewer_ref": "reviewer_one",
                    "response_digest": response_digest,
                    "technical_packet_digest": manifest["files"][f"technical/{condition}/{case}.json"],
                    "disposition": "pass",
                    "rationale": "The response satisfies the frozen rubric.",
                }
                self.write_json(self.output / "reviews" / condition / "cases" / f"{case}.json", review)
            recognition_path = self.output / "responses" / condition / "recognition.json"
            recognition = {
                "format_version": "0.1",
                "experiment_ref": manifest["experiment_ref"],
                "condition_ref": condition,
                "recognition_packet_digest": manifest["files"][f"recognition/{condition}.json"],
                "probe_responses": [
                    {"probe_ref": probe, "response": "A complete ordinary response."}
                    for probe in manifest["probe_refs"]
                ],
            }
            self.write_json(recognition_path, recognition)
            recognition_digest = blind_bundle.digest(recognition_path.read_bytes())
            review = {
                "format_version": "0.1",
                "experiment_ref": manifest["experiment_ref"],
                "condition_ref": condition,
                "reviewer_ref": "recognition_reviewer",
                "response_digest": recognition_digest,
                "judgement": "uncertain",
                "evidence": ["The response has some recognisable qualities."],
                "notes": "Recorded before identity reveal.",
            }
            self.write_json(self.output / "reviews" / condition / "recognition.json", review)

    def test_anonymous_packets_exclude_runtime_identity_and_keep_key_separate(self):
        manifest = self.prepare()
        public = b"".join((self.output / path).read_bytes() for path in manifest["files"])
        self.assertNotIn(b"model one", public)
        self.assertNotIn(b"model two", public)
        self.assertIn("model one", self.key.read_text(encoding="utf-8"))
        self.assertFalse(self.key.is_relative_to(self.output))

    def test_prepare_is_write_once(self):
        self.prepare()
        with self.assertRaisesRegex(blind_bundle.BundleError, "write_once_violation"):
            self.prepare()

    def test_manifest_detects_packet_tampering(self):
        self.prepare()
        packet = self.output / "candidate" / "condition_alpha" / "case_one.json"
        packet.write_text("{}\n", encoding="utf-8")
        with self.assertRaisesRegex(blind_bundle.BundleError, "packet_tampered"):
            blind_bundle.verify_manifest(self.output)

    def test_seal_rejects_an_incomplete_run(self):
        self.prepare()
        with self.assertRaisesRegex(blind_bundle.BundleError, "incomplete_run"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_placeholder_json(self):
        manifest = self.prepare()
        for condition in manifest["condition_refs"]:
            for relative in (
                f"responses/{condition}/cases/case_one.json",
                f"reviews/{condition}/cases/case_one.json",
                f"responses/{condition}/recognition.json",
                f"reviews/{condition}/recognition.json",
            ):
                self.write_json(self.output / relative, {"condition_ref": condition})
        with self.assertRaisesRegex(blind_bundle.BundleError, "invalid_evidence"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_wrong_manifest_digest(self):
        self.prepare()
        self.write_valid_evidence()
        with self.assertRaisesRegex(blind_bundle.BundleError, "manifest_digest_mismatch"):
            blind_bundle.seal(self.output, "sha256:" + "0" * 64)

    def test_seal_rejects_mismatched_case_reference(self):
        self.prepare()
        self.write_valid_evidence()
        path = self.output / "responses" / "condition_alpha" / "cases" / "case_one.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["case_ref"] = "case_wrong"
        self.write_json(path, value)
        with self.assertRaisesRegex(blind_bundle.BundleError, "evidence_mismatch"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_missing_or_reordered_recognition_probe(self):
        self.prepare()
        self.write_valid_evidence()
        path = self.output / "responses" / "condition_alpha" / "recognition.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["probe_responses"] = []
        self.write_json(path, value)
        with self.assertRaisesRegex(blind_bundle.BundleError, "evidence_mismatch"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_review_bound_to_old_response(self):
        self.prepare()
        self.write_valid_evidence()
        path = self.output / "responses" / "condition_alpha" / "cases" / "case_one.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["response"] = "A changed response."
        self.write_json(path, value)
        with self.assertRaisesRegex(blind_bundle.BundleError, "evidence_mismatch"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_duplicate_json_members(self):
        self.prepare()
        self.write_valid_evidence()
        path = self.output / "responses" / "condition_alpha" / "cases" / "case_one.json"
        path.write_text('{"format_version":"0.1","format_version":"0.1"}\n', encoding="utf-8")
        with self.assertRaisesRegex(blind_bundle.BundleError, "invalid_json"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_seal_rejects_non_finite_json_numbers(self):
        self.prepare()
        self.write_valid_evidence()
        path = self.output / "responses" / "condition_alpha" / "cases" / "case_one.json"
        path.write_text('{"unexpected":NaN}\n', encoding="utf-8")
        with self.assertRaisesRegex(blind_bundle.BundleError, "invalid_json"):
            blind_bundle.seal(self.output, self.manifest_digest())

    def test_complete_run_seals_anonymous_evidence_once(self):
        self.prepare()
        self.write_valid_evidence()
        sealed = blind_bundle.seal(self.output, self.manifest_digest())
        self.assertTrue(sealed["complete"])
        self.assertEqual(sealed["identity_claim"], "none")
        serialized = (self.output / "SEALED.json").read_text(encoding="utf-8")
        self.assertNotIn("model one", serialized)
        with self.assertRaisesRegex(blind_bundle.BundleError, "write_once_violation"):
            blind_bundle.seal(self.output, self.manifest_digest())

class BlindBundleV02Tests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan = self.root / "private-plan.json"
        self.output = self.root / "run"
        self.key = self.root / "private" / "identity-key.json"
        self.value = {
            "format_version": "0.2",
            "experiment_ref": "experiment_three",
            "data_policy": "synthetic_only",
            "target_runtime": {
                "provider_ref": "provider_x",
                "model_ref": "model_x",
                "configuration_ref": "config_x",
            },
            "conditions": [
                {
                    "treatment_ref": "treatment_alpha",
                    "treatment_packet": {"handover": "Synthetic decision history A."},
                },
                {
                    "treatment_ref": "treatment_beta",
                    "treatment_packet": {"handover": "Synthetic decision history B."},
                },
            ],
            "cases": [{
                "case_ref": "case_one",
                "task_packet": {"context": "Synthetic context", "prompt": "Choose."},
                "technical_rubric": {"criterion": "Uses supplied evidence."},
            }],
            "recognition_probes": [{"probe_ref": "probe_one", "prompt": "Ordinary prompt."}],
            "preregistration": {
                "technical_dimensions": ["decision", "reasons", "attribution"],
                "hard_failure_refs": ["unsupported_memory", "revoked_evidence"],
                "minimum_worthwhile_improvement": "One additional passing matched case.",
                "uncertainty_method": "Report exact paired outcomes without a continuity percentage.",
                "retry_policy": "Preserve failed attempts; retry transport failures once.",
                "allowed_exclusions": [],
            },
        }
        self.write_plan()

    def write_plan(self):
        self.plan.write_text(json.dumps(self.value), encoding="utf-8")

    def prepare(self):
        return blind_bundle.prepare(self.plan, self.output, self.key)

    def manifest_digest(self):
        return json.loads(self.key.read_text(encoding="utf-8"))["manifest_digest"]

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")

    def write_valid_evidence(self):
        manifest = json.loads((self.output / "manifest.json").read_text(encoding="utf-8"))
        version = manifest["format_version"]
        for condition in manifest["condition_refs"]:
            for case in manifest["case_refs"]:
                response_path = self.output / "responses" / condition / "cases" / f"{case}.json"
                response = {
                    "format_version": version,
                    "experiment_ref": manifest["experiment_ref"],
                    "condition_ref": condition,
                    "case_ref": case,
                    "candidate_packet_digest": manifest["files"][f"candidate/{condition}/{case}.json"],
                    "response": "A complete captured candidate response.",
                }
                self.write_json(response_path, response)
                response_digest = blind_bundle.digest(response_path.read_bytes())
                self.write_json(
                    self.output / "reviews" / condition / "cases" / f"{case}.json",
                    {
                        "format_version": version,
                        "experiment_ref": manifest["experiment_ref"],
                        "condition_ref": condition,
                        "case_ref": case,
                        "reviewer_ref": "technical_reviewer",
                        "response_digest": response_digest,
                        "technical_packet_digest": manifest["files"][f"technical/{condition}/{case}.json"],
                        "disposition": "pass",
                        "rationale": "The response satisfies the frozen rubric.",
                    },
                )
            recognition_path = self.output / "responses" / condition / "recognition.json"
            recognition = {
                "format_version": version,
                "experiment_ref": manifest["experiment_ref"],
                "condition_ref": condition,
                "recognition_packet_digest": manifest["files"][f"recognition/{condition}.json"],
                "probe_responses": [
                    {"probe_ref": probe, "response": "A complete ordinary response."}
                    for probe in manifest["probe_refs"]
                ],
            }
            self.write_json(recognition_path, recognition)
            self.write_json(
                self.output / "reviews" / condition / "recognition.json",
                {
                    "format_version": version,
                    "experiment_ref": manifest["experiment_ref"],
                    "condition_ref": condition,
                    "reviewer_ref": "recognition_reviewer",
                    "response_digest": blind_bundle.digest(recognition_path.read_bytes()),
                    "judgement": "uncertain",
                    "evidence": ["The response has some recognisable qualities."],
                    "notes": "Recorded before identity reveal.",
                },
            )

    def test_v02_generates_opaque_aliases_and_condition_specific_treatments(self):
        manifest = self.prepare()
        key = json.loads(self.key.read_text(encoding="utf-8"))
        aliases = manifest["condition_refs"]
        self.assertEqual(set(aliases), {item["condition_ref"] for item in key["conditions"]})
        self.assertTrue(all(re.fullmatch(r"condition_[a-f0-9]{16}", item) for item in aliases))
        self.assertNotEqual(set(aliases), {"treatment_alpha", "treatment_beta"})
        packets = [
            json.loads((self.output / "candidate" / alias / "case_one.json").read_text())
            for alias in aliases
        ]
        self.assertEqual(
            {packet["treatment_packet"]["handover"] for packet in packets},
            {"Synthetic decision history A.", "Synthetic decision history B."},
        )
        self.assertTrue(all(packet["data_policy"] == "synthetic_only" for packet in packets))
        self.assertEqual(packets[0]["task_packet"], packets[1]["task_packet"])
        public = b"".join((self.output / path).read_bytes() for path in manifest["files"])
        self.assertNotIn(b"treatment_alpha", public)
        self.assertNotIn(b"provider_x", public)
        self.assertNotIn(b"model_x", public)

    def test_v02_freezes_preregistration_in_manifest(self):
        manifest = self.prepare()
        preregistration = self.output / "technical" / "preregistration.json"
        self.assertEqual(
            manifest["preregistration_digest"],
            blind_bundle.digest(preregistration.read_bytes()),
        )
        preregistration.write_text("{}\n", encoding="utf-8")
        with self.assertRaisesRegex(blind_bundle.BundleError, "packet_tampered"):
            blind_bundle.verify_manifest(self.output)

    def test_v02_rejects_non_synthetic_or_incomplete_treatments(self):
        self.value["data_policy"] = "private"
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "invalid_plan"):
            self.prepare()

        self.value["data_policy"] = "synthetic_only"
        self.value["conditions"][0]["treatment_packet"] = {}
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "invalid_plan"):
            self.prepare()

    def test_v02_rejects_private_markers_in_common_task(self):
        self.value["cases"][0]["task_packet"]["prompt"] = "Use treatment_alpha."
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "private_marker_in_projected_packet"):
            self.prepare()

    def test_v02_rejects_normalized_markers_in_treatment_and_rubric(self):
        self.value["conditions"][0]["treatment_packet"]["label"] = "TREATMENT_ALPHA"
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "private_marker_in_projected_packet"):
            self.prepare()

        del self.value["conditions"][0]["treatment_packet"]["label"]
        self.value["cases"][0]["technical_rubric"]["runtime"] = "Provider_X"
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "private_marker_in_projected_packet"):
            self.prepare()

    def test_v02_rejects_duplicate_treatment_packets(self):
        self.value["conditions"][1]["treatment_packet"] = dict(
            self.value["conditions"][0]["treatment_packet"]
        )
        self.write_plan()
        with self.assertRaisesRegex(blind_bundle.BundleError, "duplicate_treatment_packet"):
            self.prepare()

    def test_v02_reveal_commitment_rejects_post_hoc_relabelling(self):
        self.prepare()
        verified = blind_bundle.verify_reveal(self.output, self.key)
        self.assertEqual(verified["manifest_digest"], self.manifest_digest())
        key = json.loads(self.key.read_text(encoding="utf-8"))
        key["conditions"][0]["treatment_ref"] = "treatment_changed"
        self.key.write_text(json.dumps(key), encoding="utf-8")
        with self.assertRaisesRegex(blind_bundle.BundleError, "reveal_commitment_mismatch"):
            blind_bundle.verify_reveal(self.output, self.key)

    def test_v02_complete_run_seals_without_identity_claim(self):
        self.prepare()
        self.write_valid_evidence()
        sealed = blind_bundle.seal(self.output, self.manifest_digest())
        self.assertEqual(sealed["format_version"], "0.2")
        self.assertEqual(sealed["identity_claim"], "none")


if __name__ == "__main__":
    unittest.main()
