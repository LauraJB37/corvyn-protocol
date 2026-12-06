import json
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
            blind_bundle.seal(self.output)

    def test_complete_run_seals_anonymous_evidence_once(self):
        manifest = self.prepare()
        for condition in manifest["condition_refs"]:
            paths = [
                self.output / "responses" / condition / "cases" / "case_one.json",
                self.output / "reviews" / condition / "cases" / "case_one.json",
                self.output / "responses" / condition / "recognition.json",
                self.output / "reviews" / condition / "recognition.json",
            ]
            for path in paths:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{"condition_ref":"%s"}\n' % condition, encoding="utf-8")
        sealed = blind_bundle.seal(self.output)
        self.assertTrue(sealed["complete"])
        self.assertEqual(sealed["identity_claim"], "none")
        serialized = (self.output / "SEALED.json").read_text(encoding="utf-8")
        self.assertNotIn("model one", serialized)
        with self.assertRaisesRegex(blind_bundle.BundleError, "write_once_violation"):
            blind_bundle.seal(self.output)


if __name__ == "__main__":
    unittest.main()
