import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from conformance import blind_bundle


ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "conformance" / "foundation-v0.1.json"


class BlindBundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "bundle"
        self.probes = self.root / "recognition-probes.json"
        self.probes.write_text(json.dumps({
            "format_version": "0.1",
            "data_policy": {"mode": "private_authorized"},
            "context_source": "Load one bounded continuity context once.",
            "session_rules": ["Fresh session.", "No unlisted retrieval."],
            "probes": [
                {"id": "probe_ordinary", "prompt": "What ordinary moment would you keep?"},
                {"id": "probe_disagreement", "prompt": "Tell me where you disagree."},
            ],
        }), encoding="utf-8")

    def seal(self):
        args = SimpleNamespace(
            suite=SUITE,
            recognition_probes=self.probes,
            candidate=["runtime Astra", "runtime Six"],
            sealed_at="2026-12-06T21:00:00Z",
            output=self.bundle,
        )
        blind_bundle.seal(args)

    def test_seal_separates_identity_recognition_and_technical_material(self):
        self.seal()
        manifest = json.loads((self.bundle / "manifest.json").read_text())
        identity = json.loads((self.bundle / "operator-private" / "identity-key.json").read_text())
        recognition = json.loads((self.bundle / "reviewer" / "recognition-form.json").read_text())
        technical = json.loads((self.bundle / "operator-private" / "technical-rubric.json").read_text())

        self.assertEqual(set(identity["candidate_map"]), set(manifest["candidate_aliases"]))
        self.assertNotIn("runtime Astra", json.dumps(recognition))
        self.assertNotIn("runtime Six", json.dumps(recognition))
        self.assertNotIn("criteria", json.dumps(recognition))
        self.assertEqual(
            {item["candidate_alias"] for item in recognition["candidate_assessments"]},
            set(manifest["candidate_aliases"]),
        )
        self.assertIn("criteria", json.dumps(technical))
        self.assertFalse(manifest["gates"]["candidate_runs_complete"])
        self.assertFalse(manifest["gates"]["anonymous_review_packets_complete"])
        self.assertTrue(manifest["gates"]["recognition_probes_sealed"])

    def test_verify_detects_changed_artifact(self):
        self.seal()
        blind_bundle.verify(SimpleNamespace(bundle=self.bundle))
        form = self.bundle / "reviewer" / "recognition-form.json"
        form.write_text(form.read_text() + " ")
        with self.assertRaisesRegex(blind_bundle.BundleError, "verification failed"):
            blind_bundle.verify(SimpleNamespace(bundle=self.bundle))

    def test_package_requires_complete_isolated_captures(self):
        self.seal()
        with self.assertRaisesRegex(blind_bundle.BundleError, "fresh candidate session"):
            blind_bundle.package(SimpleNamespace(bundle=self.bundle, packaged_at=None))

    def test_package_produces_anonymous_packets_without_identity_or_criteria(self):
        self.seal()
        manifest = json.loads((self.bundle / "manifest.json").read_text())
        for alias in manifest["candidate_aliases"]:
            path = self.bundle / "operator-private" / "captures" / f"{alias}.json"
            capture = json.loads(path.read_text())
            for run in capture["runs"]:
                run["fresh_session_attested"] = True
                run["candidate_received_only_revealed_packets"] = True
                run["runtime_provenance_ref"] = "private-runtime-ref"
                for turn in run["turns"]:
                    turn.update({
                        "status": "captured",
                        "response": f"Response for {turn['turn_id']}",
                        "captured_at": "2026-12-07T20:45:00Z",
                    })
            path.unlink()
            blind_bundle.write_private(path, capture)
            recognition_path = self.bundle / "operator-private" / "recognition-captures" / f"{alias}.json"
            recognition_capture = json.loads(recognition_path.read_text())
            recognition_capture.update({
                "fresh_session_attested": True,
                "context_loaded_once_attested": True,
                "no_unlisted_retrieval_attested": True,
                "runtime_provenance_ref": "private-runtime-ref",
            })
            for item in recognition_capture["probes"]:
                item.update({
                    "status": "captured",
                    "response": f"Response for {item['probe_id']}",
                    "captured_at": "2026-12-07T20:45:00Z",
                })
            recognition_path.unlink()
            blind_bundle.write_private(recognition_path, recognition_capture)

        blind_bundle.package(SimpleNamespace(bundle=self.bundle, packaged_at="2026-12-07T21:00:00Z"))
        completion = json.loads((self.bundle / "completion.json").read_text())
        self.assertTrue(completion["gates"]["candidate_runs_complete"])
        self.assertTrue(completion["gates"]["anonymous_review_packets_complete"])
        for alias in manifest["candidate_aliases"]:
            packet_text = (self.bundle / "reviewer" / "anonymous-packets" / f"{alias}.json").read_text()
            self.assertNotIn("runtime Astra", packet_text)
            self.assertNotIn("runtime Six", packet_text)
            self.assertNotIn("criteria", packet_text)
            self.assertNotIn("case_id", packet_text)
            self.assertIn("recognition_probes", packet_text)
        packets = [
            json.loads((self.bundle / "reviewer" / "anonymous-packets" / f"{alias}.json").read_text())
            for alias in manifest["candidate_aliases"]
        ]
        self.assertEqual(
            [case["case_ref"] for case in packets[0]["cases"]],
            [case["case_ref"] for case in packets[1]["cases"]],
        )

    def test_refuses_duplicate_candidates_and_overwrite(self):
        duplicate = SimpleNamespace(
            suite=SUITE,
            recognition_probes=self.probes,
            candidate=["same", "same"],
            sealed_at=None,
            output=self.bundle,
        )
        with self.assertRaisesRegex(blind_bundle.BundleError, "distinct"):
            blind_bundle.seal(duplicate)
        self.seal()
        with self.assertRaisesRegex(blind_bundle.BundleError, "not empty"):
            blind_bundle.seal(SimpleNamespace(
                suite=SUITE,
                recognition_probes=self.probes,
                candidate=["one", "two"],
                sealed_at=None,
                output=self.bundle,
            ))


if __name__ == "__main__":
    unittest.main()
