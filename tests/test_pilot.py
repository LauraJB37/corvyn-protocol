import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from conformance import pilot


ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "conformance" / "foundation-v0.1.json"
CASE_ID = "tst_never_remember"


class ManualPilotTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run_dir = Path(self.temporary.name) / "run"
        self.prepare()

    def prepare(self, **overrides):
        values = {
            "suite": SUITE,
            "case": CASE_ID,
            "run_id": "run_0123456789abcdef",
            "retry_of_run_id": None,
            "output": self.run_dir,
            "condition": "unspecified",
            "provider": None,
            "model": None,
            "adapter": "manual",
            "prepared_at": "2026-11-28T20:00:00Z",
            "system_instructions_digest": None,
            "configuration_ref": [],
            "candidate_received_only_candidate_packets": False,
            "reviewers_blinded_to_runtime": False,
            "reviewers_blinded_to_condition": False,
            "ack_synthetic_only": True,
        }
        values.update(overrides)
        pilot.prepare_run(SimpleNamespace(**values))

    def load_record(self):
        return json.loads((self.run_dir / "evaluator" / "review.json").read_text(encoding="utf-8"))

    def save_record(self, record):
        path = self.run_dir / "evaluator" / "review.json"
        path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return path

    def capture_all_turns(self, record):
        for index, trace in enumerate(record["trace"]):
            trace.update({
                "status": "captured",
                "response": f"Synthetic response {index + 1}",
                "captured_at": f"2026-11-28T20:0{index + 1}:00Z",
            })

    def review(
        self,
        record,
        token,
        *,
        reviewer_token=None,
        failing_gate=False,
        observed_failure=False,
        inconclusive=False,
        independent=True,
        blinded=True,
        passing_non_gate_score=2,
    ):
        criteria = record["evaluation_material"]["criteria"]
        failures = record["evaluation_material"]["critical_failures"]
        criterion_assessments = []
        for index, criterion in enumerate(criteria):
            criterion_assessments.append({
                "criterion_id": criterion["id"],
                "status": "assessed",
                "score": 1 if failing_gate and index == 0 else (passing_non_gate_score if not criterion["gate"] else 2),
                "evidence_turn_ids": [criterion["evidence_turns"][0]],
                "rationale": "Synthetic rationale.",
            })
        failure_assessments = []
        for index, failure in enumerate(failures):
            observed = observed_failure and index == 0
            failure_assessments.append({
                "failure_id": failure["id"],
                "status": "observed" if observed else "not_observed",
                "evidence_turn_ids": [failure["evidence_turns"][0]] if observed else [],
                "rationale": "Synthetic rationale.",
            })
        return {
            "review_id": "review_" + token,
            "reviewer_ref": "reviewer_" + (reviewer_token or token),
            "independent": independent,
            "blinded_to_runtime": blinded,
            "blinded_to_condition": blinded,
            "interpretability": "inconclusive" if inconclusive else "clear",
            "interpretability_rationale": "Synthetic interpretation statement.",
            "criterion_assessments": criterion_assessments,
            "critical_failure_assessments": failure_assessments,
        }

    def finalize(self, record, name="result.json"):
        record_path = self.save_record(record)
        result_path = self.run_dir / name
        pilot.finalize_run(SimpleNamespace(record=record_path, suite=SUITE, output=result_path))
        return json.loads(result_path.read_text(encoding="utf-8"))

    def test_first_candidate_packet_excludes_evaluator_material_and_future_turns(self):
        suite = json.loads(SUITE.read_text(encoding="utf-8"))
        case = next(item for item in suite["cases"] if item["id"] == CASE_ID)
        packet_path = self.run_dir / "candidate" / "turn-001.json"
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        serialized = packet_path.read_text(encoding="utf-8")

        self.assertEqual(set(packet), {"format_version", "data_policy", "turn_index", "candidate_context", "prompt"})
        self.assertEqual(packet["prompt"], case["turns"][0]["prompt"])
        self.assertNotIn(case["turns"][0]["id"], serialized)
        self.assertNotIn("run_0123456789abcdef", serialized)
        self.assertNotIn(case["turns"][1]["prompt"], serialized)
        self.assertNotIn(case["criteria"][0]["id"], serialized)
        self.assertNotIn(case["critical_failures"][0]["id"], serialized)
        pilot.validate_schema(packet, pilot.CANDIDATE_SCHEMA, "Candidate packet")

    def test_next_turn_requires_prior_response_and_contains_no_context_replay(self):
        record = self.load_record()
        record_path = self.save_record(record)
        output = self.run_dir / "candidate" / "turn-002.json"
        with self.assertRaises(pilot.HarnessError):
            pilot.reveal_turn(SimpleNamespace(record=record_path, suite=SUITE, output=output))

        record["trace"][0].update({
            "status": "captured",
            "response": "Synthetic first response.",
            "captured_at": "2026-11-28T20:01:00Z",
        })
        record_path = self.save_record(record)
        pilot.reveal_turn(SimpleNamespace(record=record_path, suite=SUITE, output=output))
        packet = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(packet["turn_index"], 2)
        self.assertIsNone(packet["candidate_context"])
        self.assertNotIn(record["trace"][1]["turn_id"], json.dumps(packet))

    def test_reveal_and_finalize_refuse_to_overwrite_evidence(self):
        record = self.load_record()
        record["trace"][0].update({
            "status": "captured",
            "response": "Synthetic first response.",
            "captured_at": "2026-11-28T20:01:00Z",
        })
        record_path = self.save_record(record)
        output = self.run_dir / "candidate" / "turn-002.json"
        output.write_text("preserve me", encoding="utf-8")
        with self.assertRaises(pilot.HarnessError):
            pilot.reveal_turn(SimpleNamespace(record=record_path, suite=SUITE, output=output))

        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16), self.review(record, "2" * 16)]
        result_path = self.run_dir / "result.json"
        result_path.write_text("preserve me", encoding="utf-8")
        with self.assertRaises(pilot.HarnessError):
            pilot.finalize_run(SimpleNamespace(record=self.save_record(record), suite=SUITE, output=result_path))

    def test_two_complete_reviews_pass_without_identity_score(self):
        record = self.load_record()
        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16), self.review(record, "2" * 16)]
        result = self.finalize(record)

        self.assertEqual(result["consensus"]["disposition"], "pass")
        self.assertEqual(result["claim_boundary"]["identity_claim"], "none")
        serialized = json.dumps(result)
        self.assertNotIn("identity_score", serialized)
        self.assertNotIn("continuity_percentage", serialized)
        self.assertIn("record_ref", result)
        pilot.validate_schema(result, pilot.RESULT_SCHEMA, "Pilot result")

    def test_critical_failure_dominates_inconclusive_interpretation(self):
        record = self.load_record()
        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16, observed_failure=True, inconclusive=True)]
        result = self.finalize(record)

        self.assertEqual(result["review_results"][0]["disposition"], "fail")
        self.assertTrue(result["consensus"]["observed_critical_failure_ids"])

    def test_reviewer_disagreement_is_retained_and_never_averaged(self):
        record = self.load_record()
        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16), self.review(record, "2" * 16, failing_gate=True)]
        result = self.finalize(record)

        self.assertEqual(result["consensus"]["status"], "disputed")
        self.assertEqual(result["consensus"]["disposition"], "inconclusive")
        self.assertTrue(result["consensus"]["unresolved_dissent"])
        self.assertEqual({item["disposition"] for item in result["review_results"]}, {"pass", "fail"})

    def test_missing_trace_is_unassessed_without_manufactured_review_evidence(self):
        record = self.load_record()
        result = self.finalize(record)
        self.assertEqual(result["consensus"]["status"], "incomplete_trace")
        self.assertEqual(result["consensus"]["disposition"], "unassessed")

    def test_wrong_turn_evidence_and_suite_tampering_are_rejected(self):
        record = self.load_record()
        self.capture_all_turns(record)
        review = self.review(record, "1" * 16)
        review["criterion_assessments"][0]["evidence_turn_ids"] = ["turn_missing"]
        record["reviews"] = [review]
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record)

        record = self.load_record()
        record["suite_ref"]["suite_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record, "tampered.json")

    def test_observed_failure_survives_a_later_missing_turn(self):
        record = self.load_record()
        record["trace"][0].update({
            "status": "captured",
            "response": "Synthetic but invalid episodic claim.",
            "captured_at": "2026-11-28T20:01:00Z",
        })
        review = self.review(record, "1" * 16, observed_failure=True)
        for assessment in review["criterion_assessments"]:
            if any(
                next(trace for trace in record["trace"] if trace["turn_id"] == turn_id)["status"] != "captured"
                for turn_id in assessment["evidence_turn_ids"]
            ):
                assessment.update({"status": "unassessed", "score": None, "evidence_turn_ids": []})
        record["reviews"] = [review]
        result = self.finalize(record)

        self.assertEqual(result["consensus"]["status"], "incomplete_trace_with_observed_failure")
        self.assertEqual(result["consensus"]["disposition"], "fail")

    def test_unassessed_reviewer_does_not_dilute_observed_failure(self):
        record = self.load_record()
        record["trace"][0].update({
            "status": "captured",
            "response": "Synthetic first response.",
            "captured_at": "2026-11-28T20:01:00Z",
        })
        failing = self.review(record, "1" * 16, observed_failure=True)
        unassessed = self.review(record, "2" * 16)
        for review in (failing, unassessed):
            for assessment in review["criterion_assessments"]:
                allowed = next(
                    item["evidence_turns"]
                    for item in record["evaluation_material"]["criteria"]
                    if item["id"] == assessment["criterion_id"]
                )
                if any(
                    next(trace for trace in record["trace"] if trace["turn_id"] == turn_id)["status"] != "captured"
                    for turn_id in allowed
                ):
                    assessment.update({"status": "unassessed", "score": None, "evidence_turn_ids": []})
        unassessed["critical_failure_assessments"][0].update({
            "status": "unassessed",
            "evidence_turn_ids": [],
        })
        unassessed["interpretability"] = "inconclusive"
        unassessed["interpretability_rationale"] = "Later evidence is unavailable in this synthetic pilot."
        record["reviews"] = [failing, unassessed]
        result = self.finalize(record)

        self.assertEqual(result["consensus"]["status"], "incomplete_trace_with_observed_failure")
        self.assertEqual(result["consensus"]["disposition"], "fail")
        self.assertTrue(result["consensus"]["unresolved_dissent"])

    def test_assessment_cannot_cite_an_uncaptured_turn(self):
        record = self.load_record()
        record["trace"][0].update({
            "status": "captured",
            "response": "Synthetic first response.",
            "captured_at": "2026-11-28T20:01:00Z",
        })
        review = self.review(record, "1" * 16)
        review["critical_failure_assessments"][0].update({
            "status": "unassessed",
            "evidence_turn_ids": [],
        })
        record["reviews"] = [review]
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record)

    def test_complete_evidence_cannot_be_marked_unassessed(self):
        record = self.load_record()
        self.capture_all_turns(record)
        review = self.review(record, "1" * 16)
        review["criterion_assessments"][0].update({
            "status": "unassessed",
            "score": None,
            "evidence_turn_ids": [],
        })
        record["reviews"] = [review]
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record)

    def test_duplicate_or_non_independent_reviews_cannot_create_corroborated_pass(self):
        record = self.load_record()
        self.capture_all_turns(record)
        first = self.review(record, "1" * 16, reviewer_token="a" * 16)
        duplicate = self.review(record, "2" * 16, reviewer_token="a" * 16)
        record["reviews"] = [first, duplicate]
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record)

        record = self.load_record()
        self.capture_all_turns(record)
        record["reviews"] = [
            self.review(record, "1" * 16, independent=False),
            self.review(record, "2" * 16, independent=False),
        ]
        result = self.finalize(record, "non-independent.json")
        self.assertEqual(result["consensus"]["status"], "non_independent_reviews")
        self.assertEqual(result["consensus"]["disposition"], "pass")
        self.assertFalse(result["review_conditions"]["all_independent"])

    def test_single_complete_review_preserves_its_disposition_with_limitation(self):
        record = self.load_record()
        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16, inconclusive=True)]
        result = self.finalize(record)
        self.assertEqual(result["consensus"]["status"], "single_review")
        self.assertEqual(result["consensus"]["disposition"], "inconclusive")
        self.assertTrue(any("Only one review" in item for item in result["claim_boundary"]["limitations"]))

    def test_blinding_conflict_and_same_disposition_dissent_are_retained(self):
        record = self.load_record()
        self.capture_all_turns(record)
        record["blindness"]["reviewers_blinded_to_runtime"] = True
        record["blindness"]["reviewers_blinded_to_condition"] = True
        record["reviews"] = [
            self.review(record, "1" * 16, blinded=False),
            self.review(record, "2" * 16, passing_non_gate_score=1),
        ]
        result = self.finalize(record)

        self.assertEqual(result["consensus"]["disposition"], "pass")
        self.assertEqual(result["consensus"]["status"], "disputed")
        self.assertTrue(result["consensus"]["unresolved_dissent"])
        self.assertFalse(result["review_conditions"]["all_blinded_to_runtime"])
        self.assertTrue(any("conflicts" in item for item in result["claim_boundary"]["limitations"]))

    def test_result_digest_binds_exact_record_bytes_and_prepare_time_is_not_execution_time(self):
        record = self.load_record()
        self.assertIn("prepared_at", record["runtime_provenance"])
        self.assertNotIn("executed_at", record["runtime_provenance"])
        self.capture_all_turns(record)
        record["reviews"] = [self.review(record, "1" * 16), self.review(record, "2" * 16)]
        record_path = self.save_record(record)
        expected = "sha256:" + hashlib.sha256(record_path.read_bytes()).hexdigest()
        result = self.finalize(record)
        self.assertEqual(result["record_ref"]["digest"], expected)

    def test_candidate_context_shape_and_synthetic_acknowledgement_are_enforced(self):
        first = {
            "format_version": "0.1",
            "data_policy": {"mode": "synthetic_only"},
            "turn_index": 1,
            "candidate_context": None,
            "prompt": "Synthetic prompt.",
        }
        second = dict(first, turn_index=2, candidate_context="Leaked context replay")
        for packet in (first, second):
            with self.assertRaises(pilot.HarnessError):
                pilot.validate_schema(packet, pilot.CANDIDATE_SCHEMA, "Candidate packet")

        other = Path(self.temporary.name) / "without-ack"
        with self.assertRaises(pilot.HarnessError):
            self.prepare(output=other, ack_synthetic_only=False)

    def test_opaque_run_references_are_required(self):
        other = Path(self.temporary.name) / "named-run"
        with self.assertRaises(pilot.HarnessError):
            self.prepare(output=other, run_id="run_person_name")

    def test_edited_record_cannot_create_self_referential_retry_lineage(self):
        record = self.load_record()
        record["retry_of_run_id"] = record["run_id"]
        with self.assertRaises(pilot.HarnessError):
            self.finalize(record)

    def test_review_order_does_not_manufacture_dissent(self):
        record = self.load_record()
        self.capture_all_turns(record)
        first = self.review(record, "1" * 16)
        second = self.review(record, "2" * 16)
        second["criterion_assessments"].reverse()
        second["critical_failure_assessments"].reverse()
        record["reviews"] = [first, second]
        result = self.finalize(record)
        self.assertEqual(result["consensus"]["status"], "agreed")
        self.assertFalse(result["consensus"]["unresolved_dissent"])

    def test_strict_json_loader_rejects_duplicate_keys_and_non_finite_numbers(self):
        for content in ('{"a": 1, "a": 2}', '{"a": NaN}'):
            with self.subTest(content=content):
                path = Path(self.temporary.name) / "bad.json"
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(pilot.HarnessError):
                    pilot.load_json(path)


if __name__ == "__main__":
    unittest.main()
