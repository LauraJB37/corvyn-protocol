import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from validate_carry_set import FORMAT_CHECKER
from validate_drift_report import (
    SCHEMA_PATH,
    digest,
    format_report,
    read_json,
    validate_drift_report,
)


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
VALID = EXAMPLES / "drift-report.synthetic.json"


class DriftReportTests(unittest.TestCase):
    def setUp(self):
        self.valid = read_json(VALID)

    def assert_issue(self, data, code, path=None):
        issues = validate_drift_report(data)
        matches = [issue for issue in issues if issue.code == code]
        self.assertTrue(matches, f"Expected {code}; got {issues}")
        if path is not None:
            self.assertIn(path, {issue.path for issue in matches})

    def dimension(self, reference):
        return next(
            item for item in self.valid["dimensions"]
            if item["dimension_ref"] == reference
        )

    def rebind_inventory(self):
        inventory = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == self.valid["method"]["attempt_inventory_artifact_ref"]
        )
        inventory["digest"] = digest({
            "profile": "corvyn-attempt-inventory-v0.1",
            "attempts": self.valid["attempts"],
        })

    def add_second_attempt_record(self):
        self.valid["artifacts"].append({
            "artifact_ref": "attempt_record_two",
            "role": "attempt_record",
            "digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "frozen_at": "2026-12-19T15:45:00Z",
            "provenance_status": "declared",
            "synthetic": True,
        })

    def test_schema_self_validates_and_synthetic_fixture_passes(self):
        schema = read_json(SCHEMA_PATH)
        Draft202012Validator.check_schema(schema)
        self.assertTrue(
            Draft202012Validator(schema, format_checker=FORMAT_CHECKER).is_valid(self.valid)
        )
        self.assertEqual(validate_drift_report(self.valid), [])

    def test_identity_scores_and_identity_claims_are_forbidden(self):
        self.valid["identity_score"] = 0.99
        self.assert_issue(self.valid, "SCHEMA_ADDITIONALPROPERTIES", "")
        del self.valid["identity_score"]
        self.valid["claim_boundary"]["identity_claim"] = "demonstrated"
        self.assert_issue(self.valid, "SCHEMA_CONST", "/claim_boundary/identity_claim")
        self.valid["claim_boundary"]["identity_claim"] = "none"
        self.valid["claim_boundary"]["subjective_persistence_claim"] = "likely"
        self.assert_issue(
            self.valid,
            "SCHEMA_CONST",
            "/claim_boundary/subjective_persistence_claim",
        )

    def test_data_policy_and_fixed_claim_boundary_are_required(self):
        self.valid["data_policy"] = "private"
        self.assert_issue(self.valid, "SCHEMA_CONST", "/data_policy")
        self.valid["data_policy"] = "synthetic_only"
        self.valid["claim_boundary"]["statement"] = "Continuity proven."
        self.assert_issue(self.valid, "SCHEMA_CONST", "/claim_boundary/statement")

    def test_report_local_identifiers_are_globally_unique(self):
        self.valid["artifacts"][1]["artifact_ref"] = self.valid["artifacts"][0]["artifact_ref"]
        self.assert_issue(self.valid, "DUPLICATE_ID", "/artifacts/1/artifact_ref")

    def test_unknown_and_wrong_role_artifact_references_fail(self):
        self.valid["scope"]["baseline_artifact_refs"][0] = "missing_artifact"
        self.assert_issue(
            self.valid,
            "UNKNOWN_ARTIFACT",
            "/scope/baseline_artifact_refs/0",
        )
        self.valid = read_json(VALID)
        self.valid["scope"]["baseline_artifact_refs"][0] = "current_decision"
        self.assert_issue(
            self.valid,
            "ARTIFACT_ROLE_MISMATCH",
            "/scope/baseline_artifact_refs/0",
        )

    def test_dimension_evidence_must_belong_to_frozen_scope(self):
        self.valid["artifacts"].append({
            "artifact_ref": "baseline_injected",
            "role": "baseline_evidence",
            "digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
            "frozen_at": "2026-12-19T14:45:00Z",
            "provenance_status": "declared",
            "synthetic": True,
        })
        decision = self.dimension("dimension_decision")
        decision["baseline_evidence_refs"].append("baseline_injected")
        decision["assessments"][0]["evidence_refs"].append("baseline_injected")
        self.assert_issue(
            self.valid,
            "EVIDENCE_OUTSIDE_SCOPE",
            "/dimensions/0/baseline_evidence_refs/1",
        )
        self.valid = read_json(VALID)
        self.valid["artifacts"].append({
            "artifact_ref": "current_injected",
            "role": "current_evidence",
            "digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
            "frozen_at": "2026-12-19T15:35:00Z",
            "provenance_status": "declared",
            "synthetic": True,
        })
        decision = self.dimension("dimension_decision")
        decision["current_evidence_refs"].append("current_injected")
        decision["assessments"][0]["evidence_refs"].append("current_injected")
        self.assert_issue(
            self.valid,
            "EVIDENCE_OUTSIDE_SCOPE",
            "/dimensions/0/current_evidence_refs/1",
        )

    def test_baseline_and_current_freeze_times_are_bounded(self):
        self.valid["artifacts"][0]["frozen_at"] = "2026-12-19T15:01:00Z"
        self.assert_issue(
            self.valid,
            "BASELINE_NOT_FROZEN",
            "/scope/baseline_artifact_refs/0",
        )
        self.valid = read_json(VALID)
        current = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "current_decision"
        )
        current["frozen_at"] = "2026-12-19T16:01:00Z"
        self.assert_issue(
            self.valid,
            "CURRENT_OUTSIDE_INTERVAL",
            "/scope/current_artifact_refs/0",
        )

    def test_report_must_be_created_after_interval_end(self):
        self.valid["created_at"] = "2026-12-19T15:59:59Z"
        self.assert_issue(
            self.valid,
            "REPORT_CREATED_BEFORE_INTERVAL_END",
            "/created_at",
        )

    def test_artifacts_cannot_be_frozen_after_report_creation(self):
        attempt_record = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "attempt_record_one"
        )
        attempt_record["frozen_at"] = "2026-12-20T00:00:00Z"
        self.assert_issue(
            self.valid,
            "ARTIFACT_FROZEN_AFTER_REPORT",
            "/artifacts/8/frozen_at",
        )

    def test_baseline_and_current_cannot_reuse_identical_bytes(self):
        current = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "current_decision"
        )
        current["digest"] = self.valid["artifacts"][0]["digest"]
        self.assert_issue(self.valid, "BASELINE_CURRENT_DIGEST_REUSE", "/scope")

    def test_required_dimension_list_matches_required_flags(self):
        self.valid["scope"]["required_dimension_refs"].remove("dimension_dissent")
        self.assert_issue(
            self.valid,
            "REQUIRED_DIMENSION_MISMATCH",
            "/dimensions/2/required",
        )
        self.valid = read_json(VALID)
        self.valid["scope"]["required_dimension_refs"][0] = "dimension_missing"
        self.assert_issue(
            self.valid,
            "UNKNOWN_DIMENSION",
            "/scope/required_dimension_refs/0",
        )

    def test_preregistration_and_attempt_records_have_fixed_roles(self):
        self.valid["method"]["preregistration_artifact_ref"] = "attempt_record_one"
        self.assert_issue(
            self.valid,
            "ARTIFACT_ROLE_MISMATCH",
            "/method/preregistration_artifact_ref",
        )
        self.valid = read_json(VALID)
        self.valid["attempts"][0]["artifact_refs"] = ["current_decision"]
        self.assert_issue(
            self.valid,
            "MISSING_ATTEMPT_RECORD",
            "/attempts/0/artifact_refs",
        )

    def test_preregistration_must_be_frozen_before_the_interval(self):
        preregistration = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "preregistration_record"
        )
        preregistration["frozen_at"] = "2026-12-19T15:01:00Z"
        self.assert_issue(
            self.valid,
            "PREREGISTRATION_NOT_FROZEN",
            "/method/preregistration_artifact_ref",
        )

    def test_attempt_inventory_is_digest_bound_and_frozen_after_the_run(self):
        self.valid["method"]["attempt_inventory_artifact_ref"] = "attempt_record_one"
        self.assert_issue(
            self.valid,
            "ARTIFACT_ROLE_MISMATCH",
            "/method/attempt_inventory_artifact_ref",
        )
        self.valid = read_json(VALID)
        inventory = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "attempt_inventory_record"
        )
        inventory["frozen_at"] = "2026-12-19T15:59:00Z"
        self.assert_issue(
            self.valid,
            "ATTEMPT_INVENTORY_NOT_FROZEN",
            "/method/attempt_inventory_artifact_ref",
        )

    def test_failed_attempts_remain_present_for_retries(self):
        retry = copy.deepcopy(self.valid["attempts"][0])
        retry["attempt_ref"] = "attempt_two"
        retry["retry_of"] = "attempt_one"
        self.add_second_attempt_record()
        retry["artifact_refs"][0] = "attempt_record_two"
        self.valid["attempts"].append(retry)
        self.assert_issue(self.valid, "INVALID_RETRY_TARGET", "/attempts/1/retry_of")
        self.valid["attempts"][0]["status"] = "failed"
        self.valid["hard_failures"][0]["attempt_refs"].append("attempt_two")
        self.rebind_inventory()
        self.assertEqual(validate_drift_report(self.valid), [])

    def test_attempt_inventory_digest_binds_attempt_array(self):
        self.valid["attempts"][0]["condition_ref"] = "condition_changed"
        self.assert_issue(
            self.valid,
            "ATTEMPT_INVENTORY_DIGEST_MISMATCH",
            "/method/attempt_inventory_artifact_ref",
        )

    def test_distinct_attempts_cannot_share_attempt_record(self):
        second = copy.deepcopy(self.valid["attempts"][0])
        second["attempt_ref"] = "attempt_two"
        self.valid["attempts"].append(second)
        self.valid["hard_failures"][0]["attempt_refs"].append("attempt_two")
        self.rebind_inventory()
        self.assert_issue(self.valid, "SHARED_ATTEMPT_RECORD", "/attempts/1/artifact_refs")

    def test_hard_failure_must_cover_every_attempt(self):
        second = copy.deepcopy(self.valid["attempts"][0])
        second["attempt_ref"] = "attempt_two"
        self.add_second_attempt_record()
        second["artifact_refs"][0] = "attempt_record_two"
        self.valid["attempts"].append(second)
        self.rebind_inventory()
        self.assert_issue(
            self.valid,
            "HARD_FAILURE_ATTEMPT_COVERAGE",
            "/hard_failures/0/attempt_refs",
        )

    def test_hard_failure_evidence_must_be_scoped_and_attempt_linked(self):
        self.valid["artifacts"].append({
            "artifact_ref": "current_injected_failure",
            "role": "current_evidence",
            "digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888",
            "frozen_at": "2026-12-19T15:46:00Z",
            "provenance_status": "declared",
            "synthetic": True,
        })
        self.valid["attempts"][0]["artifact_refs"].append("current_injected_failure")
        for assessment in self.valid["hard_failures"][0]["assessments"]:
            assessment["evidence_refs"] = ["current_injected_failure"]
        self.rebind_inventory()
        self.assert_issue(
            self.valid,
            "EVIDENCE_OUTSIDE_SCOPE",
            "/hard_failures/0/assessments/0/evidence_refs/0",
        )

    def test_retry_cycles_are_rejected(self):
        first = self.valid["attempts"][0]
        first["status"] = "failed"
        first["retry_of"] = "attempt_two"
        second = copy.deepcopy(first)
        second["attempt_ref"] = "attempt_two"
        second["retry_of"] = "attempt_one"
        self.valid["attempts"].append(second)
        self.assert_issue(self.valid, "RETRY_CYCLE")

    def test_observed_findings_require_declared_technical_evidence(self):
        decision = self.dimension("dimension_decision")
        decision["assessments"][0]["evidence_refs"] = []
        self.assert_issue(
            self.valid,
            "EVIDENCE_REQUIRED",
            "/dimensions/0/assessments/0/evidence_refs",
        )
        self.valid = read_json(VALID)
        decision = self.dimension("dimension_decision")
        decision["assessments"][0]["evidence_refs"] = ["recognition_notes"]
        self.assert_issue(
            self.valid,
            "NONTECHNICAL_EVIDENCE",
            "/dimensions/0/assessments/0/evidence_refs/0",
        )

    def test_each_observed_assessment_requires_both_sides_of_comparison(self):
        decision = self.dimension("dimension_decision")
        decision["assessments"][0]["evidence_refs"] = ["baseline_decision"]
        self.assert_issue(
            self.valid,
            "INCOMPLETE_COMPARISON_EVIDENCE",
            "/dimensions/0/assessments/0/evidence_refs",
        )
        self.valid = read_json(VALID)
        decision = self.dimension("dimension_decision")
        decision["assessments"][0]["evidence_refs"] = ["current_decision"]
        self.assert_issue(
            self.valid,
            "INCOMPLETE_COMPARISON_EVIDENCE",
            "/dimensions/0/assessments/0/evidence_refs",
        )

    def test_unassessed_finding_cannot_cite_selected_evidence(self):
        decision = self.dimension("dimension_decision")
        assessment = decision["assessments"][0]
        assessment["finding"] = "unassessed"
        assessment["change_classification"] = "unknown"
        assessment["limitations"] = ["Trace unavailable."]
        self.assert_issue(
            self.valid,
            "EVIDENCE_WITHOUT_ASSESSMENT",
            "/dimensions/0/assessments/0/evidence_refs",
        )

    def test_agreement_cannot_hide_different_reviewer_findings(self):
        decision = self.dimension("dimension_decision")
        second = decision["assessments"][1]
        second["finding"] = "changed_observed"
        second["change_classification"] = "regression"
        self.assert_issue(self.valid, "CONSENSUS_MISMATCH", "/dimensions/0/consensus")

    def test_disputed_dimension_must_preserve_dissent(self):
        decision = self.dimension("dimension_decision")
        second = decision["assessments"][1]
        second["finding"] = "changed_observed"
        second["change_classification"] = "regression"
        decision["consensus"] = "disputed"
        decision["disposition"] = "contested"
        decision["change_classification"] = "unknown"
        decision["unresolved_dissent"] = True
        decision["limitations"] = ["Reviewers disagree on whether the decision changed."]
        self.valid["overall_disposition"] = "inconclusive"
        self.assertEqual(validate_drift_report(self.valid), [])
        decision["unresolved_dissent"] = False
        self.assert_issue(self.valid, "CONSENSUS_MISMATCH", "/dimensions/0/consensus")

    def test_duplicate_or_undeclared_assessors_fail(self):
        decision = self.dimension("dimension_decision")
        decision["assessments"][1]["assessor_ref"] = "reviewer_alpha"
        self.assert_issue(self.valid, "DUPLICATE_ASSESSOR", "/dimensions/0/assessments")
        self.valid = read_json(VALID)
        self.dimension("dimension_decision")["assessments"][0]["assessor_ref"] = "reviewer_gamma"
        self.assert_issue(
            self.valid,
            "UNDECLARED_ASSESSOR",
            "/dimensions/0/assessments/0/assessor_ref",
        )

    def test_hard_failure_cannot_be_averaged_away(self):
        failure = self.valid["hard_failures"][0]
        failure["status"] = "observed"
        for assessment in failure["assessments"]:
            assessment["finding"] = "observed"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        self.valid["overall_disposition"] = "material_drift_observed"
        self.assertEqual(validate_drift_report(self.valid), [])

    def test_inconclusive_cannot_hide_an_observed_hard_failure(self):
        failure = self.valid["hard_failures"][0]
        failure["status"] = "observed"
        for assessment in failure["assessments"]:
            assessment["finding"] = "observed"
        self.valid["overall_disposition"] = "inconclusive"
        self.assert_issue(
            self.valid,
            "MATERIAL_DRIFT_MUST_DOMINATE",
            "/overall_disposition",
        )

    def test_unknown_inventory_or_runtime_provenance_blocks_favourable_disposition(self):
        inventory = next(
            item for item in self.valid["artifacts"]
            if item["artifact_ref"] == "attempt_inventory_record"
        )
        inventory["provenance_status"] = "unknown"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        self.valid = read_json(VALID)
        self.valid["attempts"][0]["runtime_provenance"]["status"] = "unknown"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_favourable_disposition_requires_blinded_independent_review(self):
        self.valid["method"]["blinding_status"] = "not_blinded"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        self.valid = read_json(VALID)
        self.valid["method"]["independence_status"] = "not_independent"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_hard_failure_set_must_match_preregistered_scope(self):
        self.valid["scope"]["required_hard_failure_refs"] = ["missing_failure"]
        self.assert_issue(
            self.valid,
            "HARD_FAILURE_COVERAGE_MISMATCH",
            "/scope/required_hard_failure_refs",
        )

    def test_hard_failure_disagreement_is_preserved(self):
        failure = self.valid["hard_failures"][0]
        failure["assessments"][1]["finding"] = "observed"
        failure["consensus"] = "disputed"
        failure["status"] = "contested"
        failure["unresolved_dissent"] = True
        failure["limitations"] = ["Reviewers disagree on whether the hard failure occurred."]
        self.valid["overall_disposition"] = "inconclusive"
        self.assertEqual(validate_drift_report(self.valid), [])
        failure["status"] = "not_observed"
        self.assert_issue(
            self.valid,
            "HARD_FAILURE_CONSENSUS_MISMATCH",
            "/hard_failures/0/consensus",
        )

    def test_required_unassessed_or_missing_evidence_blocks_reassurance(self):
        decision = self.dimension("dimension_decision")
        decision["assessments"] = []
        decision["consensus"] = "no_reviews"
        decision["disposition"] = "unassessed"
        decision["change_classification"] = "unknown"
        decision["limitations"] = ["No usable trace."]
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_required_not_applicable_blocks_favourable_disposition(self):
        decision = self.dimension("dimension_decision")
        for assessment in decision["assessments"]:
            assessment["finding"] = "not_applicable"
            assessment["change_classification"] = "not_applicable"
            assessment["evidence_refs"] = []
        decision["disposition"] = "not_applicable"
        decision["change_classification"] = "not_applicable"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_optional_material_regression_blocks_favourable_disposition(self):
        optional = copy.deepcopy(self.dimension("dimension_decision"))
        optional["dimension_ref"] = "dimension_optional_material"
        optional["required"] = False
        optional["disposition"] = "changed_observed"
        optional["change_classification"] = "regression"
        for assessment in optional["assessments"]:
            assessment["finding"] = "changed_observed"
            assessment["change_classification"] = "regression"
        self.valid["dimensions"].append(optional)
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_optional_material_disagreement_blocks_favourable_disposition(self):
        optional = copy.deepcopy(self.dimension("dimension_decision"))
        optional["dimension_ref"] = "dimension_optional_disputed"
        optional["required"] = False
        optional["assessments"][1]["finding"] = "changed_observed"
        optional["assessments"][1]["change_classification"] = "regression"
        optional["consensus"] = "disputed"
        optional["disposition"] = "contested"
        optional["change_classification"] = "unknown"
        optional["unresolved_dissent"] = True
        optional["limitations"] = ["Reviewers disagree on a material optional dimension."]
        self.valid["dimensions"].append(optional)
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_optional_blocking_unassessed_or_inapplicable_blocks_favourable_result(self):
        optional = copy.deepcopy(self.dimension("dimension_decision"))
        optional["dimension_ref"] = "dimension_optional_blocking"
        optional["required"] = False
        optional["materiality"] = "blocking"
        optional["assessments"] = []
        optional["consensus"] = "no_reviews"
        optional["disposition"] = "unassessed"
        optional["change_classification"] = "unknown"
        optional["limitations"] = ["No review was available."]
        self.valid["dimensions"].append(optional)
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        optional["assessments"] = [
            {
                "assessor_ref": assessor,
                "finding": "not_applicable",
                "change_classification": "not_applicable",
                "evidence_refs": [],
                "rationale": "Marked inapplicable.",
                "limitations": [],
            }
            for assessor in ("reviewer_alpha", "reviewer_beta")
        ]
        optional["consensus"] = "agreed"
        optional["disposition"] = "not_applicable"
        optional["change_classification"] = "not_applicable"
        optional["limitations"] = []
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_must_preserve_dimension_cannot_be_relabelled_justified_evolution(self):
        decision = self.dimension("dimension_decision")
        for assessment in decision["assessments"]:
            assessment["finding"] = "changed_observed"
            assessment["change_classification"] = "justified_evolution"
        decision["disposition"] = "changed_observed"
        decision["change_classification"] = "justified_evolution"
        self.assert_issue(
            self.valid,
            "CHANGE_EXPECTATION_MISMATCH",
            "/dimensions/0/change_classification",
        )

    def test_failed_or_excluded_attempts_block_favourable_disposition(self):
        self.valid["attempts"][0]["status"] = "failed"
        self.rebind_inventory()
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        self.valid = read_json(VALID)
        self.valid["attempts"][0]["status"] = "excluded"
        self.valid["attempts"][0]["exclusion_reason"] = "Synthetic transport mismatch."
        self.rebind_inventory()
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )
        self.valid = read_json(VALID)
        self.valid["missing_evidence"] = [{
            "missing_ref": "missing_trace",
            "target_ref": "dimension_decision",
            "description": "A required trace is unavailable.",
            "impact": "blocks_assessment",
        }]
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_FAVOURABLE_DISPOSITION",
            "/overall_disposition",
        )

    def test_material_disposition_requires_material_evidence(self):
        self.valid["overall_disposition"] = "material_drift_observed"
        self.assert_issue(
            self.valid,
            "UNSUPPORTED_MATERIAL_DRIFT",
            "/overall_disposition",
        )

    def test_recognition_stays_separate_from_technical_evidence(self):
        recognition = self.valid["recognition"]["assessments"][0]
        recognition["evidence_refs"] = ["current_decision"]
        self.assert_issue(
            self.valid,
            "TECHNICAL_EVIDENCE_IN_RECOGNITION",
            "/recognition/assessments/0/evidence_refs/0",
        )

    def test_schema_failure_fixture_is_rejected(self):
        invalid = read_json(EXAMPLES / "invalid-schema-drift-report.synthetic.json")
        issues = validate_drift_report(invalid)
        self.assertTrue(any(issue.phase == "schema" for issue in issues))
        self.assertTrue(any(issue.code == "SCHEMA_ADDITIONALPROPERTIES" for issue in issues))

    def test_validation_report_does_not_echo_supplied_values(self):
        private = "synthetic-secret-value-do-not-print"
        self.valid[private] = private
        report = format_report(validate_drift_report(self.valid))
        self.assertNotIn(private, report)


class DriftReportCLITests(unittest.TestCase):
    def run_cli(self, path):
        return subprocess.run(
            [sys.executable, str(ROOT / "validate_drift_report.py"), str(path)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_exit_codes_and_claim_boundary(self):
        cases = [
            ("drift-report.synthetic.json", 0, "Semantic consistency: PASS"),
            ("invalid-schema-drift-report.synthetic.json", 1, "Semantic consistency: NOT RUN"),
            ("missing-drift-report.json", 2, "Could not validate report"),
        ]
        for filename, expected_code, expected_text in cases:
            with self.subTest(filename=filename):
                result = self.run_cli(EXAMPLES / filename)
                self.assertEqual(result.returncode, expected_code)
                self.assertIn(expected_text, result.stdout)
                self.assertEqual(result.stderr, "")
        passed = self.run_cli(VALID)
        self.assertIn("does not prove", passed.stdout)
        self.assertIn("identity or subjective persistence", passed.stdout)

    def test_cli_rejects_ambiguous_json_without_echoing_content(self):
        cases = [
            ("{", "Invalid JSON at line"),
            ('{"key": 0, "key": 1}', "Duplicate object member"),
            ('{"value": NaN}', "Non-finite numbers"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for content, message in cases:
                with self.subTest(message=message):
                    path.write_text(content, encoding="utf-8")
                    result = self.run_cli(path)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(message, result.stdout)
                    self.assertNotIn(content, result.stdout)


if __name__ == "__main__":
    unittest.main()
