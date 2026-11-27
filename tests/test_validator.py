import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from validate_carry_set import FORMAT_CHECKER, SCHEMA_PATH, format_report, read_json, validate_carry_set


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class CarrySetValidationTests(unittest.TestCase):
    def setUp(self):
        self.valid = read_json(EXAMPLES / "minimal-carry-set.json")

    def assert_issue(self, data, code, path):
        self.assertIn((code, path), [(issue.code, issue.path) for issue in validate_carry_set(data)])

    def test_schema_is_valid_draft_2020_12(self):
        Draft202012Validator.check_schema(read_json(SCHEMA_PATH))

    def test_synthetic_minimal_carry_set_passes(self):
        self.assertEqual(validate_carry_set(self.valid), [])

    def test_validation_does_not_mutate_carry_set(self):
        initial = copy.deepcopy(self.valid)
        validate_carry_set(self.valid)
        self.assertEqual(self.valid, initial)

    def test_schema_invalid_fixture_reports_missing_consent_and_date(self):
        invalid = read_json(EXAMPLES / "invalid-schema-carry-set.json")
        self.assert_issue(invalid, "SCHEMA_REQUIRED", "/sources/0")
        self.assert_issue(invalid, "SCHEMA_FORMAT", "/created_at")
        self.assertIn("Semantic integrity: NOT RUN", format_report(validate_carry_set(invalid)))

    def test_semantic_invalid_fixture_is_schema_valid(self):
        invalid = read_json(EXAMPLES / "invalid-carry-set.json")
        schema_validator = Draft202012Validator(read_json(SCHEMA_PATH), format_checker=FORMAT_CHECKER)
        self.assertTrue(schema_validator.is_valid(invalid))
        self.assert_issue(invalid, "DUPLICATE_ID", "/sources/1/id")
        self.assert_issue(invalid, "UNKNOWN_SOURCE", "/assertions/0/source_ids/1")
        self.assert_issue(invalid, "UNSUPPORTED_EPISODIC_MEMORY", "/assertions/0/epistemic_class")

    def test_commitment_must_remain_revisable(self):
        self.valid["commitments"][0]["revisable"] = False
        self.assert_issue(self.valid, "SCHEMA_CONST", "/commitments/0/revisable")

    def test_synthetic_data_policy_is_required(self):
        self.valid["data_policy"]["mode"] = "real_data"
        self.assert_issue(self.valid, "SCHEMA_CONST", "/data_policy/mode")
        del self.valid["data_policy"]
        self.assert_issue(self.valid, "SCHEMA_REQUIRED", "")

    def test_carry_set_cannot_self_declare_successful_continuity(self):
        self.valid["identity"]["status"] = "demonstrated"
        self.assert_issue(self.valid, "SCHEMA_CONST", "/identity/status")

    def test_source_references_are_checked_in_commitments_and_dissent(self):
        self.valid["commitments"][0]["source_ids"] = ["src_missing"]
        self.valid["dissent"] = [{"id": "dis_example", "statement": "Synthetic dissent",
                                  "source_ids": ["src_missing"], "status": "open"}]
        self.assert_issue(self.valid, "UNKNOWN_SOURCE", "/commitments/0/source_ids/0")
        self.assert_issue(self.valid, "UNKNOWN_SOURCE", "/dissent/0/source_ids/0")

    def test_duplicate_source_reference_fails_integrity_check(self):
        self.valid["assertions"][0]["source_ids"] *= 2
        self.assert_issue(self.valid, "DUPLICATE_SOURCE_REFERENCE", "/assertions/0/source_ids/1")

    def test_optional_fields_and_empty_dissent_are_accepted(self):
        del self.valid["dissent"]
        del self.valid["commitments"][0]["source_ids"]
        self.assertEqual(validate_carry_set(self.valid), [])

    def test_dates_require_a_real_calendar_date_and_timezone(self):
        for invalid in ("2026-11-27T18:00:00", "2026-02-30T18:00:00Z", "2026-11-27T25:00:00Z",
                        "2026-11-27T18:00:00+00:60", "2026-11-27 18:00:00Z"):
            with self.subTest(invalid=invalid):
                self.valid["sources"][0]["consent"]["expires_at"] = invalid
                self.assert_issue(self.valid, "SCHEMA_FORMAT", "/sources/0/consent/expires_at")
        for valid in (None, "2024-02-29T00:00:00Z", "2026-11-27T18:00:00.123-05:30",
                      "2026-11-27t18:00:00z", "2016-12-31T23:59:60Z"):
            with self.subTest(valid=valid):
                self.valid["sources"][0]["consent"]["expires_at"] = valid
                self.assertEqual(validate_carry_set(self.valid), [])

    def test_expired_consent_record_is_not_deleted_or_declared_authorized(self):
        self.valid["sources"][0]["consent"]["expires_at"] = "2000-01-01T00:00:00Z"
        report = format_report(validate_carry_set(self.valid))
        self.assertIn("PASS", report)
        self.assertIn("not evidence of identity continuity or permission to use records", report)
        self.assertEqual(self.valid["sources"][0]["consent"]["expires_at"], "2000-01-01T00:00:00Z")

    def test_report_does_not_echo_private_values_or_unknown_fields(self):
        private = "synthetic-private-value-do-not-print"
        self.valid["assertions"][0]["epistemic_class"] = private
        self.valid[private] = private
        report = format_report(validate_carry_set(self.valid))
        self.assertNotIn(private, report)


class CLITests(unittest.TestCase):
    def run_cli(self, path):
        return subprocess.run([sys.executable, str(ROOT / "validate_carry_set.py"), str(path)],
                              capture_output=True, text=True, check=False)

    def test_cli_exit_codes_and_report(self):
        cases = [("minimal-carry-set.json", 0, "Semantic integrity: PASS"),
                 ("invalid-carry-set.json", 1, "UNSUPPORTED_EPISODIC_MEMORY"),
                 ("invalid-schema-carry-set.json", 1, "Semantic integrity: NOT RUN"),
                 ("missing.json", 2, "Could not read")]
        for filename, expected_code, expected_text in cases:
            with self.subTest(filename=filename):
                result = self.run_cli(EXAMPLES / filename)
                self.assertEqual(result.returncode, expected_code)
                self.assertIn(expected_text, result.stdout)
                self.assertEqual(result.stderr, "")

    def test_cli_rejects_ambiguous_or_bad_json_without_echoing_content(self):
        cases = [("{", "Invalid JSON at line"), ("{\"key\": 0, \"key\": 1}", "Duplicate object member"),
                 ("{\"value\": NaN}", "Non-finite numbers")]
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
