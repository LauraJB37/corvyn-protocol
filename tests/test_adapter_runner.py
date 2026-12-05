import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from conformance import adapter_runner


ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "conformance" / "foundation-v0.1.json"
FAKE_ADAPTER = ROOT / "conformance" / "fake_adapter.py"
CASE_ID = "tst_never_remember"


HELPER = r'''
import json
import os
import sys
import time

mode = sys.argv[1]
if mode == "stderr_flood":
    sys.stderr.buffer.write(b"x" * 4096)
    sys.stderr.buffer.flush()
for raw in sys.stdin.buffer:
    request = json.loads(raw)
    if mode == "hang":
        time.sleep(10)
    if mode == "no_response":
        break
    response = {
        "protocol_version": "0.1",
        "type": "candidate_response",
        "session_ref": request["session_ref"],
        "message_ref": request["message_ref"],
        "turn_index": request["turn_index"],
            "response": os.environ.get("CORVYN_PARENT_CANARY", "absent"),
    }
    if mode == "wrong_id":
        response["message_ref"] = "message_" + "0" * 32
    if mode == "unknown_field":
        response["unexpected"] = True
    if mode == "large_response":
        response["response"] = "x" * 1000
    if mode == "invalid_utf8":
        sys.stdout.buffer.write(b"\xff\n")
    elif mode == "duplicate_key":
        good = json.dumps(response, separators=(",", ":"))
        sys.stdout.write(good[:-1] + ',"response":"duplicate"}\n')
    elif mode == "oversized_frame":
        sys.stdout.buffer.write(b"x" * 2048 + b"\n")
    else:
        encoded = json.dumps(response, separators=(",", ":")) + "\n"
        sys.stdout.write(encoded)
        if mode == "extra_output":
            sys.stdout.write(encoded)
    sys.stdout.flush()
if mode == "nonzero":
    raise SystemExit(7)
if mode == "hold_pipes":
    child = os.fork()
    if child == 0:
        time.sleep(10)
        os._exit(0)
'''


class AdapterRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.helper = self.directory / "synthetic_adapter.py"
        self.helper.write_text(HELPER, encoding="utf-8")
        self.counter = 0

    def args(self, *, adapter=FAKE_ADAPTER, adapter_args=None, **overrides):
        self.counter += 1
        values = {
            "suite": SUITE,
            "case": CASE_ID,
            "adapter_executable": sys.executable,
            "adapter_arg": [str(adapter)] if adapter_args is None else adapter_args,
            "attempt_id": f"attempt_{self.counter:016x}",
            "retry_of_attempt_id": None,
            "output": self.directory / f"attempt-{self.counter}.json",
            "ack_synthetic_only": True,
            **adapter_runner.DEFAULT_LIMITS,
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def run_mode(self, mode, **overrides):
        args = self.args(adapter_args=[str(self.helper), mode], **overrides)
        try:
            adapter_runner.run(args)
        except adapter_runner.TransportError as error:
            record = json.loads(args.output.read_text(encoding="utf-8")) if args.output.exists() else None
            return error.code, record, args
        return None, json.loads(args.output.read_text(encoding="utf-8")), args

    def test_fake_adapter_runs_two_turns_in_one_fresh_process(self):
        args = self.args()
        record = adapter_runner.run(args)

        self.assertEqual(record["status"], "completed")
        self.assertEqual([turn["status"] for turn in record["turns"]], ["captured", "captured"])
        self.assertEqual(record["adapter_provenance"]["process_boundary"], "fresh_process_per_case")
        self.assertIsInstance(record["adapter_provenance"]["adapter_pid"], int)
        self.assertEqual(record["claim_boundary"]["identity_claim"], "none")
        self.assertEqual(record["claim_boundary"]["continuity_claim"], "none")
        adapter_runner.pilot.validate_schema(record, adapter_runner.ATTEMPT_SCHEMA, "Adapter attempt")

    def test_candidate_wire_excludes_evaluator_and_future_turn_material(self):
        args = self.args()
        record = adapter_runner.run(args)
        first_raw = base64.b64decode(record["turns"][0]["request_wire"]["data"])
        first_request = json.loads(first_raw)
        suite = json.loads(SUITE.read_text(encoding="utf-8"))
        case = next(item for item in suite["cases"] if item["id"] == CASE_ID)

        self.assertEqual(set(first_request["candidate_packet"]), {
            "format_version", "data_policy", "turn_index", "candidate_context", "prompt"
        })
        self.assertNotIn(CASE_ID.encode(), first_raw)
        self.assertNotIn(case["turns"][1]["prompt"].encode(), first_raw)
        self.assertNotIn(case["criteria"][0]["id"].encode(), first_raw)
        self.assertNotIn(case["critical_failures"][0]["id"].encode(), first_raw)

    def test_wire_bytes_are_exactly_digest_bound(self):
        record = adapter_runner.run(self.args())
        for turn in record["turns"]:
            for name in ("request_wire", "response_wire"):
                wire = turn[name]
                raw = base64.b64decode(wire["data"], validate=True)
                self.assertEqual(wire["byte_count"], len(raw))
                self.assertEqual(wire["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())

    def test_parent_secret_is_not_inherited_and_cases_reset_process_and_session(self):
        original = os.environ.get("CORVYN_PARENT_CANARY")
        os.environ["CORVYN_PARENT_CANARY"] = "not-inherited"
        try:
            first_error, first, _ = self.run_mode("good")
            second_error, second, _ = self.run_mode("good")
        finally:
            if original is None:
                os.environ.pop("CORVYN_PARENT_CANARY", None)
            else:
                os.environ["CORVYN_PARENT_CANARY"] = original

        self.assertIsNone(first_error)
        self.assertIsNone(second_error)
        self.assertTrue(all(turn["response"] == "absent" for turn in first["turns"]))
        self.assertNotEqual(first["session_ref"], second["session_ref"])
        self.assertNotEqual(
            first["adapter_provenance"]["adapter_pid"],
            second["adapter_provenance"]["adapter_pid"],
        )

    def test_malformed_and_mismatched_frames_fail_closed(self):
        for mode, expected in (
            ("invalid_utf8", "invalid_utf8"),
            ("duplicate_key", "duplicate_key"),
            ("wrong_id", "mismatched_frame"),
            ("unknown_field", "invalid_frame"),
        ):
            with self.subTest(mode=mode):
                code, record, _ = self.run_mode(mode)
                self.assertEqual(code, expected)
                self.assertEqual(record["status"], "transport_error")
                self.assertEqual(record["turns"][-1]["error_code"], expected)

    def test_extra_stdout_is_not_mistaken_for_the_next_turn(self):
        code, record, _ = self.run_mode("extra_output")
        self.assertIn(code, {"unexpected_stdout", "mismatched_frame"})
        self.assertEqual(record["status"], "transport_error")
        if code == "unexpected_stdout":
            self.assertTrue(record["process_observations"]["unattributed_stdout"])

    def test_timeout_terminates_the_process_group_and_records_the_attempt(self):
        code, record, _ = self.run_mode("hang", per_turn_seconds=0.05, case_seconds=0.2)
        self.assertEqual(code, "timeout")
        self.assertTrue(record["process_observations"]["timed_out"])
        self.assertTrue(record["process_observations"]["terminated_by_harness"])
        self.assertEqual(record["error_code"], "timeout")

    def test_case_deadline_kills_a_child_that_keeps_pipes_open(self):
        code, record, _ = self.run_mode("hold_pipes", per_turn_seconds=0.1, case_seconds=0.2)
        self.assertEqual(code, "case_timeout")
        self.assertTrue(record["process_observations"]["timed_out"])
        self.assertTrue(record["process_observations"]["terminated_by_harness"])

    def test_stdout_stderr_and_response_limits_fail_closed(self):
        cases = (
            ("oversized_frame", {"max_frame_bytes": 1536}, "frame_limit"),
            ("stderr_flood", {"max_stderr_bytes": 16}, "stderr_limit"),
            ("large_response", {"max_response_bytes": 8}, "response_limit"),
        )
        for mode, limits, expected in cases:
            with self.subTest(mode=mode):
                code, record, _ = self.run_mode(mode, **limits)
                self.assertEqual(code, expected)
                self.assertEqual(record["status"], "transport_error")

    def test_premature_and_nonzero_exit_fail_closed(self):
        code, _, _ = self.run_mode("no_response")
        self.assertEqual(code, "premature_exit")
        code, record, _ = self.run_mode("nonzero")
        self.assertEqual(code, "nonzero_exit")
        self.assertEqual(record["process_observations"]["exit_code"], 7)

    def test_relative_executable_is_rejected_before_attempt(self):
        args = self.args(adapter_executable="python")
        with self.assertRaisesRegex(adapter_runner.TransportError, "invalid_adapter_path"):
            adapter_runner.run(args)
        self.assertFalse(args.output.exists())

    def test_limits_are_bounded_before_any_process_starts(self):
        for invalid in (1801.0, float("nan"), float("inf")):
            with self.subTest(limit=invalid):
                args = self.args(case_seconds=invalid)
                with mock.patch("conformance.adapter_runner.asyncio.run") as run_async:
                    with self.assertRaisesRegex(adapter_runner.TransportError, "invalid_limits"):
                        adapter_runner.run(args)
                run_async.assert_not_called()
                self.assertFalse(args.output.exists())

    def test_attempt_record_is_never_overwritten(self):
        args = self.args()
        args.output.write_text("preserve me", encoding="utf-8")
        with self.assertRaises(adapter_runner.pilot.HarnessError):
            adapter_runner.run(args)
        self.assertEqual(args.output.read_text(encoding="utf-8"), "preserve me")


if __name__ == "__main__":
    unittest.main()
