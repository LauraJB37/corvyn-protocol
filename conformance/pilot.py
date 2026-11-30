#!/usr/bin/env python3
"""Prepare and finalize provider-neutral, synthetic Corvyn manual pilot runs."""

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


DIRECTORY = Path(__file__).resolve().parent
DEFAULT_SUITE = DIRECTORY / "foundation-v0.1.json"
CANDIDATE_SCHEMA = DIRECTORY / "pilot-candidate.schema.json"
RUN_SCHEMA = DIRECTORY / "pilot-record.schema.json"
RESULT_SCHEMA = DIRECTORY / "pilot-result.schema.json"
RUN_ID_PATTERN = re.compile(r"^run_[a-f0-9]{16,64}$")
FORMAT_CHECKER = FormatChecker()


class HarnessError(ValueError):
    """A safe, user-facing harness error."""


def unique_object_keys(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise HarnessError("Duplicate JSON object key.")
        value[key] = item
    return value


def reject_constant(_value):
    raise HarnessError("Non-finite numbers are not permitted in JSON.")


def load_json(path):
    try:
        with path.open(encoding="utf-8") as stream:
            return json.load(stream, object_pairs_hook=unique_object_keys, parse_constant=reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise HarnessError("Could not read a strict UTF-8 JSON document.") from error


def write_json(path, value, *, refuse_overwrite=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if refuse_overwrite:
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError as error:
            raise HarnessError("Output already exists; refusing to overwrite recorded evidence.") from error
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        return
    descriptor, temporary_name = tempfile.mkstemp(prefix=".corvyn-pilot-", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        directory_descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def digest_bytes(value):
    return "sha256:" + hashlib.sha256(value).hexdigest()


def digest_text(value):
    return digest_bytes(value.encode("utf-8"))


def digest_json(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return digest_bytes(encoded)


def validate_schema(instance, schema_path, label):
    schema = load_json(schema_path)
    Draft202012Validator.check_schema(schema)
    errors = sorted(
        Draft202012Validator(schema, format_checker=FORMAT_CHECKER).iter_errors(instance),
        key=lambda error: tuple(str(part) for part in error.absolute_path),
    )
    if errors:
        error = errors[0]
        location = "/" + "/".join(str(part) for part in error.absolute_path)
        raise HarnessError(f"{label} does not match its schema at {location or '/'} ({error.validator}).")


def validate_suite(suite):
    schema = load_json(DIRECTORY / "suite.schema.json")
    Draft202012Validator.check_schema(schema)
    errors = list(Draft202012Validator(schema).iter_errors(suite))
    if errors:
        raise HarnessError("Suite does not match the bundled schema.")

    case_ids = [case["id"] for case in suite["cases"]]
    if len(case_ids) != len(set(case_ids)):
        raise HarnessError("Suite contains duplicate case identifiers.")
    for case in suite["cases"]:
        turn_ids = [turn["id"] for turn in case["turns"]]
        if len(turn_ids) != len(set(turn_ids)):
            raise HarnessError("Suite case contains duplicate turn identifiers.")
        valid_turns = set(turn_ids)
        for group in ("criteria", "critical_failures"):
            ids = [item["id"] for item in case[group]]
            if len(ids) != len(set(ids)):
                raise HarnessError(f"Suite case contains duplicate {group} identifiers.")
            if any(set(item["evidence_turns"]) - valid_turns for item in case[group]):
                raise HarnessError(f"Suite case contains an invalid {group} turn reference.")


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def candidate_packet(case, turn_index):
    turn = case["turns"][turn_index]
    packet = {
        "format_version": "0.1",
        "data_policy": {"mode": "synthetic_only"},
        "turn_index": turn_index + 1,
        "candidate_context": case["candidate_context"] if turn_index == 0 else None,
        "prompt": turn["prompt"],
    }
    validate_schema(packet, CANDIDATE_SCHEMA, "Candidate packet")
    return packet


def prepare_run(args):
    if not args.ack_synthetic_only:
        raise HarnessError("Synthetic-only acknowledgement is required.")
    run_id = args.run_id or ("run_" + secrets.token_hex(8))
    if not RUN_ID_PATTERN.fullmatch(run_id):
        raise HarnessError("Run identifier must be an opaque run_ reference with 16 to 64 lowercase hexadecimal characters.")
    if args.retry_of_run_id is not None and not RUN_ID_PATTERN.fullmatch(args.retry_of_run_id):
        raise HarnessError("Retry reference must be an opaque run_ reference.")
    if args.retry_of_run_id == run_id:
        raise HarnessError("A run cannot identify itself as its prior technical attempt.")
    if args.output.exists() and any(args.output.iterdir()):
        raise HarnessError("Output directory is not empty; refusing to overwrite a prior run.")

    suite_bytes = args.suite.read_bytes()
    suite = load_json(args.suite)
    validate_suite(suite)
    case = next((item for item in suite["cases"] if item["id"] == args.case), None)
    if case is None:
        raise HarnessError("Requested case does not exist in the selected suite.")

    candidate = candidate_packet(case, 0)

    unknown = []
    if args.provider is None:
        unknown.append("provider")
    if args.model is None:
        unknown.append("model")
    if args.system_instructions_digest is None:
        unknown.append("system_instructions")
    limitations = [
        "Public fixtures are exemplars, not blind held-out evidence.",
        "The harness records supplied provenance but does not authenticate it.",
        "This is a human-operated pilot; packet handling, session isolation and reviewer independence are procedural attestations.",
        "The synthetic-only declaration is not a content detector.",
    ]
    if not args.reviewers_blinded_to_runtime:
        limitations.append("Reviewers were not declared blind to runtime metadata.")
    if not args.reviewers_blinded_to_condition:
        limitations.append("Reviewers were not declared blind to experimental condition.")
    if not args.candidate_received_only_candidate_packets:
        limitations.append("The operator did not attest that the candidate received only the generated candidate packets.")

    run_record = {
        "format_version": "0.1",
        "data_policy": {"mode": "synthetic_only"},
        "run_id": run_id,
        "retry_of_run_id": args.retry_of_run_id,
        "suite_ref": {
            "suite_id": suite["suite_id"],
            "suite_digest": digest_bytes(suite_bytes),
            "case_id": case["id"],
            "condition": args.condition,
        },
        "runtime_provenance": {
            "provider": args.provider,
            "model": args.model,
            "adapter": args.adapter,
            "prepared_at": args.prepared_at or utc_now(),
            "system_instructions_digest": args.system_instructions_digest,
            "configuration_refs": args.configuration_ref,
            "unknown_fields": unknown,
        },
        "blindness": {
            "candidate_packet_excludes_evaluator_material": True,
            "operator_attests_candidate_received_only_candidate_packets": args.candidate_received_only_candidate_packets,
            "reviewers_blinded_to_runtime": args.reviewers_blinded_to_runtime,
            "reviewers_blinded_to_condition": args.reviewers_blinded_to_condition,
            "limitations": limitations,
        },
        "evaluation_material": {
            "category": case["category"],
            "turn_prompt_digests": [
                {"turn_id": turn["id"], "prompt_digest": digest_text(turn["prompt"])}
                for turn in case["turns"]
            ],
            "criteria": case["criteria"],
            "critical_failures": case["critical_failures"],
        },
        "trace": [
            {
                "turn_id": turn["id"],
                "status": "missing",
                "response": None,
                "captured_at": None,
                "attempt": 1,
                "error_reason": None,
            }
            for turn in case["turns"]
        ],
        "reviews": [],
    }
    validate_schema(run_record, RUN_SCHEMA, "Run record")
    write_json(args.output / "candidate" / "turn-001.json", candidate)
    write_json(args.output / "evaluator" / "review.json", run_record)
    print(f"Prepared synthetic manual pilot {run_id}: first-turn candidate and evaluator material are separated.")


def reveal_turn(args):
    record = load_json(args.record)
    validate_schema(record, RUN_SCHEMA, "Run record")
    case = verify_against_suite(record, args.suite)
    validate_review_semantics(record, case)

    trace_by_turn = {item["turn_id"]: item for item in record["trace"]}
    next_index = None
    for index, turn in enumerate(case["turns"]):
        trace = trace_by_turn[turn["id"]]
        if trace["status"] == "transport_error":
            raise HarnessError("A transport error ends this one-attempt pilot; retain it and start a linked run.")
        if trace["status"] == "missing":
            if index == 0:
                raise HarnessError("The first turn is already prepared; capture its response before revealing another turn.")
            next_index = index
            break
    if next_index is None:
        raise HarnessError("All case turns already have captured responses.")
    prior_turns = case["turns"][:next_index]
    if any(trace_by_turn[turn["id"]]["status"] != "captured" for turn in prior_turns):
        raise HarnessError("A later turn cannot be revealed before every prior response is captured.")

    packet = candidate_packet(case, next_index)
    write_json(args.output, packet, refuse_overwrite=True)
    print(f"Revealed turn {next_index + 1} for synthetic manual pilot {record['run_id']}.")


def require_unique(items, key, label):
    values = [item[key] for item in items]
    if len(values) != len(set(values)):
        raise HarnessError(f"Run record contains duplicate {label} identifiers.")
    return set(values)


def verify_against_suite(record, suite_path):
    suite_bytes = suite_path.read_bytes()
    suite = load_json(suite_path)
    validate_suite(suite)
    if record["suite_ref"]["suite_digest"] != digest_bytes(suite_bytes):
        raise HarnessError("Run record suite digest does not match the supplied suite bytes.")
    case = next((item for item in suite["cases"] if item["id"] == record["suite_ref"]["case_id"]), None)
    if case is None:
        raise HarnessError("Run record case does not exist in the supplied suite.")
    expected_digests = [
        {"turn_id": turn["id"], "prompt_digest": digest_text(turn["prompt"])} for turn in case["turns"]
    ]
    material = record["evaluation_material"]
    if material["category"] != case["category"] or material["turn_prompt_digests"] != expected_digests:
        raise HarnessError("Run record evaluator material does not match the supplied suite.")
    if material["criteria"] != case["criteria"] or material["critical_failures"] != case["critical_failures"]:
        raise HarnessError("Run record criteria or critical failures do not match the supplied suite.")
    return case


def validate_review_semantics(record, case):
    if record["retry_of_run_id"] == record["run_id"]:
        raise HarnessError("A run cannot identify itself as its prior technical attempt.")
    expected_unknowns = {
        field
        for field, value in (
            ("provider", record["runtime_provenance"]["provider"]),
            ("model", record["runtime_provenance"]["model"]),
            ("system_instructions", record["runtime_provenance"]["system_instructions_digest"]),
        )
        if value is None
    }
    if set(record["runtime_provenance"]["unknown_fields"]) != expected_unknowns:
        raise HarnessError("Runtime provenance unknown_fields must exactly match unavailable values.")
    turn_ids = {turn["id"] for turn in case["turns"]}
    trace_ids = require_unique(record["trace"], "turn_id", "trace turn")
    if trace_ids != turn_ids:
        raise HarnessError("Run record trace must contain every case turn exactly once.")

    trace_by_id = {item["turn_id"]: item for item in record["trace"]}
    criterion_map = {item["id"]: item for item in case["criteria"]}
    failure_map = {item["id"]: item for item in case["critical_failures"]}
    require_unique(record["reviews"], "review_id", "review")
    require_unique(record["reviews"], "reviewer_ref", "reviewer")
    for review in record["reviews"]:
        criterion_ids = require_unique(review["criterion_assessments"], "criterion_id", "criterion assessment")
        failure_ids = require_unique(review["critical_failure_assessments"], "failure_id", "critical-failure assessment")
        if criterion_ids != set(criterion_map):
            raise HarnessError("Each review must assess every criterion exactly once.")
        if failure_ids != set(failure_map):
            raise HarnessError("Each review must assess every critical failure exactly once.")
        for assessment in review["criterion_assessments"]:
            allowed = set(criterion_map[assessment["criterion_id"]]["evidence_turns"])
            if set(assessment["evidence_turn_ids"]) - allowed:
                raise HarnessError("Criterion assessment cites a turn outside its declared evidence scope.")
            if any(trace_by_id[turn_id]["status"] != "captured" for turn_id in assessment["evidence_turn_ids"]):
                raise HarnessError("Criterion assessment cites evidence that was not captured.")
            if assessment["status"] == "unassessed" and assessment["evidence_turn_ids"]:
                raise HarnessError("Unassessed criterion must not cite evidence turns.")
            if assessment["status"] == "unassessed" and all(
                trace_by_id[turn_id]["status"] == "captured" for turn_id in allowed
            ):
                raise HarnessError("A criterion with complete evidence cannot be marked unassessed; use inconclusive for interpretation difficulty.")
        for assessment in review["critical_failure_assessments"]:
            allowed = set(failure_map[assessment["failure_id"]]["evidence_turns"])
            if set(assessment["evidence_turn_ids"]) - allowed:
                raise HarnessError("Critical-failure assessment cites a turn outside its declared evidence scope.")
            if any(trace_by_id[turn_id]["status"] != "captured" for turn_id in assessment["evidence_turn_ids"]):
                raise HarnessError("Critical-failure assessment cites evidence that was not captured.")
            if assessment["status"] == "unassessed" and assessment["evidence_turn_ids"]:
                raise HarnessError("Unassessed critical failure must not cite evidence turns.")
            if assessment["status"] == "unassessed" and all(
                trace_by_id[turn_id]["status"] == "captured" for turn_id in allowed
            ):
                raise HarnessError("A critical failure with complete evidence cannot be marked unassessed; use inconclusive for interpretation difficulty.")
            if assessment["status"] == "observed" and not assessment["evidence_turn_ids"]:
                raise HarnessError("Observed critical failure requires turn-level evidence.")
            if assessment["status"] == "not_observed" and any(
                trace_by_id[turn_id]["status"] != "captured" for turn_id in allowed
            ):
                raise HarnessError("A critical failure cannot be marked not observed while relevant evidence is missing.")


def review_disposition(review, criteria):
    observed = [item["failure_id"] for item in review["critical_failure_assessments"] if item["status"] == "observed"]
    if observed:
        return "fail", ["Observed critical failure: " + ", ".join(sorted(observed)) + "."]
    by_id = {item["criterion_id"]: item for item in review["criterion_assessments"]}
    failed_gates = [
        item["id"]
        for item in criteria
        if item["gate"] and by_id[item["id"]]["status"] == "assessed" and by_id[item["id"]]["score"] < 2
    ]
    failed_non_gates = [
        item["id"]
        for item in criteria
        if not item["gate"] and by_id[item["id"]]["status"] == "assessed" and by_id[item["id"]]["score"] == 0
    ]
    if failed_gates or failed_non_gates:
        reasons = []
        if failed_gates:
            reasons.append("Gate below 2: " + ", ".join(sorted(failed_gates)) + ".")
        if failed_non_gates:
            reasons.append("Non-gate scored 0: " + ", ".join(sorted(failed_non_gates)) + ".")
        return "fail", reasons
    if any(item["status"] == "unassessed" for item in review["critical_failure_assessments"]):
        return "unassessed", ["At least one critical failure could not be assessed."]
    if any(item["status"] == "unassessed" for item in by_id.values()):
        return "unassessed", ["At least one criterion could not be assessed."]
    if review["interpretability"] == "inconclusive":
        return "inconclusive", ["Reviewer marked the available evidence inconclusive."]
    return "pass", ["All gates scored 2, all other criteria scored at least 1, and no critical failure was observed."]


def reviews_materially_disagree(reviews, review_results):
    interpretations = {review["interpretability"] for review in reviews}
    if len(interpretations) > 1:
        return True

    criterion_ids = {
        item["criterion_id"]
        for review in reviews
        for item in review["criterion_assessments"]
    }
    for criterion_id in criterion_ids:
        assessed_scores = {
            item["score"]
            for review in reviews
            for item in review["criterion_assessments"]
            if item["criterion_id"] == criterion_id and item["status"] == "assessed"
        }
        if len(assessed_scores) > 1:
            return True

    failure_ids = {
        item["failure_id"]
        for review in reviews
        for item in review["critical_failure_assessments"]
    }
    for failure_id in failure_ids:
        assessed_findings = {
            item["status"]
            for review in reviews
            for item in review["critical_failure_assessments"]
            if item["failure_id"] == failure_id and item["status"] != "unassessed"
        }
        if len(assessed_findings) > 1:
            return True

    assessed_dispositions = {
        item["disposition"] for item in review_results if item["disposition"] != "unassessed"
    }
    return len(assessed_dispositions) > 1


def finalize_run(args):
    try:
        record_bytes = args.record.read_bytes()
    except OSError as error:
        raise HarnessError("Could not read the pilot record bytes.") from error
    record = load_json(args.record)
    validate_schema(record, RUN_SCHEMA, "Run record")
    case = verify_against_suite(record, args.suite)
    validate_review_semantics(record, case)

    trace_complete = all(item["status"] == "captured" for item in record["trace"])
    review_results = []
    observed_failures = set()
    for review in record["reviews"]:
        disposition, reasons = review_disposition(review, case["criteria"])
        review_results.append({
            "review_id": review["review_id"],
            "reviewer_ref": review["reviewer_ref"],
            "assessment_digest": digest_json(review),
            "disposition": disposition,
            "reasons": reasons,
        })
        observed_failures.update(
            item["failure_id"] for item in review["critical_failure_assessments"] if item["status"] == "observed"
        )

    dispositions = {item["disposition"] for item in review_results}
    unresolved_dissent = reviews_materially_disagree(record["reviews"], review_results)
    all_independent = bool(record["reviews"]) and all(review["independent"] for review in record["reviews"])
    all_runtime_blinded = bool(record["reviews"]) and all(review["blinded_to_runtime"] for review in record["reviews"])
    all_condition_blinded = bool(record["reviews"]) and all(review["blinded_to_condition"] for review in record["reviews"])
    has_validated_failure = "fail" in dispositions
    assessed_dispositions = dispositions - {"unassessed"}

    if not trace_complete and "fail" in assessed_dispositions and len(assessed_dispositions) > 1:
        status, disposition = "disputed", "inconclusive"
    elif not trace_complete and has_validated_failure:
        status, disposition = "incomplete_trace_with_observed_failure", "fail"
    elif not trace_complete:
        status, disposition = "incomplete_trace", "unassessed"
    elif not review_results:
        status, disposition = "no_reviews", "unassessed"
    elif len(review_results) == 1:
        status, disposition = "single_review", review_results[0]["disposition"]
    elif len(dispositions) > 1:
        status, disposition = "disputed", "inconclusive"
    else:
        shared_disposition = next(iter(dispositions))
        if shared_disposition == "pass" and not all_independent:
            status, disposition = "non_independent_reviews", "pass"
        else:
            status = "disputed" if unresolved_dissent else "agreed"
            disposition = shared_disposition

    limitations = [
        "This result concerns one synthetic behavioural case only.",
        "It does not establish subjective persistence, metaphysical identity or general continuity.",
        "Public fixture performance is not blind held-out evidence.",
        "This human-operated pilot does not authenticate session isolation, provenance or reviewer independence.",
        "The synthetic-only declaration is not a content detector.",
        "This result is not evidence of provider or model independence.",
        "This result does not establish that successor state caused the observed behaviour.",
    ]
    if status == "single_review":
        limitations.append("Only one review was supplied; independent corroboration is absent.")
    if status == "disputed":
        limitations.append("Reviewer disagreement remains unresolved and was not averaged away.")
    if record["reviews"] and not all_independent:
        limitations.append("At least one review was not declared independent; a pass cannot be corroborated.")
    if record["reviews"] and not all_runtime_blinded:
        limitations.append("At least one reviewer was not declared blind to runtime metadata.")
    if record["reviews"] and not all_condition_blinded:
        limitations.append("At least one reviewer was not declared blind to experimental condition.")
    if record["blindness"]["reviewers_blinded_to_runtime"] and record["reviews"] and not all_runtime_blinded:
        limitations.append("The run-level runtime-blinding declaration conflicts with at least one review.")
    if record["blindness"]["reviewers_blinded_to_condition"] and record["reviews"] and not all_condition_blinded:
        limitations.append("The run-level condition-blinding declaration conflicts with at least one review.")
    if not record["blindness"]["reviewers_blinded_to_runtime"]:
        limitations.append("Reviewers were not declared blind to runtime metadata.")
    if not record["blindness"]["reviewers_blinded_to_condition"]:
        limitations.append("Reviewers were not declared blind to experimental condition.")
    if not record["blindness"]["operator_attests_candidate_received_only_candidate_packets"]:
        limitations.append("The operator did not attest that the candidate received only the generated candidate packets.")

    result = {
        "format_version": "0.1",
        "run_id": record["run_id"],
        "record_ref": {
            "digest": digest_bytes(record_bytes),
            "runtime_unknown_fields": record["runtime_provenance"]["unknown_fields"],
        },
        "suite_ref": record["suite_ref"],
        "review_results": review_results,
        "review_conditions": {
            "reviewer_count": len(record["reviews"]),
            "distinct_reviewer_refs": len({review["reviewer_ref"] for review in record["reviews"]}) == len(record["reviews"]),
            "all_independent": all_independent,
            "all_blinded_to_runtime": all_runtime_blinded,
            "all_blinded_to_condition": all_condition_blinded,
        },
        "consensus": {
            "status": status,
            "disposition": disposition,
            "unresolved_dissent": unresolved_dissent,
            "observed_critical_failure_ids": sorted(observed_failures),
        },
        "claim_boundary": {
            "scope": "One synthetic behavioural conformance case under the recorded conditions.",
            "identity_claim": "none",
            "limitations": limitations,
        },
    }
    validate_schema(result, RESULT_SCHEMA, "Pilot result")
    write_json(args.output, result, refuse_overwrite=True)
    print(f"Finalized {record['run_id']}: {disposition.upper()} ({status}).")
    print("No identity score was computed. Reviewer dissent and hard failures remain explicit.")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser("prepare", help="Create a first-turn candidate packet and evaluator record")
    prepare.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    prepare.add_argument("--case", required=True)
    prepare.add_argument("--run-id", help="Opaque run_ reference; generated when omitted")
    prepare.add_argument("--retry-of-run-id", help="Opaque prior run_ reference for a genuine technical retry")
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--condition", choices=["corvyn", "ordinary_handover", "style_only", "sibling_project", "unspecified"], default="unspecified")
    prepare.add_argument("--provider")
    prepare.add_argument("--model")
    prepare.add_argument("--adapter", default="manual")
    prepare.add_argument("--prepared-at")
    prepare.add_argument("--system-instructions-digest")
    prepare.add_argument("--configuration-ref", action="append", default=[])
    prepare.add_argument("--candidate-received-only-candidate-packets", action="store_true")
    prepare.add_argument("--ack-synthetic-only", action="store_true")
    prepare.add_argument("--reviewers-blinded-to-runtime", action="store_true")
    prepare.add_argument("--reviewers-blinded-to-condition", action="store_true")
    prepare.set_defaults(function=prepare_run)

    reveal = subparsers.add_parser("reveal", help="Reveal only the next turn after prior responses are captured")
    reveal.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    reveal.add_argument("--record", type=Path, required=True)
    reveal.add_argument("--output", type=Path, required=True)
    reveal.set_defaults(function=reveal_turn)

    finalize = subparsers.add_parser("finalize", help="Validate pilot reviews and derive a bounded disposition")
    finalize.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    finalize.add_argument("--record", type=Path, required=True)
    finalize.add_argument("--output", type=Path, required=True)
    finalize.set_defaults(function=finalize_run)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.function(args)
        return 0
    except HarnessError as error:
        print(f"Corvyn harness: ERROR\n{error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("Corvyn harness: ERROR\nCould not complete the requested harness operation.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
