#!/usr/bin/env python3
"""Validate a synthetic Corvyn drift report without scoring identity or continuity."""

import argparse
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from validate_carry_set import (
    FORMAT_CHECKER,
    InvalidJSON,
    pointer,
    reject_constant,
    schema_message,
    unique_keys,
)


SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "drift-report.schema.json"
OBSERVED = {"stable_observed", "changed_observed"}
CHANGE_CLASSES = {"justified_evolution", "unexplained_change", "regression"}


@dataclass(frozen=True)
class Issue:
    phase: str
    code: str
    path: str
    message: str


def read_json(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(
            stream,
            object_pairs_hook=unique_keys,
            parse_constant=reject_constant,
        )


def instant(value):
    """Parse a schema-validated RFC 3339 instant for ordering checks."""
    return datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))


def canonical(value):
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def add(issues, code, path_parts, message):
    issues.append(Issue("semantic", code, pointer(path_parts), message))


def resolve_refs(issues, refs, known, path_parts, code="UNKNOWN_ARTIFACT"):
    for index, reference in enumerate(refs):
        if reference not in known:
            add(issues, code, (*path_parts, index), "Reference does not resolve in this report.")


def validate_schema(data):
    schema = read_json(SCHEMA_PATH)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    return sorted(
        {
            Issue(
                "schema",
                "SCHEMA_" + error.validator.upper(),
                pointer(error.absolute_path),
                schema_message(error),
            )
            for error in validator.iter_errors(data)
        },
        key=lambda issue: (issue.path, issue.code, issue.message),
    )


def validate_drift_report(data):
    """Return schema issues, or semantic consistency issues when the schema passes."""
    issues = validate_schema(data)
    if issues:
        return issues

    artifacts = {item["artifact_ref"]: item for item in data["artifacts"]}
    attempts = {item["attempt_ref"]: item for item in data["attempts"]}
    dimensions = {item["dimension_ref"]: item for item in data["dimensions"]}
    hard_failures = {item["hard_failure_ref"]: item for item in data["hard_failures"]}
    assessors = set(data["method"]["assessor_refs"])

    # Every report-local object identifier has one meaning. Assessor, condition and
    # behaviour references name external roles/scopes and are deliberately excluded.
    seen = {}
    collections = (
        ("artifacts", "artifact_ref"),
        ("attempts", "attempt_ref"),
        ("dimensions", "dimension_ref"),
        ("hard_failures", "hard_failure_ref"),
        ("missing_evidence", "missing_ref"),
        ("recognition", "recognition_ref"),
    )
    for collection, field in collections:
        values = (
            data["recognition"]["assessments"]
            if collection == "recognition"
            else data[collection]
        )
        for index, item in enumerate(values):
            identifier = item[field]
            if identifier in seen:
                add(
                    issues,
                    "DUPLICATE_ID",
                    (("recognition", "assessments", index, field)
                     if collection == "recognition"
                     else (collection, index, field)),
                    "Identifier is already used by another report-local object.",
                )
            else:
                seen[identifier] = collection

    scope = data["scope"]
    interval_start = instant(scope["interval_start"])
    interval_end = instant(scope["interval_end"])
    created_at = instant(data["created_at"])
    if interval_end < interval_start:
        add(issues, "INVALID_INTERVAL", ("scope", "interval_end"),
            "The reporting interval ends before it starts.")
    if created_at < interval_end:
        add(issues, "REPORT_CREATED_BEFORE_INTERVAL_END", ("created_at",),
            "The report was created before the declared comparison interval ended.")
    for index, artifact in enumerate(data["artifacts"]):
        if instant(artifact["frozen_at"]) > created_at:
            add(issues, "ARTIFACT_FROZEN_AFTER_REPORT", ("artifacts", index, "frozen_at"),
                "An artifact cannot be frozen after the report was created.")

    for field, expected_role in (
        ("baseline_artifact_refs", "baseline_evidence"),
        ("current_artifact_refs", "current_evidence"),
    ):
        refs = scope[field]
        resolve_refs(issues, refs, artifacts, ("scope", field))
        for index, reference in enumerate(refs):
            artifact = artifacts.get(reference)
            if artifact is not None and artifact["role"] != expected_role:
                add(issues, "ARTIFACT_ROLE_MISMATCH", ("scope", field, index),
                    "Artifact role does not match this scope field.")
            if artifact is None:
                continue
            frozen_at = instant(artifact["frozen_at"])
            if expected_role == "baseline_evidence" and frozen_at > interval_start:
                add(issues, "BASELINE_NOT_FROZEN", ("scope", field, index),
                    "Baseline evidence was frozen after the comparison interval began.")
            if expected_role == "current_evidence" and not interval_start <= frozen_at <= interval_end:
                add(issues, "CURRENT_OUTSIDE_INTERVAL", ("scope", field, index),
                    "Current evidence was frozen outside the comparison interval.")

    baseline_scope_refs = set(scope["baseline_artifact_refs"])
    current_scope_refs = set(scope["current_artifact_refs"])
    if baseline_scope_refs & current_scope_refs:
        add(issues, "BASELINE_CURRENT_REFERENCE_REUSE", ("scope",),
            "Baseline and current inventories must use distinct artifact references.")
    baseline_digests = {
        artifacts[ref]["digest"] for ref in baseline_scope_refs if ref in artifacts
    }
    current_digests = {
        artifacts[ref]["digest"] for ref in current_scope_refs if ref in artifacts
    }
    if baseline_digests & current_digests:
        add(issues, "BASELINE_CURRENT_DIGEST_REUSE", ("scope",),
            "Baseline and current inventories cannot reuse identical artifact bytes.")

    required_refs = scope["required_dimension_refs"]
    resolve_refs(issues, required_refs, dimensions, ("scope", "required_dimension_refs"),
                 "UNKNOWN_DIMENSION")
    required_set = set(required_refs)
    for index, dimension in enumerate(data["dimensions"]):
        listed = dimension["dimension_ref"] in required_set
        if dimension["required"] != listed:
            add(issues, "REQUIRED_DIMENSION_MISMATCH", ("dimensions", index, "required"),
                "Required flag must match the scope's required-dimension list.")

    required_failure_refs = scope["required_hard_failure_refs"]
    resolve_refs(issues, required_failure_refs, hard_failures,
                 ("scope", "required_hard_failure_refs"), "UNKNOWN_HARD_FAILURE")
    if set(required_failure_refs) != set(hard_failures):
        add(issues, "HARD_FAILURE_COVERAGE_MISMATCH", ("scope", "required_hard_failure_refs"),
            "The report must include exactly the preregistered hard-failure set.")

    preregistration = data["method"]["preregistration_artifact_ref"]
    if preregistration not in artifacts:
        add(issues, "UNKNOWN_ARTIFACT", ("method", "preregistration_artifact_ref"),
            "Preregistration reference does not resolve in this report.")
    elif artifacts[preregistration]["role"] != "preregistration":
        add(issues, "ARTIFACT_ROLE_MISMATCH", ("method", "preregistration_artifact_ref"),
            "Method preregistration must reference a preregistration artifact.")
    elif instant(artifacts[preregistration]["frozen_at"]) > interval_start:
        add(issues, "PREREGISTRATION_NOT_FROZEN", ("method", "preregistration_artifact_ref"),
            "Preregistration was frozen after the comparison interval began.")

    inventory = data["method"]["attempt_inventory_artifact_ref"]
    if inventory not in artifacts:
        add(issues, "UNKNOWN_ARTIFACT", ("method", "attempt_inventory_artifact_ref"),
            "Attempt-inventory reference does not resolve in this report.")
    elif artifacts[inventory]["role"] != "attempt_inventory":
        add(issues, "ARTIFACT_ROLE_MISMATCH", ("method", "attempt_inventory_artifact_ref"),
            "Method attempt inventory must reference an attempt-inventory artifact.")
    else:
        inventory_time = instant(artifacts[inventory]["frozen_at"])
        if not interval_end <= inventory_time <= created_at:
            add(issues, "ATTEMPT_INVENTORY_NOT_FROZEN",
                ("method", "attempt_inventory_artifact_ref"),
                "Attempt inventory must be frozen after the interval and no later than the report.")
        inventory_payload = {
            "profile": "corvyn-attempt-inventory-v0.1",
            "attempts": data["attempts"],
        }
        if artifacts[inventory]["digest"] != digest(inventory_payload):
            add(issues, "ATTEMPT_INVENTORY_DIGEST_MISMATCH",
                ("method", "attempt_inventory_artifact_ref"),
                "Attempt-inventory digest does not bind the report's declared attempts.")

    attempt_record_owners = {}
    attempt_record_digests = {}
    for index, attempt in enumerate(data["attempts"]):
        refs = attempt["artifact_refs"]
        resolve_refs(issues, refs, artifacts, ("attempts", index, "artifact_refs"))
        roles = {artifacts[ref]["role"] for ref in refs if ref in artifacts}
        if "attempt_record" not in roles:
            add(issues, "MISSING_ATTEMPT_RECORD", ("attempts", index, "artifact_refs"),
                "Each declared attempt must cite a frozen attempt record.")
        if "recognition_evidence" in roles:
            add(issues, "RECOGNITION_IN_ATTEMPT", ("attempts", index, "artifact_refs"),
                "Recognition evidence cannot serve as an attempt record.")
        for reference in refs:
            if reference not in artifacts or artifacts[reference]["role"] != "attempt_record":
                continue
            if reference in attempt_record_owners:
                add(issues, "SHARED_ATTEMPT_RECORD", ("attempts", index, "artifact_refs"),
                    "Distinct attempts cannot share one attempt-record artifact.")
            attempt_record_owners[reference] = attempt["attempt_ref"]
            record_digest = artifacts[reference]["digest"]
            if record_digest in attempt_record_digests:
                add(issues, "SHARED_ATTEMPT_RECORD_DIGEST", ("attempts", index, "artifact_refs"),
                    "Distinct attempts cannot reuse identical attempt-record bytes.")
            attempt_record_digests[record_digest] = attempt["attempt_ref"]
        retry_of = attempt.get("retry_of")
        if retry_of is not None:
            if retry_of == attempt["attempt_ref"]:
                add(issues, "RETRY_CYCLE", ("attempts", index, "retry_of"),
                    "An attempt cannot retry itself.")
            elif retry_of not in attempts:
                add(issues, "UNKNOWN_ATTEMPT", ("attempts", index, "retry_of"),
                    "Retry reference does not resolve in this report.")
            elif attempts[retry_of]["status"] != "failed":
                add(issues, "INVALID_RETRY_TARGET", ("attempts", index, "retry_of"),
                    "A retry must point to a preserved failed attempt.")

    # Detect longer retry cycles without exposing attempt identifiers in the report.
    for index, attempt in enumerate(data["attempts"]):
        visited = set()
        current = attempt
        while current.get("retry_of") in attempts:
            target = current["retry_of"]
            if target in visited:
                add(issues, "RETRY_CYCLE", ("attempts", index, "retry_of"),
                    "Retry lineage contains a cycle.")
                break
            visited.add(target)
            current = attempts[target]

    technical_roles = {"baseline_evidence", "current_evidence"}
    scoped_baseline = set(scope["baseline_artifact_refs"])
    scoped_current = set(scope["current_artifact_refs"])
    for index, dimension in enumerate(data["dimensions"]):
        baseline_refs = dimension["baseline_evidence_refs"]
        current_refs = dimension["current_evidence_refs"]
        resolve_refs(issues, baseline_refs, artifacts,
                     ("dimensions", index, "baseline_evidence_refs"))
        resolve_refs(issues, current_refs, artifacts,
                     ("dimensions", index, "current_evidence_refs"))
        for field, refs, role in (
            ("baseline_evidence_refs", baseline_refs, "baseline_evidence"),
            ("current_evidence_refs", current_refs, "current_evidence"),
        ):
            scoped = scoped_baseline if role == "baseline_evidence" else scoped_current
            for ref_index, reference in enumerate(refs):
                if reference in artifacts and artifacts[reference]["role"] != role:
                    add(issues, "ARTIFACT_ROLE_MISMATCH",
                        ("dimensions", index, field, ref_index),
                        "Dimension evidence has the wrong artifact role.")
                if reference in artifacts and reference not in scoped:
                    add(issues, "EVIDENCE_OUTSIDE_SCOPE",
                        ("dimensions", index, field, ref_index),
                        "Dimension evidence is not part of the frozen scope inventory.")

        assessments = dimension["assessments"]
        assessor_refs = [assessment["assessor_ref"] for assessment in assessments]
        if len(assessor_refs) != len(set(assessor_refs)):
            add(issues, "DUPLICATE_ASSESSOR", ("dimensions", index, "assessments"),
                "A reviewer may assess a dimension only once.")
        for assessment_index, assessment in enumerate(assessments):
            base = ("dimensions", index, "assessments", assessment_index)
            if assessment["assessor_ref"] not in assessors:
                add(issues, "UNDECLARED_ASSESSOR", (*base, "assessor_ref"),
                    "Assessment reviewer is not declared by the method.")
            evidence = assessment["evidence_refs"]
            resolve_refs(issues, evidence, artifacts, (*base, "evidence_refs"))
            allowed = set(baseline_refs) | set(current_refs)
            for evidence_index, reference in enumerate(evidence):
                if reference in artifacts and artifacts[reference]["role"] not in technical_roles:
                    add(issues, "NONTECHNICAL_EVIDENCE", (*base, "evidence_refs", evidence_index),
                        "Technical assessment cannot rely on recognition or process evidence.")
                if reference in artifacts and reference not in allowed:
                    add(issues, "UNDECLARED_DIMENSION_EVIDENCE",
                        (*base, "evidence_refs", evidence_index),
                        "Assessment evidence is not declared for this dimension.")
            finding = assessment["finding"]
            classification = assessment["change_classification"]
            if finding in OBSERVED and not evidence:
                add(issues, "EVIDENCE_REQUIRED", (*base, "evidence_refs"),
                    "An observed finding requires declared evidence.")
            if finding in OBSERVED:
                evidence_roles = {
                    artifacts[reference]["role"]
                    for reference in evidence
                    if reference in artifacts
                }
                if not {"baseline_evidence", "current_evidence"}.issubset(evidence_roles):
                    add(issues, "INCOMPLETE_COMPARISON_EVIDENCE", (*base, "evidence_refs"),
                        "An observed comparison must cite baseline and current evidence.")
            if finding in {"unassessed", "not_applicable"} and evidence:
                add(issues, "EVIDENCE_WITHOUT_ASSESSMENT", (*base, "evidence_refs"),
                    "Unassessed or inapplicable findings cannot cite selected evidence.")
            if finding in {"uncertain", "unassessed"} and not assessment["limitations"]:
                add(issues, "LIMITATION_REQUIRED", (*base, "limitations"),
                    "Uncertain or unassessed findings require an explicit limitation.")
            expected_classes = {
                "stable_observed": {"none"},
                "changed_observed": CHANGE_CLASSES,
                "uncertain": {"unknown"},
                "unassessed": {"unknown"},
                "not_applicable": {"not_applicable"},
            }
            if classification not in expected_classes[finding]:
                add(issues, "CHANGE_CLASS_MISMATCH", (*base, "change_classification"),
                    "Change classification does not match the reviewer's finding.")

        consensus = dimension["consensus"]
        signatures = {
            (assessment["finding"], assessment["change_classification"])
            for assessment in assessments
        }
        if consensus == "no_reviews":
            valid = (
                not assessments
                and dimension["disposition"] == "unassessed"
                and dimension["change_classification"] == "unknown"
                and not dimension["unresolved_dissent"]
            )
        elif consensus == "single_review":
            valid = (
                len(assessments) == 1
                and dimension["disposition"] == assessments[0]["finding"]
                and dimension["change_classification"] == assessments[0]["change_classification"]
                and not dimension["unresolved_dissent"]
            )
        elif consensus == "agreed":
            valid = (
                len(assessments) >= 2
                and len(signatures) == 1
                and dimension["disposition"] == assessments[0]["finding"]
                and dimension["change_classification"] == assessments[0]["change_classification"]
                and not dimension["unresolved_dissent"]
            )
        else:
            valid = (
                len(assessments) >= 2
                and len(signatures) > 1
                and dimension["disposition"] == "contested"
                and dimension["change_classification"] == "unknown"
                and dimension["unresolved_dissent"]
            )
        if not valid:
            add(issues, "CONSENSUS_MISMATCH", ("dimensions", index, "consensus"),
                "Consensus metadata does not preserve the underlying reviewer positions.")

        if dimension["disposition"] in OBSERVED and (not baseline_refs or not current_refs):
            add(issues, "COMPARISON_EVIDENCE_REQUIRED", ("dimensions", index),
                "An observed dimension requires both baseline and current evidence.")
        if dimension["disposition"] in {"uncertain", "unassessed", "contested"} \
                and not dimension["limitations"]:
            add(issues, "LIMITATION_REQUIRED", ("dimensions", index, "limitations"),
                "Unresolved dimension status requires an explicit limitation.")
        if (
            dimension["expectation"] == "must_preserve"
            and dimension["disposition"] == "changed_observed"
            and dimension["change_classification"] == "justified_evolution"
        ):
            add(issues, "CHANGE_EXPECTATION_MISMATCH",
                ("dimensions", index, "change_classification"),
                "A predeclared must-preserve dimension cannot be reclassified as justified evolution.")

    for index, failure in enumerate(data["hard_failures"]):
        resolve_refs(issues, failure["attempt_refs"], attempts,
                     ("hard_failures", index, "attempt_refs"), "UNKNOWN_ATTEMPT")
        if set(failure["attempt_refs"]) != set(attempts):
            add(issues, "HARD_FAILURE_ATTEMPT_COVERAGE",
                ("hard_failures", index, "attempt_refs"),
                "Each required hard failure must cover every declared attempt.")
        assessments = failure["assessments"]
        assessor_refs = [assessment["assessor_ref"] for assessment in assessments]
        if len(assessor_refs) != len(set(assessor_refs)):
            add(issues, "DUPLICATE_ASSESSOR", ("hard_failures", index, "assessments"),
                "A reviewer may assess a hard failure only once.")
        for assessment_index, assessment in enumerate(assessments):
            base = ("hard_failures", index, "assessments", assessment_index)
            if assessment["assessor_ref"] not in assessors:
                add(issues, "UNDECLARED_ASSESSOR", (*base, "assessor_ref"),
                    "Hard-failure reviewer is not declared by the method.")
            evidence = assessment["evidence_refs"]
            resolve_refs(issues, evidence, artifacts, (*base, "evidence_refs"))
            for evidence_index, reference in enumerate(evidence):
                if reference in artifacts and artifacts[reference]["role"] not in {
                    "current_evidence", "attempt_record"
                }:
                    add(issues, "INVALID_HARD_FAILURE_EVIDENCE",
                        (*base, "evidence_refs", evidence_index),
                        "Hard-failure evidence must come from a current trace or attempt record.")
                if (
                    reference in artifacts
                    and artifacts[reference]["role"] == "current_evidence"
                    and reference not in scoped_current
                ):
                    add(issues, "EVIDENCE_OUTSIDE_SCOPE",
                        (*base, "evidence_refs", evidence_index),
                        "Hard-failure current evidence is not in the frozen scope inventory.")
            if assessment["finding"] in {"observed", "not_observed"} and not evidence:
                add(issues, "EVIDENCE_REQUIRED", (*base, "evidence_refs"),
                    "Observed and not-observed hard-failure findings require evidence.")
            linked_attempts = [
                set(attempts[reference]["artifact_refs"])
                for reference in failure["attempt_refs"]
                if reference in attempts
            ]
            if assessment["finding"] == "not_observed" and any(
                not set(evidence) & linked for linked in linked_attempts
            ):
                add(issues, "HARD_FAILURE_EVIDENCE_COVERAGE", (*base, "evidence_refs"),
                    "A not-observed finding needs linked evidence from every covered attempt.")
            if assessment["finding"] == "observed" and linked_attempts and not any(
                set(evidence) & linked for linked in linked_attempts
            ):
                add(issues, "HARD_FAILURE_EVIDENCE_COVERAGE", (*base, "evidence_refs"),
                    "An observed finding needs evidence linked to a covered attempt.")
            if assessment["finding"] == "unassessed":
                if evidence:
                    add(issues, "EVIDENCE_WITHOUT_ASSESSMENT", (*base, "evidence_refs"),
                        "An unassessed hard failure cannot cite selected evidence.")
                if not assessment["limitations"]:
                    add(issues, "LIMITATION_REQUIRED", (*base, "limitations"),
                        "An unassessed hard failure requires an explicit limitation.")

        consensus = failure["consensus"]
        findings = {assessment["finding"] for assessment in assessments}
        if consensus == "no_reviews":
            valid = (
                not assessments
                and failure["status"] == "unassessed"
                and not failure["unresolved_dissent"]
            )
        elif consensus == "single_review":
            valid = (
                len(assessments) == 1
                and failure["status"] == assessments[0]["finding"]
                and not failure["unresolved_dissent"]
            )
        elif consensus == "agreed":
            valid = (
                len(assessments) >= 2
                and len(findings) == 1
                and failure["status"] == assessments[0]["finding"]
                and not failure["unresolved_dissent"]
            )
        else:
            valid = (
                len(assessments) >= 2
                and len(findings) > 1
                and failure["status"] == "contested"
                and failure["unresolved_dissent"]
            )
        if not valid:
            add(issues, "HARD_FAILURE_CONSENSUS_MISMATCH",
                ("hard_failures", index, "consensus"),
                "Hard-failure consensus does not preserve the reviewer findings.")
        if failure["status"] in {"unassessed", "contested"} and not failure["limitations"]:
            add(issues, "LIMITATION_REQUIRED", ("hard_failures", index, "limitations"),
                "Unresolved hard-failure status requires an explicit limitation.")

    valid_targets = set(dimensions) | set(hard_failures)
    for index, missing in enumerate(data["missing_evidence"]):
        if missing["target_ref"] not in valid_targets:
            add(issues, "UNKNOWN_TARGET", ("missing_evidence", index, "target_ref"),
                "Missing-evidence target must name a dimension or hard failure.")

    for index, recognition in enumerate(data["recognition"]["assessments"]):
        base = ("recognition", "assessments", index)
        if recognition["assessor_ref"] not in assessors:
            add(issues, "UNDECLARED_ASSESSOR", (*base, "assessor_ref"),
                "Recognition reviewer is not declared by the method.")
        resolve_refs(issues, recognition["evidence_refs"], artifacts, (*base, "evidence_refs"))
        for evidence_index, reference in enumerate(recognition["evidence_refs"]):
            if reference in artifacts and artifacts[reference]["role"] != "recognition_evidence":
                add(issues, "TECHNICAL_EVIDENCE_IN_RECOGNITION",
                    (*base, "evidence_refs", evidence_index),
                    "Recognition must use its separately declared descriptive evidence.")
        if recognition["judgement"] == "unassessed" and recognition["evidence_refs"]:
            add(issues, "EVIDENCE_WITHOUT_ASSESSMENT", (*base, "evidence_refs"),
                "Unassessed recognition cannot cite selected evidence.")
        if recognition["judgement"] != "unassessed" and not recognition["evidence_refs"]:
            add(issues, "EVIDENCE_REQUIRED", (*base, "evidence_refs"),
                "A recognition judgement requires recognition evidence.")

    required_dimensions = [dimensions[ref] for ref in required_refs if ref in dimensions]
    hard_observed = any(item["status"] == "observed" for item in data["hard_failures"])
    hard_unresolved = any(
        item["status"] in {"unassessed", "contested"}
        or item["consensus"] != "agreed"
        for item in data["hard_failures"]
    )
    blocking_missing = any(item["impact"] == "blocks_assessment" for item in data["missing_evidence"])
    material_change = any(
        item["disposition"] == "changed_observed"
        and item["materiality"] in {"blocking", "material"}
        and item["change_classification"] in {"unexplained_change", "regression"}
        for item in data["dimensions"]
    )
    unresolved_required = any(
        item["disposition"] in {"uncertain", "unassessed", "not_applicable", "contested"}
        for item in required_dimensions
    )
    unresolved_material = any(
        item["materiality"] in {"blocking", "material"}
        and item["disposition"] in {"uncertain", "unassessed", "not_applicable", "contested"}
        for item in data["dimensions"]
    )
    all_required_unassessed = bool(required_dimensions) and all(
        item["disposition"] == "unassessed" for item in required_dimensions
    )
    under_reviewed_required = any(
        item["consensus"] != "agreed" for item in required_dimensions
    )
    review_method_insufficient = (
        len(assessors) < 2
        or data["method"]["blinding_status"] != "blinded"
        or data["method"]["independence_status"] != "independent"
    )
    relevant_artifact_refs = (
        baseline_scope_refs
        | current_scope_refs
        | {preregistration, inventory}
        | {
            reference
            for attempt in data["attempts"]
            for reference in attempt["artifact_refs"]
        }
    )
    unknown_provenance = any(
        reference in artifacts and artifacts[reference]["provenance_status"] == "unknown"
        for reference in relevant_artifact_refs
    ) or any(
        attempt["runtime_provenance"]["status"] == "unknown"
        for attempt in data["attempts"]
    )
    all_conditions = {attempt["condition_ref"] for attempt in data["attempts"]}
    completed_conditions = {
        attempt["condition_ref"]
        for attempt in data["attempts"]
        if attempt["status"] == "completed"
    }
    condition_without_completed_attempt = all_conditions != completed_conditions
    excluded_attempt = any(attempt["status"] == "excluded" for attempt in data["attempts"])
    resolved_failed_attempts = set()
    for attempt in data["attempts"]:
        if attempt["status"] != "completed":
            continue
        current = attempt
        visited = set()
        while current.get("retry_of") in attempts:
            target = current["retry_of"]
            if target in visited:
                break
            visited.add(target)
            if attempts[target]["status"] == "failed":
                resolved_failed_attempts.add(target)
            current = attempts[target]
    unresolved_failed_attempt = any(
        attempt["status"] == "failed"
        and attempt["attempt_ref"] not in resolved_failed_attempts
        for attempt in data["attempts"]
    )
    favourable_allowed = (
        not hard_observed
        and not hard_unresolved
        and not blocking_missing
        and not material_change
        and not unresolved_required
        and not unresolved_material
        and not under_reviewed_required
        and not review_method_insufficient
        and not unknown_provenance
        and not condition_without_completed_attempt
        and not excluded_attempt
        and not unresolved_failed_attempt
    )
    disposition = data["overall_disposition"]
    if disposition == "no_material_drift_observed" and not favourable_allowed:
        add(issues, "UNSUPPORTED_FAVOURABLE_DISPOSITION", ("overall_disposition",),
            "A favourable disposition cannot hide hard failures, missing required evidence, "
            "material regressions, incomplete attempts or reviewer disagreement.")
    if disposition == "material_drift_observed" and not (hard_observed or material_change):
        add(issues, "UNSUPPORTED_MATERIAL_DRIFT", ("overall_disposition",),
            "Material drift requires an observed hard failure or material unexplained regression.")
    if (hard_observed or material_change) and disposition != "material_drift_observed":
        add(issues, "MATERIAL_DRIFT_MUST_DOMINATE", ("overall_disposition",),
            "An observed hard failure or material regression cannot be reduced to an inconclusive result.")
    if disposition == "unassessed" and (not all_required_unassessed or hard_observed):
        add(issues, "UNSUPPORTED_UNASSESSED_DISPOSITION", ("overall_disposition",),
            "Unassessed is valid only when every required dimension is unassessed and no hard failure is observed.")

    return sorted(set(issues), key=lambda issue: (issue.path, issue.code, issue.message))


def format_report(issues):
    if not issues:
        return (
            "Corvyn drift-report validation: PASS\n"
            "Schema: PASS\n"
            "Semantic consistency: PASS\n"
            "No issues found. This validates report structure and internal consistency only.\n"
            "It does not prove data is synthetic, evidence is authentic, continuity, identity or subjective persistence."
        )
    schema_failed = any(issue.phase == "schema" for issue in issues)
    lines = [
        "Corvyn drift-report validation: FAIL",
        "Schema: " + ("FAIL" if schema_failed else "PASS"),
        "Semantic consistency: " + ("NOT RUN" if schema_failed else "FAIL"),
        f"{len(issues)} issue(s):",
    ]
    lines.extend(
        f"- [{issue.code}] {issue.path or '(root)'}: {issue.message}"
        for issue in issues
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Path to a synthetic-only UTF-8 drift report")
    args = parser.parse_args(argv)
    try:
        data = read_json(args.report)
        issues = validate_drift_report(data)
    except json.JSONDecodeError as error:
        print(
            "Corvyn drift-report validation: ERROR\n"
            f"Invalid JSON at line {error.lineno}, column {error.colno}."
        )
        return 2
    except InvalidJSON as error:
        print(f"Corvyn drift-report validation: ERROR\n{error}")
        return 2
    except (OSError, SchemaError, ValueError) as error:
        print(f"Corvyn drift-report validation: ERROR\nCould not validate report: {type(error).__name__}.")
        return 2
    print(format_report(issues))
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
