#!/usr/bin/env python3
"""Compute a fail-closed synthetic authorization decision from a verified history."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

from jsonschema.exceptions import SchemaError

from validate_carry_set import InvalidJSON, read_json
from verify_authorization_event import parse_instant, schema_issues
from verify_authorization_history import checkpoint_digest, digest_value, verify_history


DIRECTORY = Path(__file__).resolve().parent
REQUEST_SCHEMA = DIRECTORY / "schemas" / "authorization-request.schema.json"
DECISION_SCHEMA = DIRECTORY / "schemas" / "authorization-decision.schema.json"
PRINCIPAL_PATTERN = re.compile(r"^prn_[a-f0-9]{16,64}$")
SERVICE_PATTERN = re.compile(r"^svc_[a-f0-9]{16,64}$")


LIMITATIONS = [
    "This decision concerns synthetic references under the supplied verified checkpoint only.",
    "The enforcement adapter must authenticate destination identity and resolve resource metadata outside untrusted request content.",
    "This engine does not establish legal authority, capacity, real consent, deletion, or permission to use personal data.",
    "Persistent checkpoint distribution, request replay protection and enforcement remain external controls.",
]


def event_matches_resource(event, request, resource):
    return (
        {
            "resource_ref": resource["resource_ref"],
            "content_digest": resource["content_digest"],
        } in event["resource_bindings"]
        and set(event["subject_refs"]).issubset(resource["subject_refs"])
        and event["destination"] == request["destination"]
        and event["purpose_ref"] == request["purpose_ref"]
        and request["scope"] in event["scopes"]
        and set(resource["policy_refs"]).issubset(event["policy_refs"])
    )


def base_decision(request, history, evaluation_time, principal_ref, service_ref):
    checkpoint = history.get("checkpoint") if isinstance(history, dict) else None
    return {
        "format_version": "0.1",
        "data_policy": {"mode": "synthetic_only"},
        "request_ref": digest_value(request),
        "checkpoint_digest": checkpoint_digest(checkpoint) if isinstance(checkpoint, dict) else digest_value(history),
        "evaluated_at": evaluation_time,
        "authenticated_destination": {"principal_ref": principal_ref, "service_ref": service_ref},
        "decision": "deny",
        "reason_codes": ["INVALID_REQUEST"],
        "resource_results": [],
        "limitations": LIMITATIONS,
    }


def decide(request, history, registry, *, expected_checkpoint_digest, evaluation_time,
           authenticated_principal_ref, authenticated_service_ref, max_checkpoint_age_seconds):
    result = base_decision(request, history, evaluation_time, authenticated_principal_ref, authenticated_service_ref)
    request_errors = schema_issues(request, REQUEST_SCHEMA, "Authorization request")
    if request_errors:
        validate_decision(result)
        return result
    resource_refs = [resource["resource_ref"] for resource in request["resources"]]
    if len(resource_refs) != len(set(resource_refs)):
        validate_decision(result)
        return result

    history_errors = verify_history(history, registry, expected_checkpoint_digest)
    if history_errors:
        result["reason_codes"] = ["INVALID_HISTORY"]
        validate_decision(result)
        return result

    evaluated_at = parse_instant(evaluation_time)
    checkpoint_time = parse_instant(history["checkpoint"]["generated_at"])
    if checkpoint_time > evaluated_at:
        result["reason_codes"] = ["CHECKPOINT_FROM_FUTURE"]
        validate_decision(result)
        return result
    if (evaluated_at - checkpoint_time).total_seconds() > max_checkpoint_age_seconds:
        result["reason_codes"] = ["CHECKPOINT_TOO_OLD"]
        validate_decision(result)
        return result

    authenticated = {"principal_ref": authenticated_principal_ref, "service_ref": authenticated_service_ref}
    if request["destination"] != authenticated:
        result["reason_codes"] = ["AUTHENTICATED_DESTINATION_MISMATCH"]
        validate_decision(result)
        return result

    events = history["events"]
    by_id = {event["event_id"]: event for event in events}
    effective_events = [event for event in events if parse_instant(event["not_before"]) <= evaluated_at]
    revoked = {
        target
        for event in effective_events
        if event["event_type"] == "revoke"
        for target in event["revokes_event_ids"]
    }
    superseded = {
        event["supersedes_event_id"]
        for event in effective_events
        if event["supersedes_event_id"] is not None
    }

    resource_results = []
    for resource in request["resources"]:
        codes = set()
        matches = []
        covered_subjects = set()
        for grant_ref in resource["grant_event_refs"]:
            grant = by_id.get(grant_ref)
            if grant is None or grant["event_type"] != "grant":
                codes.add("INVALID_GRANT_REFERENCE")
                continue
            if not event_matches_resource(grant, request, resource):
                codes.add("GRANT_MISMATCH")
                continue
            if grant_ref in revoked:
                codes.add("GRANT_REVOKED")
                continue
            if grant_ref in superseded:
                codes.add("GRANT_SUPERSEDED")
                continue
            if parse_instant(grant["not_before"]) > evaluated_at:
                codes.add("GRANT_NOT_YET_EFFECTIVE")
                continue
            if grant["expires_at"] is not None and evaluated_at >= parse_instant(grant["expires_at"]):
                codes.add("GRANT_EXPIRED")
                continue
            matches.append(grant_ref)
            covered_subjects.update(grant["subject_refs"])

        if set(resource["subject_refs"]).issubset(covered_subjects):
            resource_results.append({
                "resource_ref": resource["resource_ref"],
                "decision": "permit",
                "reason_codes": ["PERMIT"],
                "matched_grant_event_ids": sorted(matches),
            })
        else:
            if matches:
                codes.add("SUBJECT_AUTHORITY_INCOMPLETE")
            if not codes:
                codes.add("NO_ACTIVE_MATCHING_GRANT")
            resource_results.append({
                "resource_ref": resource["resource_ref"],
                "decision": "deny",
                "reason_codes": sorted(codes),
                "matched_grant_event_ids": [],
            })

    result["resource_results"] = resource_results
    denied_codes = sorted({code for item in resource_results if item["decision"] == "deny" for code in item["reason_codes"]})
    if denied_codes:
        result["reason_codes"] = denied_codes
    else:
        result["decision"] = "permit"
        result["reason_codes"] = ["PERMIT"]
    validate_decision(result)
    return result


def validate_decision(result):
    errors = schema_issues(result, DECISION_SCHEMA, "Authorization decision")
    if errors:
        raise ValueError("Generated decision does not match its schema.")


def write_result(path, result):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError as error:
        raise ValueError("Output already exists.") from error
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    directory_descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("history", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--expected-checkpoint-digest", required=True)
    parser.add_argument("--evaluation-time", required=True)
    parser.add_argument("--authenticated-principal-ref", required=True)
    parser.add_argument("--authenticated-service-ref", required=True)
    parser.add_argument("--max-checkpoint-age-seconds", type=int, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if not PRINCIPAL_PATTERN.fullmatch(args.authenticated_principal_ref):
            raise ValueError("Invalid authenticated principal reference.")
        if not SERVICE_PATTERN.fullmatch(args.authenticated_service_ref):
            raise ValueError("Invalid authenticated service reference.")
        if args.max_checkpoint_age_seconds < 0:
            raise ValueError("Checkpoint age cannot be negative.")
        request = read_json(args.request)
        history = read_json(args.history)
        registry = read_json(args.registry)
        result = decide(
            request, history, registry,
            expected_checkpoint_digest=args.expected_checkpoint_digest,
            evaluation_time=args.evaluation_time,
            authenticated_principal_ref=args.authenticated_principal_ref,
            authenticated_service_ref=args.authenticated_service_ref,
            max_checkpoint_age_seconds=args.max_checkpoint_age_seconds,
        )
        if args.output:
            write_result(args.output, result)
        else:
            print(json.dumps(result, indent=2))
        return 0 if result["decision"] == "permit" else 1
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidJSON, SchemaError, ValueError, RecursionError):
        print("Corvyn authorization decision: ERROR\nCould not safely compute the requested decision.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
