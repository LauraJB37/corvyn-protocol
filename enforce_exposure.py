#!/usr/bin/env python3
"""Gate synthetic content before model exposure and plan lineage-wide purges."""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from jsonschema.exceptions import SchemaError

from decide_authorization import decide
from validate_carry_set import InvalidJSON, read_json
from verify_authorization_event import schema_issues
from verify_authorization_history import checkpoint_digest, digest_value, verify_history


DIRECTORY = Path(__file__).resolve().parent
CATALOG_SCHEMA = DIRECTORY / "schemas" / "resource-catalog.schema.json"
REQUEST_SCHEMA = DIRECTORY / "schemas" / "exposure-request.schema.json"
STORE_SCHEMA = DIRECTORY / "schemas" / "content-store.schema.json"
RESULT_SCHEMA = DIRECTORY / "schemas" / "exposure-result.schema.json"
PRINCIPAL_PATTERN = re.compile(r"^prn_[a-f0-9]{16,64}$")
SERVICE_PATTERN = re.compile(r"^svc_[a-f0-9]{16,64}$")

PROTECTED_DEFAULTS = {
    "adult": ("self", None),
    "minor": ("guardian", "pol_minor_protective_review"),
    "incapacitated": ("deputy", "pol_incapacitated_protective_review"),
    "deceased": ("executor", "pol_deceased_protective_review"),
}

LIMITATIONS = [
    "This reference gateway accepts synthetic content only.",
    "Imported content is emitted only as untrusted data and never as instructions or action authority.",
    "A purge plan stops protocol use but cannot erase provider backups, external recipients or learned model effects.",
    "Legal authority, identity proofing and capacity determinations must be supplied by an independently reviewed application.",
]


def content_digest(content):
    return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()


def stable_resource_ref(item_ref):
    return "res_" + hashlib.sha256(item_ref.encode("ascii")).hexdigest()[:16]


def base_result(request, catalog, history, evaluation_time):
    checkpoint = history.get("checkpoint") if isinstance(history, dict) else None
    return {
        "format_version": "0.1",
        "data_policy": {"mode": "synthetic_only"},
        "request_ref": digest_value(request),
        "catalog_digest": digest_value(catalog),
        "checkpoint_digest": checkpoint_digest(checkpoint) if isinstance(checkpoint, dict) else digest_value(history),
        "evaluated_at": evaluation_time,
        "decision": "deny",
        "reason_codes": ["INVALID_INPUT"],
        "item_results": [],
        "exposure_items": [],
        "purge_refs": [],
        "limitations": LIMITATIONS,
    }


def semantic_index(catalog, store):
    subject_map = {}
    item_map = {}
    content_map = {}
    issues = []
    for subject in catalog.get("subjects", []):
        ref = subject.get("subject_ref")
        if ref in subject_map:
            issues.append("DUPLICATE_SUBJECT")
        subject_map[ref] = subject
    for item in catalog.get("items", []):
        ref = item.get("item_ref")
        if ref in item_map:
            issues.append("DUPLICATE_ITEM")
        item_map[ref] = item
    for stored in store.get("items", []):
        ref = stored.get("item_ref")
        if ref in content_map:
            issues.append("DUPLICATE_CONTENT")
        content_map[ref] = stored.get("content")
    for item in item_map.values():
        if any(subject not in subject_map for subject in item["subject_refs"]):
            issues.append("UNKNOWN_SUBJECT")
        if item["item_ref"] in item["parent_item_refs"]:
            issues.append("SELF_LINEAGE")
        if any(parent not in item_map for parent in item["parent_item_refs"]):
            issues.append("UNKNOWN_PARENT")
    return subject_map, item_map, content_map, sorted(set(issues))


def lineage_order(item_map):
    order = []
    visiting = set()
    visited = set()

    def visit(ref):
        if ref in visiting:
            raise ValueError("Resource lineage contains a cycle.")
        if ref in visited:
            return
        visiting.add(ref)
        for parent in item_map[ref]["parent_item_refs"]:
            visit(parent)
        visiting.remove(ref)
        visited.add(ref)
        order.append(ref)

    for item_ref in sorted(item_map):
        visit(item_ref)
    return order


def authorized_grants(item, subject_map, event_map):
    required_policies = set(item["policy_refs"])
    allowed_by_subject = {}
    reasons = set()
    for subject_ref in item["subject_refs"]:
        subject = subject_map[subject_ref]
        status = subject["protection_status"]
        if status == "uncertain_capacity":
            reasons.add("CAPACITY_REVIEW_REQUIRED")
            allowed_by_subject[subject_ref] = set()
            continue
        required_role, mandatory_policy = PROTECTED_DEFAULTS[status]
        if mandatory_policy:
            required_policies.add(mandatory_policy)
        required_policies.update(subject["required_policy_refs"])
        allowed_by_subject[subject_ref] = {
            authority["principal_ref"]
            for authority in subject["authorities"]
            if authority["role"] == required_role
        }
        if not allowed_by_subject[subject_ref]:
            reasons.add("SUBJECT_AUTHORITY_MISSING")

    accepted = []
    for grant_ref in item["grant_event_refs"]:
        event = event_map.get(grant_ref)
        if event is None or event.get("event_type") != "grant":
            continue
        issuer = event["issuer"]["principal_ref"]
        if all(issuer in allowed_by_subject.get(subject_ref, set()) for subject_ref in event["subject_refs"]):
            accepted.append(grant_ref)
    if not accepted:
        reasons.add("SUBJECT_AUTHORITY_INVALID")
    return accepted, sorted(required_policies), reasons


def enforce(request, catalog, store, history, registry, *, expected_catalog_digest,
            expected_checkpoint_digest, evaluation_time, authenticated_principal_ref,
            authenticated_service_ref, max_checkpoint_age_seconds, replayed=False):
    result = base_result(request, catalog, history, evaluation_time)
    if (schema_issues(request, REQUEST_SCHEMA, "Exposure request") or
            schema_issues(catalog, CATALOG_SCHEMA, "Resource catalogue") or
            schema_issues(store, STORE_SCHEMA, "Content store")):
        validate_result(result)
        return result
    if digest_value(catalog) != expected_catalog_digest:
        result["reason_codes"] = ["CATALOG_DIGEST_MISMATCH"]
        validate_result(result)
        return result
    if replayed:
        result["reason_codes"] = ["REQUEST_REPLAYED"]
        validate_result(result)
        return result
    history_errors = verify_history(history, registry, expected_checkpoint_digest)
    if history_errors:
        result["reason_codes"] = ["INVALID_HISTORY"]
        validate_result(result)
        return result
    authenticated = {"principal_ref": authenticated_principal_ref, "service_ref": authenticated_service_ref}
    if request["destination"] != authenticated:
        result["reason_codes"] = ["AUTHENTICATED_DESTINATION_MISMATCH"]
        validate_result(result)
        return result

    subject_map, item_map, content_map, semantic_errors = semantic_index(catalog, store)
    if semantic_errors:
        result["reason_codes"] = semantic_errors
        validate_result(result)
        return result
    try:
        order = lineage_order(item_map)
    except ValueError:
        result["reason_codes"] = ["LINEAGE_CYCLE"]
        validate_result(result)
        return result
    if any(ref not in item_map for ref in request["item_refs"]):
        result["reason_codes"] = ["UNKNOWN_ITEM"]
        validate_result(result)
        return result

    event_map = {event["event_id"]: event for event in history["events"]}
    evaluations = {}
    directly_denied = set()
    for item_ref in order:
        item = item_map[item_ref]
        reasons = set()
        matched = []
        content = content_map.get(item_ref)
        if content is None:
            reasons.add("CONTENT_MISSING")
        elif content_digest(content) != item["content_digest"]:
            reasons.add("CONTENT_DIGEST_MISMATCH")

        grants, required_policies, authority_reasons = authorized_grants(item, subject_map, event_map)
        reasons.update(authority_reasons)
        if grants and not authority_reasons:
            auth_request = {
                "format_version": "0.1",
                "data_policy": {"mode": "synthetic_only"},
                "request_id": request["request_id"],
                "destination": request["destination"],
                "purpose_ref": request["purpose_ref"],
                "scope": request["scope"],
                "resources": [{
                    "resource_ref": stable_resource_ref(item_ref),
                    "subject_refs": item["subject_refs"],
                    "grant_event_refs": grants,
                    "policy_refs": required_policies,
                }],
            }
            auth_result = decide(
                auth_request, history, registry,
                expected_checkpoint_digest=expected_checkpoint_digest,
                evaluation_time=evaluation_time,
                authenticated_principal_ref=authenticated_principal_ref,
                authenticated_service_ref=authenticated_service_ref,
                max_checkpoint_age_seconds=max_checkpoint_age_seconds,
            )
            if auth_result["decision"] == "permit":
                matched = auth_result["resource_results"][0]["matched_grant_event_ids"]
            else:
                reasons.update(auth_result["reason_codes"])

        if any(evaluations[parent]["decision"] == "deny" for parent in item["parent_item_refs"]):
            reasons.add("ANCESTOR_NOT_AUTHORIZED")
        decision = "deny" if reasons else "permit"
        evaluations[item_ref] = {
            "item_ref": item_ref,
            "decision": decision,
            "reason_codes": sorted(reasons) if reasons else ["PERMIT"],
            "matched_grant_event_ids": sorted(matched),
        }
        if decision == "deny":
            directly_denied.add(item_ref)

    purge = set(directly_denied)
    for item_ref in order:
        if any(parent in purge for parent in item_map[item_ref]["parent_item_refs"]):
            purge.add(item_ref)
    result["purge_refs"] = sorted(purge)
    result["item_results"] = [evaluations[ref] for ref in request["item_refs"]]
    denied = [item for item in result["item_results"] if item["decision"] == "deny"]
    if denied:
        result["reason_codes"] = sorted({code for item in denied for code in item["reason_codes"]})
    else:
        result["decision"] = "permit"
        result["reason_codes"] = ["PERMIT"]
        result["exposure_items"] = [{
            "item_ref": ref,
            "media_type": item_map[ref]["media_type"],
            "content_role": "untrusted_data",
            "action_authority": False,
            "content": content_map[ref],
        } for ref in request["item_refs"]]
    validate_result(result)
    return result


def apply_purge(store, catalog, result, deleted_at):
    purge = set(result["purge_refs"])
    catalog_items = {item["item_ref"]: item for item in catalog["items"]}
    reasons = {item["item_ref"]: item["reason_codes"] for item in result["item_results"]}
    updated = json.loads(json.dumps(store))
    updated["items"] = [item for item in updated["items"] if item["item_ref"] not in purge]
    tombstone_refs = {item["item_ref"] for item in updated["tombstones"]}
    for item_ref in sorted(purge):
        if item_ref not in tombstone_refs:
            updated["tombstones"].append({
                "item_ref": item_ref,
                "content_digest": catalog_items[item_ref]["content_digest"],
                "deleted_at": deleted_at,
                "reason_codes": reasons.get(item_ref, ["ANCESTOR_NOT_AUTHORIZED"]),
            })
    if schema_issues(updated, STORE_SCHEMA, "Purged content store"):
        raise ValueError("Purged store does not match its schema.")
    return updated


def claim_nonce(directory, nonce, request_ref):
    directory.mkdir(parents=True, exist_ok=True)
    claim = directory / (hashlib.sha256(nonce.encode("ascii")).hexdigest() + ".claim")
    try:
        descriptor = os.open(claim, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(request_ref + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return True


def validate_result(result):
    if schema_issues(result, RESULT_SCHEMA, "Exposure result"):
        raise ValueError("Generated exposure result does not match its schema.")


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as error:
        raise ValueError("Output already exists.") from error
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("store", type=Path)
    parser.add_argument("history", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--expected-catalog-digest", required=True)
    parser.add_argument("--expected-checkpoint-digest", required=True)
    parser.add_argument("--evaluation-time", required=True)
    parser.add_argument("--authenticated-principal-ref", required=True)
    parser.add_argument("--authenticated-service-ref", required=True)
    parser.add_argument("--max-checkpoint-age-seconds", type=int, required=True)
    parser.add_argument("--replay-store", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--purged-store-output", type=Path)
    args = parser.parse_args(argv)
    try:
        if not PRINCIPAL_PATTERN.fullmatch(args.authenticated_principal_ref):
            raise ValueError("Invalid authenticated principal reference.")
        if not SERVICE_PATTERN.fullmatch(args.authenticated_service_ref):
            raise ValueError("Invalid authenticated service reference.")
        if args.max_checkpoint_age_seconds < 0:
            raise ValueError("Checkpoint age cannot be negative.")
        request = read_json(args.request)
        catalog = read_json(args.catalog)
        store = read_json(args.store)
        history = read_json(args.history)
        registry = read_json(args.registry)
        result = enforce(
            request, catalog, store, history, registry,
            expected_catalog_digest=args.expected_catalog_digest,
            expected_checkpoint_digest=args.expected_checkpoint_digest,
            evaluation_time=args.evaluation_time,
            authenticated_principal_ref=args.authenticated_principal_ref,
            authenticated_service_ref=args.authenticated_service_ref,
            max_checkpoint_age_seconds=args.max_checkpoint_age_seconds,
            replayed=False,
        )
        if result["decision"] == "permit" and not claim_nonce(args.replay_store, request["nonce"], result["request_ref"]):
            result = enforce(
                request, catalog, store, history, registry,
                expected_catalog_digest=args.expected_catalog_digest,
                expected_checkpoint_digest=args.expected_checkpoint_digest,
                evaluation_time=args.evaluation_time,
                authenticated_principal_ref=args.authenticated_principal_ref,
                authenticated_service_ref=args.authenticated_service_ref,
                max_checkpoint_age_seconds=args.max_checkpoint_age_seconds,
                replayed=True,
            )
        if args.purged_store_output:
            write_new(args.purged_store_output, apply_purge(store, catalog, result, args.evaluation_time))
        if args.output:
            write_new(args.output, result)
        else:
            print(json.dumps(result, indent=2))
        return 0 if result["decision"] == "permit" else 1
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidJSON, SchemaError, ValueError, RecursionError, KeyError):
        print("Corvyn exposure gateway: ERROR\nCould not safely process the requested exposure.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
