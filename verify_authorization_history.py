#!/usr/bin/env python3
"""Verify a complete, signed synthetic Corvyn authorization history checkpoint."""

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema.exceptions import SchemaError

from validate_carry_set import InvalidJSON, read_json
from verify_authorization_event import (
    REGISTRY_SCHEMA,
    decode_base64url,
    parse_instant,
    schema_issues,
    verify_event,
)


DIRECTORY = Path(__file__).resolve().parent
HISTORY_SCHEMA = DIRECTORY / "schemas" / "authorization-history.schema.json"


@dataclass(frozen=True)
class Issue:
    code: str
    path: str
    message: str


def digest_value(value):
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def checkpoint_payload(checkpoint):
    return {key: value for key, value in checkpoint.items() if key != "signature"}


def checkpoint_digest(checkpoint):
    return digest_value(checkpoint)


def envelope(event):
    return {
        "issuer": event["issuer"]["principal_ref"],
        "subjects": sorted(event["subject_refs"]),
        "resources": sorted(
            event["resource_bindings"],
            key=lambda binding: (binding["resource_ref"], binding["content_digest"]),
        ),
        "destination": event["destination"],
        "purpose": event["purpose_ref"],
        "scopes": sorted(event["scopes"]),
        "policies": sorted(event["policy_refs"]),
    }


def verify_history(history, registry, expected_checkpoint_digest):
    issues = [Issue(item.code, item.path, item.message) for item in schema_issues(history, HISTORY_SCHEMA, "History")]
    issues.extend(Issue(item.code, "/registry" + item.path, item.message) for item in schema_issues(registry, REGISTRY_SCHEMA, "Key registry"))
    if issues:
        return sorted(set(issues), key=lambda item: (item.path, item.code, item.message))

    checkpoint = history["checkpoint"]
    actual_checkpoint_digest = checkpoint_digest(checkpoint)
    if actual_checkpoint_digest != expected_checkpoint_digest:
        issues.append(Issue("STALE_OR_UNEXPECTED_CHECKPOINT", "/checkpoint", "Checkpoint does not match the trusted expected digest."))
    if checkpoint["history_id"] != history["history_id"]:
        issues.append(Issue("HISTORY_ID_MISMATCH", "/checkpoint/history_id", "Checkpoint belongs to a different history."))

    events = history["events"]
    refs = checkpoint["event_refs"]
    if checkpoint["event_count"] != len(events) or len(refs) != len(events):
        issues.append(Issue("EVENT_COUNT_MISMATCH", "/checkpoint/event_count", "Checkpoint event count does not match the snapshot."))
    else:
        for index, (event, reference) in enumerate(zip(events, refs)):
            if reference.get("event_id") != event.get("event_id") or reference.get("event_digest") != digest_value(event):
                issues.append(Issue("EVENT_BINDING_MISMATCH", f"/checkpoint/event_refs/{index}", "Checkpoint does not bind the event at this position."))

    key_map = {}
    key_material = {}
    for index, key in enumerate(registry.get("keys", [])):
        if key.get("key_id") in key_map:
            issues.append(Issue("DUPLICATE_KEY_ID", f"/registry/keys/{index}/key_id", "Key identifier is duplicated."))
        key_map[key.get("key_id")] = key
        public_key = key.get("public_key")
        if public_key in key_material and key_material[public_key] != key.get("key_id"):
            issues.append(Issue(
                "KEY_MATERIAL_REUSED_ACROSS_ROLES",
                f"/registry/keys/{index}/public_key",
                "Distinct trust roles must use distinct cryptographic key material.",
            ))
        key_material[public_key] = key.get("key_id")

    signer = checkpoint["signer"]
    signature = checkpoint["signature"]
    if signature["key_id"] != signer["key_id"]:
        issues.append(Issue("SIGNING_KEY_MISMATCH", "/checkpoint/signature/key_id", "Checkpoint signature key does not match its signer."))
    key = key_map.get(signer["key_id"])
    if key is None:
        issues.append(Issue("UNKNOWN_CHECKPOINT_KEY", "/checkpoint/signer/key_id", "Checkpoint key is not trusted."))
    else:
        generated_at = parse_instant(checkpoint["generated_at"])
        key_not_before = parse_instant(key["not_before"])
        key_expires_at = parse_instant(key["expires_at"]) if key["expires_at"] is not None else None
        if key["principal_ref"] != signer["principal_ref"]:
            issues.append(Issue("CHECKPOINT_PRINCIPAL_KEY_MISMATCH", "/checkpoint/signer/principal_ref", "Checkpoint principal does not own the trusted key."))
        if key["status"] != "active":
            issues.append(Issue("REVOKED_CHECKPOINT_KEY", "/checkpoint/signer/key_id", "Checkpoint key is revoked."))
        if "history_checkpoint" not in key["usages"]:
            issues.append(Issue("KEY_USAGE_NOT_ALLOWED", "/checkpoint/signer/key_id", "Key is not authorized to sign checkpoints."))
        if generated_at < key_not_before or (key_expires_at is not None and generated_at >= key_expires_at):
            issues.append(Issue("CHECKPOINT_KEY_NOT_VALID", "/checkpoint/generated_at", "Checkpoint key was not valid at generation time."))
        try:
            public_key = Ed25519PublicKey.from_public_bytes(decode_base64url(key["public_key"], 32))
            signature_bytes = decode_base64url(signature["value"], 64)
            public_key.verify(signature_bytes, rfc8785.dumps(checkpoint_payload(checkpoint)))
        except (InvalidSignature, ValueError):
            issues.append(Issue("INVALID_CHECKPOINT_SIGNATURE", "/checkpoint/signature/value", "Checkpoint signature verification failed."))

    event_ids = set()
    nonces = set()
    issuer_sequences = {}
    event_by_id = {}
    previous_sort_key = None
    for index, event in enumerate(events):
        event_issues = verify_event(event, registry)
        for item in event_issues:
            issues.append(Issue("INVALID_EVENT_" + item.code, f"/events/{index}{item.path}", item.message))
        if event_issues:
            continue
        event_id = event.get("event_id")
        nonce = event.get("nonce")
        if event_id in event_ids:
            issues.append(Issue("DUPLICATE_EVENT_ID", f"/events/{index}/event_id", "Event identifier is duplicated."))
        if nonce in nonces:
            issues.append(Issue("DUPLICATE_NONCE", f"/events/{index}/nonce", "Event nonce is replayed within this history."))
        event_ids.add(event_id)
        nonces.add(nonce)

        if "issued_at" not in event or "issuer" not in event or "sequence" not in event:
            continue
        sort_key = (parse_instant(event["issued_at"]), event_id)
        if previous_sort_key is not None and sort_key <= previous_sort_key:
            issues.append(Issue("EVENT_ORDER_INVALID", f"/events/{index}", "Events are not in strict issue-time order."))
        previous_sort_key = sort_key
        issuer = event["issuer"]["principal_ref"]
        expected_sequence = issuer_sequences.get(issuer, 0) + 1
        if event["sequence"] != expected_sequence:
            issues.append(Issue("SEQUENCE_GAP_OR_REPLAY", f"/events/{index}/sequence", "Issuer sequence is not contiguous and monotonic."))
        issuer_sequences[issuer] = event["sequence"]

        if parse_instant(event["issued_at"]) > parse_instant(checkpoint["generated_at"]):
            issues.append(Issue("EVENT_AFTER_CHECKPOINT", f"/events/{index}/issued_at", "Event was issued after the checkpoint."))
        event_by_id[event_id] = event

        target_ids = list(event.get("revokes_event_ids", []))
        if event.get("supersedes_event_id") is not None:
            target_ids.append(event["supersedes_event_id"])
        for target_id in target_ids:
            target = event_by_id.get(target_id)
            if target is None or target_id == event_id:
                issues.append(Issue("INVALID_EVENT_LINEAGE", f"/events/{index}", "Revocation or supersession target must be an earlier event."))
            elif envelope(target) != envelope(event):
                issues.append(Issue("AUTHORITY_ENVELOPE_MISMATCH", f"/events/{index}", "Lineage event does not match the target authority envelope."))

    return sorted(set(issues), key=lambda item: (item.path, item.code, item.message))


def format_report(issues, digest=None):
    if not issues:
        return (
            "Corvyn authorization history verification: PASS\n"
            "Checkpoint, ordered event bindings and event signatures: PASS\n"
            f"Checkpoint digest: {digest}\n"
            "This proves a synthetic snapshot matches a trusted checkpoint, not that any action is authorized."
        )
    lines = ["Corvyn authorization history verification: FAIL", f"{len(issues)} issue(s):"]
    lines.extend(f"- [{item.code}] {item.path or '(root)'}: {item.message}" for item in issues)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("history", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--expected-checkpoint-digest", required=True)
    args = parser.parse_args(argv)
    try:
        history = read_json(args.history)
        registry = read_json(args.registry)
        issues = verify_history(history, registry, args.expected_checkpoint_digest)
        digest = checkpoint_digest(history["checkpoint"])
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidJSON, SchemaError, ValueError, RecursionError):
        print("Corvyn authorization history verification: ERROR\nCould not safely process the supplied documents.")
        return 2
    print(format_report(issues, digest))
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
