#!/usr/bin/env python3
"""Verify one signed, synthetic Corvyn authorization event."""

import argparse
import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

from validate_carry_set import InvalidJSON, is_date_time, pointer, read_json, schema_message


DIRECTORY = Path(__file__).resolve().parent
EVENT_SCHEMA = DIRECTORY / "schemas" / "authorization-event.schema.json"
REGISTRY_SCHEMA = DIRECTORY / "schemas" / "authorization-key-registry.schema.json"
FORMAT_CHECKER = FormatChecker()
FORMAT_CHECKER.checks("date-time")(is_date_time)


@dataclass(frozen=True)
class Issue:
    code: str
    path: str
    message: str


def schema_issues(value, schema_path, label):
    schema = read_json(schema_path)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    return [
        Issue(
            "SCHEMA_" + error.validator.upper(),
            pointer(error.absolute_path),
            f"{label}: {schema_message(error)}",
        )
        for error in validator.iter_errors(value)
    ]


def parse_instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))


def decode_base64url(value, expected_length):
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as error:
        raise ValueError("Invalid base64url value.") from error
    if len(decoded) != expected_length:
        raise ValueError("Unexpected decoded length.")
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise ValueError("Non-canonical base64url value.")
    return decoded


def signed_payload(event):
    payload = {key: value for key, value in event.items() if key != "signature"}
    return rfc8785.dumps(payload)


def verify_event(event, registry):
    issues = schema_issues(event, EVENT_SCHEMA, "Authorization event")
    issues.extend(schema_issues(registry, REGISTRY_SCHEMA, "Key registry"))
    if issues:
        return sorted(set(issues), key=lambda item: (item.path, item.code, item.message))

    keys = {}
    for index, key in enumerate(registry["keys"]):
        if key["key_id"] in keys:
            issues.append(Issue("DUPLICATE_KEY_ID", f"/keys/{index}/key_id", "Key identifier is duplicated."))
        keys[key["key_id"]] = key
    if issues:
        return issues

    signature = event["signature"]
    issuer = event["issuer"]
    if signature["key_id"] != issuer["key_id"]:
        issues.append(Issue("SIGNING_KEY_MISMATCH", "/signature/key_id", "Signature key does not match the issuer key."))

    key = keys.get(issuer["key_id"])
    if key is None:
        issues.append(Issue("UNKNOWN_KEY", "/issuer/key_id", "Issuer key is not present in the trusted registry."))
        return issues
    if key["principal_ref"] != issuer["principal_ref"]:
        issues.append(Issue("PRINCIPAL_KEY_MISMATCH", "/issuer/principal_ref", "Issuer principal does not own the trusted key."))
    if key["status"] != "active":
        issues.append(Issue("REVOKED_KEY", "/issuer/key_id", "Issuer key is revoked."))
    if "authorization_event" not in key["usages"]:
        issues.append(Issue("KEY_USAGE_NOT_ALLOWED", "/issuer/key_id", "Issuer key is not authorized to sign events."))

    issued_at = parse_instant(event["issued_at"])
    not_before = parse_instant(event["not_before"])
    expires_at = parse_instant(event["expires_at"]) if event["expires_at"] is not None else None
    key_not_before = parse_instant(key["not_before"])
    key_expires_at = parse_instant(key["expires_at"]) if key["expires_at"] is not None else None
    if issued_at < key_not_before or (key_expires_at is not None and issued_at >= key_expires_at):
        issues.append(Issue("KEY_NOT_VALID_AT_ISSUE_TIME", "/issued_at", "Issuer key was not valid when the event was issued."))
    if not_before < issued_at:
        issues.append(Issue("RETROACTIVE_EFFECT", "/not_before", "Event cannot become effective before it was issued."))
    if expires_at is not None and expires_at <= not_before:
        issues.append(Issue("INVALID_VALIDITY_WINDOW", "/expires_at", "Expiry must be later than the effective time."))
    if event["event_id"] in event["revokes_event_ids"]:
        issues.append(Issue("SELF_REVOCATION", "/revokes_event_ids", "An event cannot revoke itself."))
    if event["supersedes_event_id"] == event["event_id"]:
        issues.append(Issue("SELF_SUPERSESSION", "/supersedes_event_id", "An event cannot supersede itself."))

    try:
        public_key = Ed25519PublicKey.from_public_bytes(decode_base64url(key["public_key"], 32))
        signature_bytes = decode_base64url(signature["value"], 64)
        public_key.verify(signature_bytes, signed_payload(event))
    except (InvalidSignature, ValueError):
        issues.append(Issue("INVALID_SIGNATURE", "/signature/value", "Signature verification failed."))
    return sorted(set(issues), key=lambda item: (item.path, item.code, item.message))


def format_report(issues):
    if not issues:
        return (
            "Corvyn authorization event verification: PASS\n"
            "Schema: PASS\n"
            "Signature and bounded semantics: PASS\n"
            "This verifies one synthetic event, not a current authorization decision."
        )
    lines = [
        "Corvyn authorization event verification: FAIL",
        f"{len(issues)} issue(s):",
    ]
    lines.extend(f"- [{item.code}] {item.path or '(root)'}: {item.message}" for item in issues)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event", type=Path)
    parser.add_argument("registry", type=Path)
    args = parser.parse_args(argv)
    try:
        event = read_json(args.event)
        registry = read_json(args.registry)
        issues = verify_event(event, registry)
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidJSON, SchemaError, ValueError, RecursionError):
        print("Corvyn authorization event verification: ERROR\nCould not safely process the supplied documents.")
        return 2
    print(format_report(issues))
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
