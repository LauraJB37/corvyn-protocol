#!/usr/bin/env python3
"""Privileged synthetic maintenance: atomically purge revoked catalogue lineages."""

import argparse
import fcntl
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from jsonschema.exceptions import SchemaError

from decide_authorization import decide
from enforce_exposure import (
    CATALOG_SCHEMA, STORE_SCHEMA, authorized_grants, lineage_order,
    semantic_index, stable_resource_ref,
)
from validate_carry_set import InvalidJSON, read_json
from verify_authorization_event import parse_instant, schema_issues
from verify_authorization_history import checkpoint_digest, digest_value, verify_history


DIRECTORY = Path(__file__).resolve().parent
RESULT_SCHEMA = DIRECTORY / "schemas" / "purge-result.schema.json"
MAX_TOMBSTONES = 1000


def plan_purge(catalog, store, history, registry, *, expected_catalog_digest,
               expected_checkpoint_digest, evaluation_time, max_checkpoint_age_seconds):
    if (schema_issues(catalog, CATALOG_SCHEMA, "Resource catalogue") or
            schema_issues(store, STORE_SCHEMA, "Content store")):
        raise ValueError("Invalid purge input.")
    if digest_value(catalog) != expected_catalog_digest:
        raise ValueError("Catalogue digest mismatch.")
    if verify_history(history, registry, expected_checkpoint_digest):
        raise ValueError("Authorization history is invalid.")
    evaluated_at = parse_instant(evaluation_time)
    checkpoint_time = parse_instant(history["checkpoint"]["generated_at"])
    if checkpoint_time > evaluated_at:
        raise ValueError("Authorization checkpoint is from the future.")
    if (evaluated_at - checkpoint_time).total_seconds() > max_checkpoint_age_seconds:
        raise ValueError("Authorization checkpoint is too old.")
    subject_map, item_map, content_map, semantic_errors = semantic_index(catalog, store)
    if semantic_errors:
        raise ValueError("Catalogue or store semantics are invalid.")
    order = lineage_order(item_map)
    event_map = {event["event_id"]: event for event in history["events"]}
    effective_events = [
        event for event in history["events"]
        if parse_instant(event["not_before"]) <= evaluated_at
    ]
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
    reasons_by_item = {}
    for item_ref in order:
        item = item_map[item_ref]
        binding = {
            "resource_ref": stable_resource_ref(item_ref),
            "content_digest": item["content_digest"],
        }
        revoked_candidates = {
            event_ref for event_ref in revoked
            if binding in event_map[event_ref]["resource_bindings"]
        }
        superseded_candidates = {
            event_ref for event_ref in superseded
            if binding in event_map[event_ref]["resource_bindings"]
        }
        direct = []
        if revoked_candidates:
            direct.append("GRANT_REVOKED")
        elif superseded_candidates:
            direct.append("GRANT_SUPERSEDED")
        if not direct:
            continue

        # A withdrawal is selected directly from the verified signed history.
        # It is suppressed only by a currently authority-qualified alternative
        # that independently permits the complete item under current policy.
        grants, required_policies, _authority_reasons = authorized_grants(item, subject_map, event_map)
        context = item["authorization_context"]
        auth_request = {
            "format_version": "0.1", "data_policy": {"mode": "synthetic_only"},
            "request_id": "req_aaaaaaaaaaaaaaaa", "destination": context["destination"],
            "purpose_ref": context["purpose_ref"], "scope": context["scope"],
            "resources": [{
                "resource_ref": stable_resource_ref(item_ref),
                "content_digest": item["content_digest"],
                "subject_refs": item["subject_refs"], "grant_event_refs": grants,
                "policy_refs": required_policies,
            }],
        }
        decision = decide(
            auth_request, history, registry,
            expected_checkpoint_digest=expected_checkpoint_digest,
            evaluation_time=evaluation_time,
            authenticated_principal_ref=context["destination"]["principal_ref"],
            authenticated_service_ref=context["destination"]["service_ref"],
            max_checkpoint_age_seconds=max_checkpoint_age_seconds,
        )
        if decision["decision"] != "permit":
            reasons_by_item[item_ref] = direct
    for item_ref in order:
        if item_ref in reasons_by_item:
            continue
        if any(parent in reasons_by_item for parent in item_map[item_ref]["parent_item_refs"]):
            reasons_by_item[item_ref] = ["ANCESTOR_REVOKED"]
    # Maintenance is idempotent: receipts and generations describe plaintext
    # removed by this operation, not already-absent catalogue entries.
    return {ref: reasons for ref, reasons in reasons_by_item.items() if ref in content_map}


def build_updated_store(store, catalog, reasons_by_item, deleted_at):
    updated = json.loads(json.dumps(store))
    if not reasons_by_item:
        return updated
    catalogue_items = {item["item_ref"]: item for item in catalog["items"]}
    updated["generation"] += 1
    updated["items"] = [item for item in updated["items"] if item["item_ref"] not in reasons_by_item]
    existing = {item["item_ref"] for item in updated["tombstones"]}
    new_tombstones = []
    for item_ref in sorted(reasons_by_item):
        if item_ref in existing:
            continue
        new_tombstones.append({
            "item_ref": item_ref,
            "content_digest": catalogue_items[item_ref]["content_digest"],
            "deleted_at": deleted_at,
            "reason_codes": reasons_by_item[item_ref],
        })
    # Tombstone metadata is explicitly bounded, but capacity exhaustion must
    # never preserve revoked plaintext. Retain every tombstone from this purge
    # and the newest prior receipts that fit the documented retention window.
    retained_capacity = MAX_TOMBSTONES - len(new_tombstones)
    if retained_capacity < 0:
        raise ValueError("One purge exceeds the bounded tombstone capacity.")
    prior = sorted(
        updated["tombstones"],
        key=lambda item: (parse_instant(item["deleted_at"]), item["item_ref"]),
        reverse=True,
    )[:retained_capacity]
    updated["tombstones"] = sorted(prior + new_tombstones, key=lambda item: item["item_ref"])
    if schema_issues(updated, STORE_SCHEMA, "Updated content store"):
        raise ValueError("Updated store does not match its schema.")
    return updated


def atomic_replace(path, value):
    metadata = os.lstat(path)
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Content store must be a regular file.")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".corvyn-purge-", suffix=".tmp", dir=path.parent)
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


def purge_store_in_place(path, catalog, history, registry, *, expected_catalog_digest,
                         expected_checkpoint_digest, evaluation_time, max_checkpoint_age_seconds):
    lock_path = path.with_name(path.name + ".lock")
    lock_descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(lock_descriptor, "r+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            store_metadata = os.lstat(path)
            if stat.S_ISLNK(store_metadata.st_mode) or not stat.S_ISREG(store_metadata.st_mode):
                raise ValueError("Content store must be a regular file.")
            if hasattr(os, "getuid") and store_metadata.st_uid != os.getuid():
                raise ValueError("Content store must be owned by the current user.")
            lock_metadata = os.fstat(lock.fileno())
            if hasattr(os, "getuid") and lock_metadata.st_uid != os.getuid():
                raise ValueError("Maintenance lock must be owned by the current user.")
            if lock_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError("Maintenance lock must not be group- or world-writable.")
            store = read_json(path)
            reasons = plan_purge(
                catalog, store, history, registry,
                expected_catalog_digest=expected_catalog_digest,
                expected_checkpoint_digest=expected_checkpoint_digest,
                evaluation_time=evaluation_time,
                max_checkpoint_age_seconds=max_checkpoint_age_seconds,
            )
            updated = build_updated_store(store, catalog, reasons, evaluation_time)
            if reasons:
                atomic_replace(path, updated)
            result = {
                "format_version": "0.1", "data_policy": {"mode": "synthetic_only"},
                "catalog_digest": digest_value(catalog),
                "checkpoint_digest": checkpoint_digest(history["checkpoint"]),
                "evaluated_at": evaluation_time,
                "generation_before": store["generation"],
                "generation_after": updated["generation"],
                "purged_items": [
                    {"item_ref": ref, "reason_codes": reasons[ref]}
                    for ref in sorted(reasons)
                ],
            }
            if schema_issues(result, RESULT_SCHEMA, "Purge result"):
                raise ValueError("Purge result does not match its schema.")
            return result
    finally:
        if 'lock' not in locals():
            os.close(lock_descriptor)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("store", type=Path)
    parser.add_argument("history", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--expected-catalog-digest", required=True)
    parser.add_argument("--expected-checkpoint-digest", required=True)
    parser.add_argument("--evaluation-time", required=True)
    parser.add_argument("--max-checkpoint-age-seconds", type=int, required=True)
    parser.add_argument("--confirm-synthetic-in-place-purge", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        if args.max_checkpoint_age_seconds < 0:
            raise ValueError("Checkpoint age cannot be negative.")
        result = purge_store_in_place(
            args.store, read_json(args.catalog), read_json(args.history), read_json(args.registry),
            expected_catalog_digest=args.expected_catalog_digest,
            expected_checkpoint_digest=args.expected_checkpoint_digest,
            evaluation_time=args.evaluation_time,
            max_checkpoint_age_seconds=args.max_checkpoint_age_seconds,
        )
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidJSON, SchemaError, ValueError, RecursionError, KeyError):
        print("Corvyn revocation purge: ERROR\nCould not safely apply the synthetic maintenance operation.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
