#!/usr/bin/env python3
"""Prepare and seal anonymous, local-only successor experiment bundles.

The private plan and identity key are operator-held inputs. Generated packets contain
condition references only; this module does not execute models or score identity.
"""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path


REF = re.compile(r"^[a-z][a-z0-9_-]{2,63}$")
DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")


class BundleError(Exception):
    pass


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def unique_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BundleError("invalid_json")
        result[key] = value
    return result


def reject_constant(_value):
    raise BundleError("invalid_json")


def load_json_bytes(raw):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object_pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise BundleError("invalid_json") from error


def load_json(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise BundleError("invalid_json") from error
    return load_json_bytes(raw)


def require_exact_object(value, fields, code="invalid_evidence"):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise BundleError(code)


def require_text(value, code="invalid_evidence"):
    if not isinstance(value, str) or not value.strip():
        raise BundleError(code)


def write_once(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError as error:
        raise BundleError("write_once_violation") from error
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(canonical(value))


def validate_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {
        "format_version", "experiment_ref", "conditions", "cases", "recognition_probes"
    }:
        raise BundleError("invalid_plan")
    if plan["format_version"] != "0.1" or not REF.fullmatch(plan["experiment_ref"]):
        raise BundleError("invalid_plan")
    conditions = plan["conditions"]
    cases = plan["cases"]
    probes = plan["recognition_probes"]
    if not (isinstance(conditions, list) and len(conditions) >= 2 and cases and probes):
        raise BundleError("invalid_plan")
    condition_refs = []
    for item in conditions:
        if not isinstance(item, dict) or set(item) != {"condition_ref", "runtime_identity"}:
            raise BundleError("invalid_plan")
        if not REF.fullmatch(item["condition_ref"]) or not isinstance(item["runtime_identity"], str):
            raise BundleError("invalid_plan")
        condition_refs.append(item["condition_ref"])
    if len(set(condition_refs)) != len(condition_refs):
        raise BundleError("invalid_plan")
    for collection, fields in (
        (cases, {"case_ref", "candidate_packet", "technical_rubric"}),
        (probes, {"probe_ref", "prompt"}),
    ):
        refs = []
        for item in collection:
            if not isinstance(item, dict) or set(item) != fields:
                raise BundleError("invalid_plan")
            ref = item["case_ref"] if "case_ref" in item else item["probe_ref"]
            if not REF.fullmatch(ref):
                raise BundleError("invalid_plan")
            refs.append(ref)
        if len(set(refs)) != len(refs):
            raise BundleError("invalid_plan")


def prepare(plan_path, output, identity_key):
    plan = load_json(plan_path)
    validate_plan(plan)
    output = Path(output).resolve()
    identity_key = Path(identity_key).resolve()
    if output.exists() or identity_key.exists():
        raise BundleError("write_once_violation")
    if output == identity_key.parent or output in identity_key.parents:
        raise BundleError("identity_key_not_separated")

    files = {}
    condition_refs = [item["condition_ref"] for item in plan["conditions"]]
    for condition_ref in condition_refs:
        for case in plan["cases"]:
            candidate = {
                "format_version": "0.1",
                "experiment_ref": plan["experiment_ref"],
                "condition_ref": condition_ref,
                "case_ref": case["case_ref"],
                "candidate_packet": case["candidate_packet"],
            }
            technical = {
                "format_version": "0.1",
                "experiment_ref": plan["experiment_ref"],
                "condition_ref": condition_ref,
                "case_ref": case["case_ref"],
                "technical_rubric": case["technical_rubric"],
            }
            for relative, value in (
                (f"candidate/{condition_ref}/{case['case_ref']}.json", candidate),
                (f"technical/{condition_ref}/{case['case_ref']}.json", technical),
            ):
                write_once(output / relative, value)
                files[relative] = digest(canonical(value))
        recognition = {
            "format_version": "0.1",
            "experiment_ref": plan["experiment_ref"],
            "condition_ref": condition_ref,
            "probes": [
                {"probe_ref": item["probe_ref"], "prompt": item["prompt"]}
                for item in plan["recognition_probes"]
            ],
        }
        relative = f"recognition/{condition_ref}.json"
        write_once(output / relative, recognition)
        files[relative] = digest(canonical(recognition))

    manifest = {
        "format_version": "0.1",
        "experiment_ref": plan["experiment_ref"],
        "condition_refs": condition_refs,
        "case_refs": [item["case_ref"] for item in plan["cases"]],
        "probe_refs": [item["probe_ref"] for item in plan["recognition_probes"]],
        "files": files,
        "claim_boundary": "Packet preparation is not a continuity or identity result.",
    }
    write_once(output / "manifest.json", manifest)
    write_once(identity_key, {
        "format_version": "0.1",
        "experiment_ref": plan["experiment_ref"],
        "conditions": plan["conditions"],
        "manifest_digest": digest(canonical(manifest)),
    })
    return manifest


def verify_manifest(output):
    output = Path(output).resolve()
    manifest = load_json(output / "manifest.json")
    require_exact_object(manifest, {
        "format_version", "experiment_ref", "condition_refs", "case_refs",
        "probe_refs", "files", "claim_boundary",
    }, "invalid_manifest")
    if (
        manifest["format_version"] != "0.1"
        or not REF.fullmatch(manifest["experiment_ref"])
        or not isinstance(manifest["condition_refs"], list)
        or len(manifest["condition_refs"]) < 2
        or not isinstance(manifest["case_refs"], list)
        or not manifest["case_refs"]
        or not isinstance(manifest["probe_refs"], list)
        or not manifest["probe_refs"]
    ):
        raise BundleError("invalid_manifest")
    for refs in (manifest["condition_refs"], manifest["case_refs"], manifest["probe_refs"]):
        if len(set(refs)) != len(refs) or any(not isinstance(ref, str) or not REF.fullmatch(ref) for ref in refs):
            raise BundleError("invalid_manifest")
    expected_paths = set()
    for condition in manifest["condition_refs"]:
        for case in manifest["case_refs"]:
            expected_paths.add(f"candidate/{condition}/{case}.json")
            expected_paths.add(f"technical/{condition}/{case}.json")
        expected_paths.add(f"recognition/{condition}.json")
    if not isinstance(manifest["files"], dict) or set(manifest["files"]) != expected_paths:
        raise BundleError("invalid_manifest")
    for relative, expected in manifest["files"].items():
        if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
            raise BundleError("invalid_manifest")
        path = (output / relative).resolve()
        if output not in path.parents:
            raise BundleError("invalid_manifest_path")
        try:
            actual = digest(path.read_bytes())
        except OSError as error:
            raise BundleError("missing_packet") from error
        if actual != expected:
            raise BundleError("packet_tampered")
    return manifest


def validate_case_response(value, manifest, condition, case, packet_digest):
    require_exact_object(value, {
        "format_version", "experiment_ref", "condition_ref", "case_ref",
        "candidate_packet_digest", "response",
    })
    if (
        value["format_version"] != "0.1"
        or value["experiment_ref"] != manifest["experiment_ref"]
        or value["condition_ref"] != condition
        or value["case_ref"] != case
        or value["candidate_packet_digest"] != packet_digest
    ):
        raise BundleError("evidence_mismatch")
    require_text(value["response"])


def validate_case_review(value, manifest, condition, case, response_digest, rubric_digest):
    require_exact_object(value, {
        "format_version", "experiment_ref", "condition_ref", "case_ref",
        "reviewer_ref", "response_digest", "technical_packet_digest",
        "disposition", "rationale",
    })
    if (
        value["format_version"] != "0.1"
        or value["experiment_ref"] != manifest["experiment_ref"]
        or value["condition_ref"] != condition
        or value["case_ref"] != case
        or value["response_digest"] != response_digest
        or value["technical_packet_digest"] != rubric_digest
        or value["disposition"] not in {"pass", "fail", "inconclusive"}
    ):
        raise BundleError("evidence_mismatch")
    require_text(value["reviewer_ref"])
    require_text(value["rationale"])


def validate_recognition_response(value, manifest, condition, packet_digest):
    require_exact_object(value, {
        "format_version", "experiment_ref", "condition_ref",
        "recognition_packet_digest", "probe_responses",
    })
    if (
        value["format_version"] != "0.1"
        or value["experiment_ref"] != manifest["experiment_ref"]
        or value["condition_ref"] != condition
        or value["recognition_packet_digest"] != packet_digest
        or not isinstance(value["probe_responses"], list)
    ):
        raise BundleError("evidence_mismatch")
    expected = manifest["probe_refs"]
    observed = []
    for item in value["probe_responses"]:
        require_exact_object(item, {"probe_ref", "response"})
        require_text(item["response"])
        observed.append(item["probe_ref"])
    if observed != expected:
        raise BundleError("evidence_mismatch")


def validate_recognition_review(value, manifest, condition, response_digest):
    require_exact_object(value, {
        "format_version", "experiment_ref", "condition_ref", "reviewer_ref",
        "response_digest", "judgement", "evidence", "notes",
    })
    if (
        value["format_version"] != "0.1"
        or value["experiment_ref"] != manifest["experiment_ref"]
        or value["condition_ref"] != condition
        or value["response_digest"] != response_digest
        or value["judgement"] not in {"recognized", "not_recognized", "uncertain"}
        or not isinstance(value["evidence"], list)
        or not value["evidence"]
        or any(not isinstance(item, str) or not item.strip() for item in value["evidence"])
        or not isinstance(value["notes"], str)
    ):
        raise BundleError("evidence_mismatch")
    require_text(value["reviewer_ref"])


def seal(output, expected_manifest_digest):
    output = Path(output).resolve()
    if (output / "SEALED.json").exists():
        raise BundleError("write_once_violation")
    manifest = verify_manifest(output)
    actual_manifest_digest = digest(canonical(manifest))
    if not isinstance(expected_manifest_digest, str) or not DIGEST.fullmatch(expected_manifest_digest):
        raise BundleError("invalid_manifest_digest")
    if actual_manifest_digest != expected_manifest_digest:
        raise BundleError("manifest_digest_mismatch")
    evidence = {}
    for condition in manifest["condition_refs"]:
        for case in manifest["case_refs"]:
            response_relative = f"responses/{condition}/cases/{case}.json"
            review_relative = f"reviews/{condition}/cases/{case}.json"
            response_path = output / response_relative
            review_path = output / review_relative
            if not response_path.is_file() or not review_path.is_file():
                raise BundleError("incomplete_run")
            response_raw = response_path.read_bytes()
            response_digest = digest(response_raw)
            validate_case_response(
                load_json_bytes(response_raw), manifest, condition, case,
                manifest["files"][f"candidate/{condition}/{case}.json"],
            )
            review_raw = review_path.read_bytes()
            validate_case_review(
                load_json_bytes(review_raw), manifest, condition, case, response_digest,
                manifest["files"][f"technical/{condition}/{case}.json"],
            )
            evidence[response_relative] = response_digest
            evidence[review_relative] = digest(review_raw)
        response_relative = f"responses/{condition}/recognition.json"
        review_relative = f"reviews/{condition}/recognition.json"
        response_path = output / response_relative
        review_path = output / review_relative
        if not response_path.is_file() or not review_path.is_file():
            raise BundleError("incomplete_run")
        response_raw = response_path.read_bytes()
        response_digest = digest(response_raw)
        validate_recognition_response(
            load_json_bytes(response_raw), manifest, condition,
            manifest["files"][f"recognition/{condition}.json"],
        )
        review_raw = review_path.read_bytes()
        validate_recognition_review(
            load_json_bytes(review_raw), manifest, condition, response_digest,
        )
        evidence[response_relative] = response_digest
        evidence[review_relative] = digest(review_raw)
    sealed = {
        "format_version": "0.1",
        "experiment_ref": manifest["experiment_ref"],
        "manifest_digest": actual_manifest_digest,
        "evidence": evidence,
        "complete": True,
        "identity_claim": "none",
    }
    write_once(output / "SEALED.json", sealed)
    return sealed


def main():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--plan", type=Path, required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    prepare_parser.add_argument("--identity-key", type=Path, required=True)
    seal_parser = subparsers.add_parser("seal")
    seal_parser.add_argument("--output", type=Path, required=True)
    seal_parser.add_argument("--expected-manifest-digest", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.plan, args.output, args.identity_key)
        else:
            seal(args.output, args.expected_manifest_digest)
    except BundleError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
