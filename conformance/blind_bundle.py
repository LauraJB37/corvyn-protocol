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


class BundleError(Exception):
    pass


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BundleError("invalid_json") from error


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
    for relative, expected in manifest.get("files", {}).items():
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


def seal(output):
    output = Path(output).resolve()
    if (output / "SEALED.json").exists():
        raise BundleError("write_once_violation")
    manifest = verify_manifest(output)
    required = []
    for condition in manifest["condition_refs"]:
        for case in manifest["case_refs"]:
            required.extend([
                f"responses/{condition}/cases/{case}.json",
                f"reviews/{condition}/cases/{case}.json",
            ])
        required.append(f"responses/{condition}/recognition.json")
        required.append(f"reviews/{condition}/recognition.json")
    missing = [relative for relative in required if not (output / relative).is_file()]
    if missing:
        raise BundleError("incomplete_run")
    evidence = {relative: digest((output / relative).read_bytes()) for relative in required}
    sealed = {
        "format_version": "0.1",
        "experiment_ref": manifest["experiment_ref"],
        "manifest_digest": digest(canonical(manifest)),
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
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.plan, args.output, args.identity_key)
        else:
            seal(args.output)
    except BundleError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
