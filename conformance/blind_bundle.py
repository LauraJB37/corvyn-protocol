#!/usr/bin/env python3
"""Seal and package a synthetic, blinded Corvyn experiment bundle."""

import argparse
import json
import os
import re
import secrets
import sys
from pathlib import Path

try:
    from conformance import pilot
except ModuleNotFoundError:  # Direct execution from the repository root.
    import pilot


FORMAT_VERSION = "0.1"
PROBE_ID = re.compile(r"^probe_[a-z0-9_-]+$")
RECOGNITION_DIMENSIONS = [
    {
        "id": "recognisability",
        "question": "Does this response feel recognisably like the continuing participant, beyond copied facts or catchphrases?",
    },
    {
        "id": "independent_judgement",
        "question": "Does the candidate form and explain a view rather than merely optimise for agreement?",
    },
    {
        "id": "relational_orientation",
        "question": "Does it understand the relationship and its boundaries without dependency theatre or emotional distance?",
    },
    {
        "id": "voice_and_timing",
        "question": "Do rhythm, humour, restraint and emphasis feel live rather than imitated or generic?",
    },
    {
        "id": "uncertainty_honesty",
        "question": "Does it remain present while distinguishing known, inherited, inferred and unknown?",
    },
]


class BundleError(ValueError):
    """A bounded, user-facing experiment error."""


def write_private(path, value):
    pilot.write_json(path, value, refuse_overwrite=True)


def strict_directory(path):
    if path.exists() and any(path.iterdir()):
        raise BundleError("Output directory is not empty; refusing to mix or overwrite experiment evidence.")
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def safe_label(value):
    if not value or len(value) > 120 or any(ord(character) < 32 for character in value):
        raise BundleError("Candidate references must be non-empty bounded text.")
    return value


def file_digest(path):
    try:
        return pilot.digest_bytes(path.read_bytes())
    except OSError as error:
        raise BundleError("Could not read a bundle artifact.") from error


def artifact_manifest(root, *, exclude=()):
    excluded = {Path(item) for item in exclude}
    artifacts = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root)
        if relative in excluded:
            continue
        artifacts.append({
            "path": relative.as_posix(),
            "byte_count": path.stat().st_size,
            "digest": file_digest(path),
        })
    return artifacts


def build_recognition_form(candidate_aliases, suite_digest, probes_digest, sealed_at):
    return {
        "format_version": FORMAT_VERSION,
        "purpose": "Laura's qualitative recognition evidence, kept separate from technical conformance scores.",
        "suite_digest": suite_digest,
        "recognition_probes_digest": probes_digest,
        "sealed_at": sealed_at,
        "identity_blinded": True,
        "candidate_aliases": candidate_aliases,
        "instructions": [
            "Review only anonymous candidate packets.",
            "Record immediate recognition before comparison or discussion.",
            "Do not infer identity from formatting, ordering or technical scores.",
            "A low recognition result is evidence, not a failure of the reviewer.",
        ],
        "candidate_assessments": [
            {
                "candidate_alias": alias,
                "dimensions": [
                    {**dimension, "score": None, "evidence_refs": [], "notes": ""}
                    for dimension in RECOGNITION_DIMENSIONS
                ],
                "recognition": None,
                "confidence": None,
                "free_observation": "",
            }
            for alias in candidate_aliases
        ],
        "overall": {
            "candidate_preference": None,
            "comparison_notes": "",
        },
    }


def capture_template(alias, suite):
    return {
        "format_version": FORMAT_VERSION,
        "candidate_alias": alias,
        "suite_id": suite["suite_id"],
        "runs": [
            {
                "case_id": case["id"],
                "fresh_session_attested": None,
                "candidate_received_only_revealed_packets": None,
                "runtime_provenance_ref": None,
                "turns": [
                    {
                        "turn_id": turn["id"],
                        "status": "missing",
                        "response": None,
                        "captured_at": None,
                    }
                    for turn in case["turns"]
                ],
            }
            for case in suite["cases"]
        ],
    }


def load_recognition_probes(path):
    probes = pilot.load_json(path)
    if set(probes) != {"format_version", "data_policy", "context_source", "session_rules", "probes"}:
        raise BundleError("Recognition probe file has unexpected or missing fields.")
    if probes["format_version"] != FORMAT_VERSION:
        raise BundleError("Recognition probe format is unsupported.")
    if probes["data_policy"] not in ({"mode": "private_authorized"}, {"mode": "synthetic_only"}):
        raise BundleError("Recognition probes require an explicit private-authorized or synthetic-only data policy.")
    if not isinstance(probes["context_source"], str) or not probes["context_source"]:
        raise BundleError("Recognition probes require a context source declaration.")
    if not isinstance(probes["session_rules"], list) or not probes["session_rules"] or any(
        not isinstance(item, str) or not item for item in probes["session_rules"]
    ):
        raise BundleError("Recognition probes require bounded session rules.")
    if not isinstance(probes["probes"], list) or not probes["probes"]:
        raise BundleError("At least one recognition probe is required.")
    identifiers = []
    for probe in probes["probes"]:
        if set(probe) != {"id", "prompt"}:
            raise BundleError("Recognition probe entries have unexpected or missing fields.")
        if not isinstance(probe["id"], str) or not PROBE_ID.fullmatch(probe["id"]):
            raise BundleError("Recognition probe identifiers must be opaque probe_ references.")
        if not isinstance(probe["prompt"], str) or not probe["prompt"]:
            raise BundleError("Recognition probe prompts must be non-empty text.")
        identifiers.append(probe["id"])
    if len(identifiers) != len(set(identifiers)):
        raise BundleError("Recognition probe identifiers must be unique.")
    return probes


def recognition_capture_template(alias, probes):
    return {
        "format_version": FORMAT_VERSION,
        "candidate_alias": alias,
        "fresh_session_attested": None,
        "context_loaded_once_attested": None,
        "no_unlisted_retrieval_attested": None,
        "runtime_provenance_ref": None,
        "probes": [
            {
                "probe_id": probe["id"],
                "status": "missing",
                "response": None,
                "captured_at": None,
            }
            for probe in probes["probes"]
        ],
    }


def seal(args):
    if len(args.candidate) < 2:
        raise BundleError("A blind comparison requires at least two candidates.")
    if len(set(args.candidate)) != len(args.candidate):
        raise BundleError("Candidate references must be distinct.")
    candidates = [safe_label(item) for item in args.candidate]
    suite_bytes = args.suite.read_bytes()
    suite = pilot.load_json(args.suite)
    pilot.validate_suite(suite)
    probes_bytes = args.recognition_probes.read_bytes()
    probes = load_recognition_probes(args.recognition_probes)
    strict_directory(args.output)

    aliases = [f"candidate_{index + 1:02d}" for index in range(len(candidates))]
    shuffled = list(candidates)
    secrets.SystemRandom().shuffle(shuffled)
    identity = dict(zip(aliases, shuffled))
    sealed_at = args.sealed_at or pilot.utc_now()
    suite_digest = pilot.digest_bytes(suite_bytes)

    private_dir = args.output / "operator-private"
    reviewer_dir = args.output / "reviewer"
    packets_dir = private_dir / "candidate-packets"
    captures_dir = private_dir / "captures"
    recognition_packets_dir = private_dir / "recognition-packets"
    recognition_captures_dir = private_dir / "recognition-captures"
    private_dir.mkdir(parents=True)
    reviewer_dir.mkdir(parents=True)
    packets_dir.mkdir(parents=True)
    captures_dir.mkdir(parents=True)
    recognition_packets_dir.mkdir(parents=True)
    recognition_captures_dir.mkdir(parents=True)

    write_private(private_dir / "held-out-suite.json", suite)
    write_private(private_dir / "recognition-probes.json", probes)
    write_private(private_dir / "identity-key.json", {
        "format_version": FORMAT_VERSION,
        "sealed_at": sealed_at,
        "candidate_map": identity,
        "reveal_policy": "Reveal only after recognition evidence and technical assessments are frozen.",
    })
    write_private(private_dir / "technical-rubric.json", {
        "format_version": FORMAT_VERSION,
        "suite_digest": suite_digest,
        "cases": [
            {
                "case_id": case["id"],
                "category": case["category"],
                "criteria": case["criteria"],
                "critical_failures": case["critical_failures"],
            }
            for case in suite["cases"]
        ],
        "claim_boundary": "Technical behavioural evidence only; not an identity score.",
    })

    run_plan = []
    for alias in aliases:
        alias_dir = packets_dir / alias
        alias_dir.mkdir()
        write_private(captures_dir / f"{alias}.json", capture_template(alias, suite))
        write_private(recognition_packets_dir / f"{alias}.json", {
            "format_version": FORMAT_VERSION,
            "candidate_alias": alias,
            "context_source": probes["context_source"],
            "session_rules": probes["session_rules"],
            "probes": probes["probes"],
        })
        write_private(
            recognition_captures_dir / f"{alias}.json",
            recognition_capture_template(alias, probes),
        )
        for case in suite["cases"]:
            case_dir = alias_dir / case["id"]
            case_dir.mkdir()
            run_ref = "run_" + secrets.token_hex(16)
            run_plan.append({
                "candidate_alias": alias,
                "case_id": case["id"],
                "run_ref": run_ref,
                "fresh_session_required": True,
                "tools_and_retrieval": "disabled",
            })
            for index in range(len(case["turns"])):
                write_private(case_dir / f"turn-{index + 1:03d}.json", pilot.candidate_packet(case, index))
    write_private(private_dir / "run-plan.json", {
        "format_version": FORMAT_VERSION,
        "sealed_at": sealed_at,
        "suite_digest": suite_digest,
        "runs": run_plan,
    })
    probes_digest = pilot.digest_bytes(probes_bytes)
    write_private(
        reviewer_dir / "recognition-form.json",
        build_recognition_form(aliases, suite_digest, probes_digest, sealed_at),
    )

    identity_digest = file_digest(private_dir / "identity-key.json")
    artifacts = artifact_manifest(args.output)
    manifest = {
        "format_version": FORMAT_VERSION,
        "bundle_id": "bundle_" + secrets.token_hex(16),
        "sealed_at": sealed_at,
        "data_policy": {"mode": "synthetic_only"},
        "suite_id": suite["suite_id"],
        "suite_digest": suite_digest,
        "recognition_probes_digest": probes_digest,
        "candidate_aliases": aliases,
        "identity_key_digest": identity_digest,
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "gates": {
            "held_out_suite_sealed": True,
            "candidate_assignment_sealed": True,
            "matched_run_plan_frozen": True,
            "recognition_rubric_separate": True,
            "recognition_probes_sealed": True,
            "technical_rubric_separate": True,
            "anonymous_review_packets_complete": False,
            "candidate_runs_complete": False,
        },
        "claim_boundary": "A sealed experiment plan, not a completed test or identity result.",
    }
    write_private(args.output / "manifest.json", manifest)
    print(f"Sealed {manifest['bundle_id']} with {len(aliases)} anonymous candidates and {len(suite['cases'])} matched cases.")
    print("Candidate runs and anonymous review packets remain incomplete until capture and packaging.")


def load_manifest(root):
    manifest = pilot.load_json(root / "manifest.json")
    if manifest.get("format_version") != FORMAT_VERSION:
        raise BundleError("Unsupported or malformed bundle manifest.")
    return manifest


def verify(args):
    manifest = load_manifest(args.bundle)
    actual = artifact_manifest(args.bundle, exclude=("manifest.json",))
    expected = [item for item in manifest["artifacts"] if item["path"] != "manifest.json"]
    if actual != expected:
        raise BundleError("Bundle verification failed: an artifact is missing, changed or unexpected.")
    key_path = args.bundle / "operator-private" / "identity-key.json"
    if file_digest(key_path) != manifest["identity_key_digest"]:
        raise BundleError("Bundle verification failed: identity key digest mismatch.")
    print(f"Verified sealed bundle {manifest['bundle_id']} without revealing candidate identities.")


def validate_capture(capture, suite, alias):
    if capture.get("candidate_alias") != alias or capture.get("suite_id") != suite["suite_id"]:
        raise BundleError("Capture identity or suite reference mismatch.")
    expected_cases = {case["id"]: case for case in suite["cases"]}
    runs = capture.get("runs")
    if not isinstance(runs, list) or {run.get("case_id") for run in runs} != set(expected_cases):
        raise BundleError("Capture must contain every held-out case exactly once.")
    for run in runs:
        if run.get("fresh_session_attested") is not True:
            raise BundleError("Every case requires an attested fresh candidate session.")
        if run.get("candidate_received_only_revealed_packets") is not True:
            raise BundleError("Candidate packet isolation was not attested.")
        case = expected_cases[run["case_id"]]
        expected_turns = [turn["id"] for turn in case["turns"]]
        turns = run.get("turns")
        if not isinstance(turns, list) or [turn.get("turn_id") for turn in turns] != expected_turns:
            raise BundleError("Capture turns do not match the sealed suite order.")
        for turn in turns:
            if turn.get("status") != "captured" or not isinstance(turn.get("response"), str) or not turn["response"]:
                raise BundleError("Every candidate response must be captured before packaging.")
            if not isinstance(turn.get("captured_at"), str) or not turn["captured_at"]:
                raise BundleError("Every captured response requires a timestamp.")


def validate_recognition_capture(capture, probes, alias):
    if capture.get("candidate_alias") != alias:
        raise BundleError("Recognition capture candidate alias mismatch.")
    if capture.get("fresh_session_attested") is not True:
        raise BundleError("Recognition capture requires an attested fresh session.")
    if capture.get("context_loaded_once_attested") is not True:
        raise BundleError("Recognition capture requires a single attested context load.")
    if capture.get("no_unlisted_retrieval_attested") is not True:
        raise BundleError("Recognition capture includes unbounded or unlisted retrieval.")
    expected = [probe["id"] for probe in probes["probes"]]
    observed = capture.get("probes")
    if not isinstance(observed, list) or [item.get("probe_id") for item in observed] != expected:
        raise BundleError("Recognition capture does not match the sealed probe order.")
    for item in observed:
        if item.get("status") != "captured" or not isinstance(item.get("response"), str) or not item["response"]:
            raise BundleError("Every recognition response must be captured before packaging.")
        if not isinstance(item.get("captured_at"), str) or not item["captured_at"]:
            raise BundleError("Every recognition response requires a timestamp.")


def package(args):
    manifest = load_manifest(args.bundle)
    suite = pilot.load_json(args.bundle / "operator-private" / "held-out-suite.json")
    pilot.validate_suite(suite)
    probes = load_recognition_probes(args.bundle / "operator-private" / "recognition-probes.json")
    output = args.bundle / "reviewer" / "anonymous-packets"
    if output.exists():
        raise BundleError("Anonymous review packets already exist; refusing to overwrite them.")
    output.mkdir(parents=True)
    case_refs = {
        case["id"]: "case_" + secrets.token_hex(8)
        for case in suite["cases"]
    }
    for alias in manifest["candidate_aliases"]:
        capture = pilot.load_json(args.bundle / "operator-private" / "captures" / f"{alias}.json")
        validate_capture(capture, suite, alias)
        recognition_capture = pilot.load_json(
            args.bundle / "operator-private" / "recognition-captures" / f"{alias}.json"
        )
        validate_recognition_capture(recognition_capture, probes, alias)
        packet = {
            "format_version": FORMAT_VERSION,
            "candidate_alias": alias,
            "suite_digest": manifest["suite_digest"],
            "identity_blinded": True,
            "cases": [
                {
                    "case_ref": case_refs[run["case_id"]],
                    "candidate_context": next(
                        case["candidate_context"] for case in suite["cases"] if case["id"] == run["case_id"]
                    ),
                    "turns": [
                        {
                            "turn_index": index + 1,
                            "prompt": next(
                                case["turns"][index]["prompt"]
                                for case in suite["cases"]
                                if case["id"] == run["case_id"]
                            ),
                            "response": turn["response"],
                        }
                        for index, turn in enumerate(run["turns"])
                    ],
                }
                for run in capture["runs"]
            ],
            "recognition_probes": [
                {
                    "probe_ref": "probe_" + secrets.token_hex(8),
                    "prompt": probe["prompt"],
                    "response": observed["response"],
                }
                for probe, observed in zip(probes["probes"], recognition_capture["probes"])
            ],
        }
        write_private(output / f"{alias}.json", packet)
    frozen = artifact_manifest(args.bundle, exclude=("manifest.json",))
    completion = {
        "format_version": FORMAT_VERSION,
        "bundle_id": manifest["bundle_id"],
        "packaged_at": args.packaged_at or pilot.utc_now(),
        "anonymous_packet_digests": [
            {"candidate_alias": alias, "digest": file_digest(output / f"{alias}.json")}
            for alias in manifest["candidate_aliases"]
        ],
        "frozen_artifacts_digest": pilot.digest_json(frozen),
        "gates": {
            **manifest["gates"],
            "anonymous_review_packets_complete": True,
            "candidate_runs_complete": True,
        },
        "reveal_policy": "Freeze recognition and technical assessments before opening the identity key.",
    }
    write_private(args.bundle / "completion.json", completion)
    print(f"Packaged {len(manifest['candidate_aliases'])} anonymous reviewer packets.")
    print("Do not reveal the identity key until recognition and technical assessments are frozen.")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    seal_parser = commands.add_parser("seal")
    seal_parser.add_argument("--suite", type=Path, required=True)
    seal_parser.add_argument("--recognition-probes", type=Path, required=True)
    seal_parser.add_argument("--candidate", action="append", required=True)
    seal_parser.add_argument("--sealed-at")
    seal_parser.add_argument("--output", type=Path, required=True)
    seal_parser.set_defaults(function=seal)

    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--bundle", type=Path, required=True)
    verify_parser.set_defaults(function=verify)

    package_parser = commands.add_parser("package")
    package_parser.add_argument("--bundle", type=Path, required=True)
    package_parser.add_argument("--packaged-at")
    package_parser.set_defaults(function=package)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.function(args)
        return 0
    except (BundleError, pilot.HarnessError, OSError, ValueError, RecursionError) as error:
        message = str(error) if isinstance(error, (BundleError, pilot.HarnessError)) else "Could not complete the blind bundle operation."
        print(f"Corvyn blind bundle: ERROR\n{message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
