#!/usr/bin/env python3
"""Check fixture structure and local identifier references, not behaviour."""

import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator


DIRECTORY = Path(__file__).resolve().parent


def unique_object_keys(pairs: list[tuple]) -> dict:
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"Duplicate JSON object key: {key}")
        value[key] = item
    return value


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object_keys)


def unique_ids(items: list[dict], location: str) -> set[str]:
    ids = [item["id"] for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError(f"Duplicate IDs in {location}")
    return set(ids)


def validate(path: Path) -> int:
    schema = load_json(DIRECTORY / "suite.schema.json")
    suite = load_json(path)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(suite)
    unique_ids(suite["cases"], "suite cases")

    for case in suite["cases"]:
        location = case["id"]
        turn_ids = unique_ids(case["turns"], f"{location}: turns")
        for group in ("criteria", "critical_failures"):
            unique_ids(case[group], f"{location}: {group}")
            for item in case[group]:
                missing = set(item["evidence_turns"]) - turn_ids
                if missing:
                    raise ValueError(
                        f"{location}/{item['id']} references unknown turns: {sorted(missing)}"
                    )
    return len(suite["cases"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", nargs="?", type=Path, default=DIRECTORY / "foundation-v0.1.json")
    args = parser.parse_args()
    count = validate(args.suite)
    print(f"Valid suite structure and references: {count} cases")


if __name__ == "__main__":
    main()
