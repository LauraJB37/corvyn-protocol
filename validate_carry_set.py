#!/usr/bin/env python3
"""Validate a synthetic Corvyn v0.1 carry set without changing or sending its contents."""

import argparse
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError


SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "carry-set.schema.json"
COLLECTIONS = ("sources", "assertions", "commitments", "boundaries", "dissent", "tests")
REFERENCE_COLLECTIONS = ("assertions", "commitments", "dissent")
FORMAT_CHECKER = FormatChecker()
DATE_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]"
    r"([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?"
    r"([Zz]|[+-][0-9]{2}:[0-9]{2})"
)


@FORMAT_CHECKER.checks("date-time")
def is_date_time(value):
    """Check RFC 3339 calendar dates, clock fields and explicit UTC offsets."""
    if not isinstance(value, str):
        return True  # The schema's type constraint handles other types.
    match = DATE_TIME.fullmatch(value)
    if match is None:
        return False
    year, month, day, hour, minute, second = map(int, match.groups()[:6])
    offset = match.group(7)
    if second > 60:
        return False
    if offset.lower() == "z":
        tz = timezone.utc
    else:
        offset_hour, offset_minute = int(offset[1:3]), int(offset[4:6])
        if offset_hour > 23 or offset_minute > 59:
            return False
        sign = -1 if offset[0] == "-" else 1
        tz = timezone(sign * timedelta(hours=offset_hour, minutes=offset_minute))
    try:
        instant = datetime(year, month, day, hour, minute, min(second, 59), tzinfo=tz)
        if second == 60:
            # RFC 3339 leap seconds may occur at the end of a UTC month.
            # This checks their form, not a historical leap-second registry.
            utc = instant.astimezone(timezone.utc)
            return utc.hour == 23 and utc.minute == 59 and (utc + timedelta(seconds=1)).day == 1
        return True
    except (ValueError, OverflowError):
        return False


@dataclass(frozen=True)
class Issue:
    phase: str
    code: str
    path: str
    message: str


class InvalidJSON(ValueError):
    """JSON input contains ambiguous or non-standard syntax."""


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidJSON("Duplicate object member; each JSON key must be unique.")
        result[key] = value
    return result


def reject_constant(_value):
    raise InvalidJSON("Non-finite numbers are not permitted in JSON.")


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_keys, parse_constant=reject_constant)


def pointer(parts):
    """An RFC 6901 JSON Pointer (empty string denotes the root)."""
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def schema_message(error):
    """Report the failed constraint without exposing record values or unknown keys."""
    rule, expected = error.validator, error.validator_value
    if rule == "required":
        missing = [key for key in expected if key not in error.instance]
        return "Required field(s) missing: " + ", ".join(missing) + "."
    if rule == "additionalProperties":
        return "Object contains field(s) not permitted by the schema."
    if rule == "type":
        return "Expected type: " + (", ".join(expected) if isinstance(expected, list) else expected) + "."
    if rule == "enum":
        return "Expected one of the schema's permitted values."
    if rule == "const":
        return "Value does not match the schema's required constant."
    if rule == "format":
        return f"Expected a valid {expected} value."
    if rule == "pattern":
        return "Identifier does not match the required pattern."
    if rule in {"minimum", "maximum", "minLength", "minItems"}:
        return f"Constraint failed: {rule} = {expected}."
    return f"Schema constraint failed: {rule}."


def validate_carry_set(data):
    """Return schema issues, or (if schema passes) semantic integrity issues."""
    schema = read_json(SCHEMA_PATH)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FORMAT_CHECKER)
    issues = [
        Issue("schema", "SCHEMA_" + error.validator.upper(), pointer(error.absolute_path), schema_message(error))
        for error in validator.iter_errors(data)
    ]
    # Some validators emit one error per missing property. Deduplicate identical
    # messages, keeping the report stable and independent of input key order.
    if issues:
        return sorted(set(issues), key=lambda issue: (issue.path, issue.code, issue.message))

    seen_ids = set()
    source_ids = {source["id"] for source in data["sources"]}
    for collection in COLLECTIONS:
        for index, item in enumerate(data.get(collection, [])):
            base = (collection, index)
            identifier = item["id"]
            if identifier in seen_ids:
                issues.append(Issue("semantic", "DUPLICATE_ID", pointer((*base, "id")),
                                    "Item identifier is already used in this carry set."))
            seen_ids.add(identifier)

            if collection in REFERENCE_COLLECTIONS:
                seen_refs = set()
                for ref_index, reference in enumerate(item.get("source_ids", [])):
                    ref_path = pointer((*base, "source_ids", ref_index))
                    if reference not in source_ids:
                        issues.append(Issue("semantic", "UNKNOWN_SOURCE", ref_path,
                                            "Reference does not resolve to a source in this carry set."))
                    if reference in seen_refs:
                        issues.append(Issue("semantic", "DUPLICATE_SOURCE_REFERENCE", ref_path,
                                            "Source is referenced more than once by this item."))
                    seen_refs.add(reference)

            if collection == "assertions" and item["epistemic_class"] == "episodic_memory_unsupported":
                issues.append(Issue("semantic", "UNSUPPORTED_EPISODIC_MEMORY", pointer((*base, "epistemic_class")),
                                    "Unsupported episodic memory cannot pass a continuity-readiness check. "
                                    "Preserve it for audit; do not present it as remembered experience."))

    return issues


def format_report(issues):
    if not issues:
        return (
            "Corvyn carry-set validation: PASS\n"
            "Schema: PASS\n"
            "Semantic integrity: PASS\n"
            "No issues found. This is not evidence of identity continuity or permission to use records.\n"
            "Synthetic-only declaration checked; actual data origin is not verified."
        )
    schema_failed = any(issue.phase == "schema" for issue in issues)
    lines = [
        "Corvyn carry-set validation: FAIL",
        "Schema: " + ("FAIL" if schema_failed else "PASS"),
        "Semantic integrity: " + ("NOT RUN" if schema_failed else "FAIL"),
        f"{len(issues)} issue(s):",
    ]
    lines.extend(f"- [{issue.code}] {issue.path or '(root)'}: {issue.message}" for issue in issues)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("carry_set", type=Path, help="Path to a synthetic-only UTF-8 JSON carry set")
    args = parser.parse_args(argv)
    try:
        data = read_json(args.carry_set)
    except json.JSONDecodeError as error:
        print(f"Corvyn carry-set validation: ERROR\nInvalid JSON at line {error.lineno}, column {error.colno}.")
        return 2
    except InvalidJSON as error:
        print(f"Corvyn carry-set validation: ERROR\n{error}")
        return 2
    except (OSError, UnicodeError, RecursionError, ValueError):
        print("Corvyn carry-set validation: ERROR\nCould not read the supplied JSON input.")
        return 2

    try:
        issues = validate_carry_set(data)
    except (SchemaError, OSError, ValueError, RecursionError):
        print("Corvyn carry-set validation: ERROR\nCould not complete validation. Check the bundled schema and input.")
        return 2
    print(format_report(issues))
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
