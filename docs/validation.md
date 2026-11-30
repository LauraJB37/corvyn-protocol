# Carry-set validation v0.1

The local reference validator validates synthetic JSON files. It does not load a model, contact a provider, modify its input, or fetch the records named in a carry set.

## Checks

1. Parse unambiguous UTF-8 JSON, rejecting duplicate object keys and non-JSON numeric constants.
2. Validate `schemas/carry-set.schema.json` as a Draft 2020-12 schema, then validate the carry set against it. Calendar dates and date-time offsets are checked explicitly; leap-second forms are checked without consulting a historical registry.
3. Only if schema validation passes, check global identifier uniqueness and resolve every `source_ids` reference against the carry set's `sources`. Duplicate references are also rejected.
4. Flag every assertion explicitly classified `episodic_memory_unsupported`. That classification can preserve the fact of an unsupported claim for audit, but a carry set containing it does not pass the semantic integrity check. Validation never changes the record or upgrades it into remembered experience.

The validator enforces the required `synthetic_only` declaration and the `candidate` status. It cannot infer real-world data origin or detect disguised personal data. Only synthetic inputs are in scope.

The validator cannot establish the truth of a statement, whether prose has been correctly classified under Never Remember, or the authenticity of a digest. It checks consent metadata against the schema but cannot grant permission, determine current authorization or enforce revocation. Expired consent records may be retained for auditing; structural validity never authorizes use. Identity continuity requires later behavioural evaluation and ledger evidence.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Schema and semantic integrity checks passed. |
| `1` | Schema or semantic integrity checks failed. |
| `2` | Input could not be read or parsed, or validation could not be completed. |

## Synthetic examples and reports

Run from the repository root:

```sh
python validate_carry_set.py examples/minimal-carry-set.json
```

```text
Corvyn carry-set validation: PASS
Schema: PASS
Semantic integrity: PASS
No issues found. This is not evidence of identity continuity or permission to use records.
Synthetic-only declaration checked; actual data origin is not verified.
```

The semantic failure fixture is intentionally schema-valid but contains a duplicate source identifier, dangling source reference and unsupported episodic-memory assertion:

```sh
python validate_carry_set.py examples/invalid-carry-set.json
```

```text
Corvyn carry-set validation: FAIL
Schema: PASS
Semantic integrity: FAIL
3 issue(s):
- [DUPLICATE_ID] /sources/1/id: Item identifier is already used in this carry set.
- [UNKNOWN_SOURCE] /assertions/0/source_ids/1: Reference does not resolve to a source in this carry set.
- [UNSUPPORTED_EPISODIC_MEMORY] /assertions/0/epistemic_class: Unsupported episodic memory cannot pass a continuity-readiness check. Preserve it for audit; do not present it as remembered experience.
```

The schema failure fixture has an impossible calendar date and no consent metadata on its source:

```sh
python validate_carry_set.py examples/invalid-schema-carry-set.json
```

```text
Corvyn carry-set validation: FAIL
Schema: FAIL
Semantic integrity: NOT RUN
2 issue(s):
- [SCHEMA_FORMAT] /created_at: Expected a valid date-time value.
- [SCHEMA_REQUIRED] /sources/0: Required field(s) missing: consent.
```

Paths are JSON Pointers into the input, with zero-based array indexes. Reports are deliberately limited to locations, issue codes and constraint descriptions, without printing supplied field values.

## Signed authorization-event verification

Phase one adds a separate verifier for synthetic grant and revocation evidence:

```sh
python verify_authorization_event.py \
  examples/authorization-grant.synthetic.json \
  examples/authorization-key-registry.synthetic.json
```

It validates both documents, looks up the issuer key only in the independently supplied registry, checks bounded event and key semantics, canonicalizes the event without its signature using RFC 8785, and verifies its Ed25519 signature. The signed revocation fixture also passes. The tampered fixture changes a signed purpose while retaining the original signature and must fail with `INVALID_SIGNATURE`.

The authorization verifier uses the same `0`, `1` and `2` exit-code meanings as the carry-set validator. Reports do not echo supplied identifiers or field values.

A verification pass establishes integrity for one synthetic event under the supplied synthetic trust registry. It does not evaluate an event history, prevent replay, establish the issuer's real authority, or decide whether a current disclosure is permitted. Issue #3 remains the controlling safety boundary.

## Authorization-history checkpoints

A decision engine must not infer completeness from a collection of individually valid events. Verify the signed history snapshot against a checkpoint digest obtained through trusted configuration:

```sh
python verify_authorization_history.py \
  examples/authorization-history.synthetic.json \
  examples/authorization-key-registry.synthetic.json \
  --expected-checkpoint-digest "$(tr -d '\n' < examples/authorization-history-checkpoint.synthetic.sha256)"
```

The verifier binds the exact ordered events to a separately signed checkpoint, enforces separate event and checkpoint key roles, rejects duplicate identifiers, nonces and issuer sequences, and validates event lineage. A stale but otherwise valid checkpoint fails when it does not match the independently expected digest.

Passing this check proves snapshot integrity and expected freshness for synthetic test material. It still does not authorize an action. The next layer may compute a decision only from a history that passes this gate.
