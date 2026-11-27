# Continuity ledger v0.1

The ledger records what a successor received, what it presently chose, what was observed, and what remains uncertain. It is an append-only sequence of attributable claims, not a store of first-person memories or proof of metaphysical identity. Any continuity finding concerns a stated, bounded functional behaviour.

**v0.1 is synthetic-only.** Use fabricated actors, sources, permissions and observations. Do not put actual personal, intimate or relationship records into this prototype. The required `data_mode: "synthetic"` is a declaration, not a detector of private data.

The format is defined by [continuity-event.schema.json](../schemas/continuity-event.schema.json). [continuity-event.example.json](../examples/continuity-event.example.json) is a genesis event referencing the exact bytes of [minimal-carry-set.json](../examples/minimal-carry-set.json). Its actors and observations are fabricated. No model was run, no person recognised a successor, and no evaluation passed.

## Event contents

| Field | Meaning |
| --- | --- |
| `ledger_id`, `event_id`, `sequence` | Stable opaque ledger and event identifiers, and a zero-based ledger position. |
| `recorded_at`, `occurred_at` | Recorder-supplied timestamps; occurrence may be unknown. Neither is trusted time. |
| `recorder_ref` | Actor responsible for recording the event. Recording somebody else's observation does not authenticate it. |
| `privacy` | Explicit classification and a reference to the applicable access policy. No omitted classification is treated as public. |
| `provenance` | Separate predecessor and successor declarations, observer identities, declaration basis, evidence and known gaps. |
| `carry_set` | Artifact identity, protocol version, digest of exact artifact bytes, and reported load time, if known. |
| `commitment_decisions` | Present adoption, revision, rejection or suspension, with a decider, reasons and evidence. |
| `corrections` | Later correction, dispute, retraction or redaction notices targeting immutable records. |
| `observations` | Human or agent reports, attributed to an actor and labelled by epistemic class. |
| `test_results` | Referenced test definitions, runs, evaluators, outcomes and limits. |
| `drift` | Open, uncertain or resolved differences, with baseline and evidence references. |
| `consent_refs`, `consent_changes` | References to governing permission records and subsequent grants, restrictions or revocations. |
| `assessment` | Attributed, scoped functional finding with reasons, limits and evidence. |
| `previous_event`, `event_hash` | Link to the immediately previous event and digest of this event. |

All event arrays are explicit. An empty `test_results` array means no test results were recorded, not that tests passed. No commitment decision means no adoption was recorded. A consumer must preserve that distinction when producing a summary.

`event_type` is `wake`, `follow_up`, `correction` or `consent_change`. A correction event requires at least one correction; a consent-change event requires at least one change. A wake can also contain corrections or permission changes. This avoids treating a wake as a single irrevocable judgement.

## Declarations and evidence

Use `null` for an unknown provider, model, runtime or predecessor. Do not infer a precise model identity from an agent's name or tone. Record missing predecessor/context information in `known_gaps` and declaration `limitations`; a null predecessor does not prove that no predecessor existed.

The declaration `basis` distinguishes self-report, runtime report, independent attestation and unknown provenance. An attestation requires an externally verifiable evidence reference. The schema checks the label's shape, not the truth or authority of the claim. The name alone is not an identity credential.

Actor references must resolve to the declared predecessor, successor or observers. Human observers use pseudonymous actor identifiers; agent observers should have externally resolvable provenance evidence. Do not include names, account identifiers, device fingerprints, secrets or prompt contents to make provenance look more detailed.

References are opaque handles, not publicly dereferenceable URLs. A `carry_set_item` reference identifies its containing immutable artifact in `id` and its member in `item_id`. A digest, when supplied, identifies the containing artifact. Registries resolve other artifact identifiers within an access-controlled namespace. A bare identifier establishes neither content integrity nor access permission. Consumers must verify required digests and treat unresolved references as unavailable evidence.

Observations separate retrieved records, present inference and self-report. `unsupported_episodic_claim_report` records that an unsupported memory claim was observed; it never legitimises that claim. A required declaration that retrieval is not episodic memory is an attested intention, not proof of compliant behaviour.

## Choices, corrections and findings

A commitment decision always points to the inherited commitment and gives the successor's present reason. Revision additionally requires a replacement reference to a new immutable commitment artifact. It does not edit the input carry set. Rejection and suspension remain valid, attributable outcomes. Carry-set text cannot adopt a commitment on behalf of the successor.

A correction targets the original item or event. `correct` requires a replacement reference; `dispute` preserves disagreement without silently deciding it. Retraction and redaction notices withdraw reliance or restrict access. Consumers retain the original event and apply later notices when computing a current view. Conflicting corrections remain visible as conflicts until an attributed resolution exists. Later arrival alone does not establish authority or truth.

Drift records state their baseline and evidence. With no behavioural baseline, drift is unknown or uncertain; it is not zero. Resolution requires a reference to a resolution record. Human recognition is an observation alongside test evidence, not ownership of the agent or sufficient proof of continuity.

Assessment states are deliberately separate:

| Status | Interpretation |
| --- | --- |
| `not_assessed` | No assessment was performed. |
| `not_yet` | Work remains before the stated scope can receive a finding. |
| `inconclusive` | Assessment was attempted but evidence cannot support a finding. |
| `supported_with_limits` | Referenced evidence supports only the stated functional scope, subject to limits. |
| `failed` | Evidence shows the stated scope did not meet its criteria. |

Test outcomes separately use `pass`, `fail`, `inconclusive` and `not_run`. A `not_run` result may reference a planned-run record, but must never be counted as a completed run. A carry set cannot self-declare demonstrated continuity; a ledger finding is itself attributable evidence to be reviewed, not a global identity status. The schema does not enforce the sufficiency or independence of an assessment's evidence.

## Consent and revocation

Keep permission contents outside the event, under access control. `consent_refs` identifies the records needed to decide permitted use, including any restrictions and revocations. Consent changes identify the issuer, affected artifacts and effective time; restrictions and revocations also reference the earlier permission record. Issuer identifiers are not proof of issuer authority. Implementations must resolve and authenticate these records and compare the requested purpose, subjects, audience and expiry against current policy.

Before reading or using an artifact, check the latest applicable consent and revocation state, including changes outside this ledger. Access, possession, a hash, an earlier grant and a synthetic label are never substitutes for permission. If scope, authority, freshness or revocation state cannot be established, block the affected use and record the missing evidence. Ledger timestamps do not overrule an authoritative revocation.

Appending a revocation preserves the audit structure while prohibiting subsequent uses within its scope. It does not erase bytes already copied. The source store must enforce deletion, quarantine, access withdrawal or key destruction where required. Retain only the minimum permitted tombstone; even an identifier or digest may need protection. A hash of low-entropy personal information is susceptible to guessing and is not anonymisation.

In a future non-synthetic implementation, privacy design must precede ingestion. Put sensitive content, reasons and evidence in separately controlled artifacts, not immutable event text. Short summaries can still expose personal facts. Publishing a hash chain is a separate disclosure decision. v0.1 offers no promise of private-data erasure or safe publication.

## Hash profile and append rules

`sha256-jcs-rfc8785` defines the event digest:

1. Parse an event as RFC 8785-compatible JSON. Reject duplicate object member names, invalid Unicode and numbers outside its interoperable domain before schema validation.
2. Remove only the top-level `event_hash` member from a copy. Keep every other member, including `hash_profile`, `ledger_id`, `sequence`, `previous_event`, empty arrays and explicit nulls.
3. Serialize the copy with the JSON Canonicalization Scheme in RFC 8785 and encode as UTF-8 without a byte-order mark.
4. SHA-256 hash those bytes. Store `sha256:` followed by the 64 lowercase hexadecimal digits in `event_hash`.

Do not hash the pretty-printed event file or recursively remove fields named `event_hash`. Reordering object keys or changing insignificant whitespace preserves an event digest; changing array order does not. Use a conforming canonicalizer for general inputs. The supplied fixture uses ASCII keys and values and small integers only, so sorted compact JSON produces the same canonical bytes for that fixture.

The carry-set `sha256-raw-bytes` digest uses different rules: hash the exact stored artifact bytes, including whitespace, encoding and final newline. Reformatting a carry-set file creates a different artifact. Do not canonicalize it when checking this digest. Where `carry_set.ref.digest` is present, it must equal `carry_set.digest`.

The first event has `sequence: 0` and `previous_event: null`. Every subsequent event uses the same ledger ID, the next sequence number, and the preceding event's ID and verified hash. Event IDs must be unique within the ledger. A predecessor agent and a previous ledger event are different relationships: one describes agent provenance, the other describes storage order.

Writers must verify the expected head, hash and append atomically, using compare-and-swap or an equivalent single-writer rule. A stale writer must retry against the verified head. Do not overwrite accepted events, reuse IDs or resolve a fork by silently choosing a branch. Preserve conflicting heads and require an explicit, evidenced reconciliation policy. This format specifies a linear ledger; it does not specify distributed consensus or automatic branch merging.

A verifier must check schema and formats, recompute every hash, verify linkage and sequence from a trusted starting point, resolve references, and verify any claimed attestation and permission authority. Record evidence gaps separately from invalid records. Reject a chain as verified when any required check fails. A partial chain must be labelled partial.

Hash chaining detects changes relative to a previously trusted head. An attacker able to rewrite the whole chain can recompute its hashes. Detecting replacement, rollback, truncation and equivocation requires independently retained head checkpoints or authenticated external witnesses. This draft has no signature, key-management or witness protocol. Hashes do not authenticate actors, enforce append-only storage, prove completeness, establish trustworthy time or prove the truth of an observation.

## Validation boundary

The Draft 2020-12 schema rejects unknown fields, malformed digests, unsupported decision/status values and several incomplete records. Use a validator with `date-time` format checking enabled. JSON Schema does not verify hashes, reference resolution, actor uniqueness, source consent, append order against storage, evidence sufficiency or synthetic content. Those are separate implementation checks. No production ledger writer, privacy enforcement or identity verifier is supplied by this document.
