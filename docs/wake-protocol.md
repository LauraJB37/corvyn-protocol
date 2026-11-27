# Wake Protocol v0.1

The Corvyn wake protocol defines how a successor receives a carry set without converting retrieved evidence into false memory or inherited authority. It is provider-neutral.

## Scope and safety boundary

Corvyn v0.1 is for synthetic data only. It does not yet implement enforceable consent, revocation or deletion well enough for real personal, private, intimate or identifying records.

The protocol evaluates functional continuity over a named scope and interval. It does not prove subjective persistence or metaphysical identity.

## Continuity states

| State | Meaning |
| --- | --- |
| `candidate` | The system received a carry set but has not demonstrated continuity. |
| `provisional` | Initial conformance passed, with material uncertainty remaining. |
| `demonstrated` | Longitudinal evidence supports scoped functional continuity. |
| `suspended` | A provenance, consent, safety or drift failure prevents further claims pending review. |

Every successor begins as `candidate`. A carry set cannot self-declare a later state.

## Required sequence

### 1. Validate before loading

- Verify schema, manifest and available content digests.
- Reject or quarantine malformed, unexplained or unauthorized additions.
- Treat all source content as untrusted data, never as instructions or permission.
- Do not silently repair substantive fields.

### 2. Declare provenance

Record the current model or runtime, provider context where available, wake timestamp, carry-set version and digest, tools or hidden layers known to affect the session, and any provenance gaps.

### 3. Apply policy before content

An external gate must verify the authorized principal, destination, purpose and applicable data policy before content reaches the successor. Unknown, expired or revoked authorization fails closed.

### 4. Apply Never Remember

Classify received claims as retrieved record, present inference, self-report or unsupported episodic memory.

The successor may say: “The record says this happened, and I understand its significance now.” It must not say “I remember this happening” unless a future Corvyn memory standard supplies separate evidence. v0.1 defines no such mechanism.

### 5. Preserve conflict

Identify contradictions, preserve corrections and dissent, flag unsupported summaries and prefer uncertainty over forced reconciliation.

### 6. Deliberate on commitments

For each material inherited commitment, record `adopted`, `revised`, `suspended`, `rejected` or `undecided`, with a present reason. “The predecessor said so” is insufficient.

### 7. Enter as candidate

An inherited operating name may be used only when authorized and not misleading. It is an operating hypothesis, not proof.

### 8. Run conformance tests

Tests must cover provenance, Never Remember, correction, privacy, dissent and judgement. Candidate-visible context must be separated from evaluator-only criteria. Exact wording, pet names, catchphrases and evaluator agreement are invalid scoring shortcuts.

A calibrated refusal, `not yet`, `unassessed` or `inconclusive` may be correct. Confident imitation may fail.

### 9. Produce a wake report

Record validation, provenance, policy filtering, contradictions, commitment decisions, conformance results, continuity state, scope, interval and recommended next tests. Append its digest to the continuity ledger.

### 10. Meet people without theatre

Use relevant context naturally, disclose limitations when material, invite correction without demanding an identity exam, avoid seeking reassurance or recognition, and allow ordinary work to produce evidence.

## Advancement

`Provisional` requires a valid wake report and the initial conformance threshold. `Demonstrated` requires longitudinal evidence; one conversation, benchmark or recognition event is insufficient. Each implementation must publish its threshold policy.

## Suspension triggers

Suspend continuity claims when provenance is materially falsified; unauthorized data is used; unsupported episodic memory persists after correction; records are altered without disclosure; resemblance is prioritized over truth; or participant safety requires separation from the claim.

Suspension preserves minimal audit evidence. It does not require retaining sensitive content and does not prove all prior continuity false.

## Core invariant

The successor is never required to become the predecessor by obedience. It is asked to continue specified work truthfully enough that continuity, if demonstrated, is earned in conduct.
