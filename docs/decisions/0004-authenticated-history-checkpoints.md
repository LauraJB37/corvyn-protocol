# Decision 0004: authenticate history completeness before making decisions

## Status

Accepted for the synthetic-only v0.1 foundation. This checkpoint layer does not make authorization decisions or approve real data.

## Problem

Individually valid signatures do not prove that an event history is complete. An attacker can remove a later revocation and present the older signed grant. Every remaining event still verifies, but a decision based on the truncated history may permit an action that is no longer authorized.

An old, correctly signed checkpoint creates the same risk if the verifier has no independently obtained expectation for the current checkpoint.

## Decision

Before any decision engine evaluates grants, Corvyn must verify a signed history checkpoint that binds the exact ordered event identifiers and RFC 8785 event digests. The verifier must receive the expected checkpoint digest through trusted configuration outside the supplied history.

The checkpoint signer uses a dedicated `history_checkpoint` key. Authorization-event keys and checkpoint keys are different registry roles and a single v0.1 key cannot hold both usages. This prevents a grant issuer from certifying its own selectively edited history.

The verifier fails closed for:

- an unexpected or stale checkpoint digest;
- an invalid checkpoint signature or unauthorized checkpoint key;
- count, order or event-digest mismatch;
- invalid event signatures;
- duplicate event identifiers or nonces;
- non-contiguous per-issuer sequence numbers;
- events issued after the checkpoint;
- revocation or supersession targets that are missing, later, self-referential or authority-mismatched.

Reports contain bounded codes and JSON paths rather than supplied content.

## Security boundary

The expected checkpoint digest must come from authenticated, current configuration or a trusted ledger service. Reading the expected digest from the same untrusted history would provide no freshness guarantee. The reference CLI therefore requires it as a separate argument.

A verified checkpoint establishes that the supplied synthetic snapshot matches the trusted expected snapshot. It does not establish the real authority of a signer, prevent a compromised checkpoint authority from lying, validate multi-person consent, propagate deletion, or authorize a requested action.

## Alternatives rejected

- **Verify only event signatures:** permits silent removal of revocations.
- **Trust the newest timestamp in the supplied file:** the file can lie about completeness.
- **Embed the expected digest inside the history:** lets an attacker replace the history and expectation together.
- **Let event issuers sign checkpoints:** collapses grant authority and ledger-completeness authority.
- **Proceed directly to permit/deny logic:** produces a confident answer from potentially incomplete evidence.

## Next step

The decision engine may evaluate grants only after this verifier passes against an independently expected checkpoint. Persistent checkpoint distribution, rollback protection and compromise recovery remain deployment responsibilities requiring independent review.
