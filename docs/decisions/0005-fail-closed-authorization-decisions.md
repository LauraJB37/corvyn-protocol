# Decision 0005: compute authorization only from authenticated runtime facts

## Status

Accepted for the synthetic-only v0.1 reference engine. Real data remains prohibited and issue #3 remains open.

## Problem

A valid, current history is necessary but not sufficient. A decision engine can still authorize the wrong operation if it trusts the destination identity, current time or resource metadata written by an untrusted requester.

## Decision

The reference engine accepts a pre-resolved synthetic request plus a history that passes the authenticated-checkpoint gate. It receives the authenticated destination principal, authenticated service, evaluation time, expected checkpoint digest and maximum checkpoint age through separate runtime arguments.

Every requested resource must name its opaque resource reference, exact content digest, represented subjects, applicable policy references and candidate grant-event references. A resource is permitted only when at least one referenced active grant matches all of:

- exact subject set;
- authenticated destination principal and service;
- exact purpose;
- requested scope;
- every required policy reference;
- effective and unexpired time window;
- no effective revocation or supersession.

The action is atomic: if any resource is denied, the whole request is denied. Missing, malformed, stale, future, mismatched, revoked or incomplete evidence fails closed.

## Runtime boundary

The enforcement adapter must obtain destination identity from authenticated runtime state and resolve resource metadata from a trusted catalogue. Copying those values from raw user input into the trusted arguments would defeat the control. The reference CLI demonstrates the contract; it is not an authentication provider or data-release mechanism.

The maximum checkpoint age is explicit. A checkpoint from the future or older than the configured bound cannot produce a permit decision, even if its signature is valid.

## Output

The decision receipt contains only opaque references, bounded reason codes, input/checkpoint digests, authenticated destination references, decision time and explicit limitations. A denial exits `1`, a permit exits `0`, and an input-processing error exits `2`.

## Non-goals

- authenticating a human or service;
- determining legal authority, capacity or informed consent;
- maintaining a persistent request-replay store;
- resolving resource metadata from raw content;
- propagating revocation to caches, summaries, exports or model state;
- enforcing deletion;
- enabling real personal, private, intimate or identifying records.

Those remain required before issue #3 can close.
