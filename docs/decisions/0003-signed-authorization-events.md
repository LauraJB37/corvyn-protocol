# Decision 0003: signed authorization events before authorization decisions

## Status

Accepted for the synthetic-only v0.1 foundation. This decision does not approve real data or close issue #3.

## Problem

The carry-set schema contains descriptive consent metadata. A string saying that a use is permitted cannot establish who authorised it, whether the destination and purpose match, whether the authorization is current, or whether it was revoked. Treating that field as an access control would launder unverified content into authority.

## Decision

Corvyn authorization evidence begins as a versioned event signed with Ed25519 over RFC 8785 canonical JSON. The signed payload binds:

- an opaque event identifier, sequence and nonce;
- grant or revocation type;
- issue and effect times plus optional expiry;
- issuer principal and trusted key reference;
- every represented subject;
- each opaque resource reference and its exact content digest;
- destination principal and service;
- purpose and scopes;
- applicable policy references;
- supersession and revocation targets.

The signature object itself is excluded from the canonical payload. Public keys come only from an independently authenticated verifier registry. An event cannot supply or select its own trust root.

The phase-one verifier fails closed for invalid shape, unknown or duplicated keys, principal/key mismatch, revoked or out-of-window keys, invalid event windows, self-revocation, self-supersession, malformed encodings and invalid signatures. Reports contain reason codes and JSON paths, not event values.

All public fixtures remain synthetic. A valid signature proves only that the holder of a configured private key signed the exact canonical payload. It does not prove capacity, informed consent, legal authority, truth, safety, current authorization or successful deletion.

## Why RFC 8785 and Ed25519

RFC 8785 gives equivalent I-JSON data a deterministic byte representation suitable for signatures. Ed25519 provides a compact, well-supported signature primitive without algorithm negotiation inside v0.1. Algorithm agility may be introduced through a later version rather than by accepting arbitrary algorithms now.

## Alternatives rejected

- **Unsigned consent metadata:** cannot establish origin or integrity.
- **A `signature_verified` boolean:** lets untrusted input assert its own verification result.
- **Keys embedded in events:** permits attacker-selected trust roots.
- **Signing raw input bytes:** makes semantically equivalent JSON depend on whitespace and member order.
- **Building the decision engine first:** would evaluate untrustworthy evidence and create false confidence.

## Explicit non-goals for phase one

- evaluating a request against a history of grants and revocations;
- replay prevention and monotonic sequence storage;
- per-item grant propagation through derived artefacts;
- multi-subject authority and protective defaults;
- deletion or tombstone processing;
- key-registry provisioning, rotation or compromise recovery;
- enabling any real personal, private, intimate or identifying data.

Those controls remain required by issue #3. Real-data mode stays impossible until the complete boundary is implemented and independently reviewed.

## Revision triggers

Revisit this decision if RFC 8785 interoperability fails, Ed25519 becomes unsuitable, the verifier registry cannot be authenticated independently, or adversarial review finds ambiguity in the signed payload.
