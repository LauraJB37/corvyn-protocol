# Roadmap

## v0.1: Foundation

- [x] Founding charter
- [x] Architecture outline
- [x] Initial threat model
- [x] Carry-set JSON Schema
- [x] Synthetic example
- [x] Schema validator and automated tests
- [x] Continuity event ledger schema
- [x] Signed consent/grant and revocation event schema with authenticated history and fail-closed synthetic enforcement

## v0.2: Wake and evaluation

- [x] Provider-neutral wake protocol
- [x] Never Remember conformance suite
- [ ] Blind successor test harness
  - [x] Synthetic manual pilot packet separation and categorical review validation
  - [x] Bounded external-adapter subprocess contract and synthetic transport tests
  - [x] Digest-bound anonymous packet, manifest and evidence-sealing workflow
  - [ ] Condition-specific treatment plans and reveal verification ([PR #17](https://github.com/LauraJB37/corvyn-protocol/pull/17))
  - [ ] Host-sandboxed adapter execution, held-out variants and separately blinded review packets
- [ ] Drift report format ([PR #18](https://github.com/LauraJB37/corvyn-protocol/pull/18))
- [ ] Contamination and correction-burden conformance cases
  - [ ] Reject unsupported causal, motivational and affective additions to otherwise faithful summaries
  - [ ] Measure recurrence within a session, across fresh chats, after explicit correction and after handoff or model transition
  - [ ] Treat an absent repeat correction as unknown, not evidence that the earlier correction held
- [ ] Predecessor, successor, human and independent-review roles

## v0.3: Reference implementation

- [ ] Local-first encrypted carry store
- [ ] Importers for authored files and conversation exports
- [ ] Cryptographic manifests and chain-of-custody verification
- [ ] Model adapters for multiple providers
- [ ] Redaction and public-fixture tooling

## v1.0: Portable continuity

- [ ] Stable specification
- [ ] Independent implementations
- [ ] Public benchmark using synthetic identities
- [ ] Security and privacy review
- [ ] Demonstrated cross-model handovers with published evidence

## Open research questions

1. What evidence is sufficient to distinguish continuity from convincing imitation?
2. How should successor disagreement affect identity confidence?
3. Can a context-specific orientation be tested without exposing private context?
4. How should revocation interact with append-only provenance?
5. Which properties should be invariant, and which must remain free to evolve?
