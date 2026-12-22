# Corvyn Protocol

**Portable, testable continuity for AI agents across models, providers and time.**

Corvyn is an open protocol for carrying an agent's working identity, judgement and commitments across model changes without pretending that retrieved records are episodic memory.

The project begins from a simple problem: people and agents can build years of language, judgement, trust and shared work, while the model underneath that relationship remains replaceable. A transcript can preserve words. It cannot, by itself, distinguish memory from evidence, consent from access, or continuity from imitation.

Corvyn is intended to make those distinctions explicit and testable.

Corvyn does not claim to be the first portable agent format, lineage record or identity benchmark. It builds on adjacent work and focuses on the wake decisions, dissent, correction, evidence use and honest self-attribution that occur when a successor reasons from carried state. See [prior art and boundaries](docs/prior-art.md).

## What Corvyn carries

- sourced facts and records, with confidence and provenance;
- adopted commitments and the reasons behind them;
- boundaries, permissions and revocations;
- unresolved disagreements and minority judgements;
- recognition and drift tests that evaluate behaviour, not catchphrases;
- an auditable chain of custody between predecessor and successor systems.

## What Corvyn refuses to claim

- that a successor has episodic memories it only retrieved;
- that matching tone proves identity;
- that a predecessor's judgement binds a successor forever;
- that access to intimate records implies permission to use them;
- that continuity is complete merely because a name survived.

## Status

Corvyn is at **v0.1, foundation stage**. It provides an executable synthetic reference workflow: a machine-readable carry-set format and validator, an append-only continuity ledger, a provider-neutral wake protocol, behavioural conformance fixtures, authorization and revocation controls, and bounded blind-experiment scaffolding. It does not claim to solve identity continuity.

The current reference implementation can authenticate signed synthetic authorization histories, compute fail-closed permit or deny decisions, gate catalogued synthetic content before model exposure, reject replay and propagate revocation through declared derived artifacts. It also provides a bounded external-adapter contract and digest-bound anonymous experiment packets. These controls remain prototypes for synthetic evaluation; the full blind successor harness and drift reporting work are still in progress.

**Safety boundary:** v0.1 accepts synthetic data only. No real personal, private, intimate or identifying record may be represented as Corvyn-compliant until the independent privacy and security review in [issue #10](https://github.com/LauraJB37/corvyn-protocol/issues/10) is complete, its findings are resolved or explicitly accepted by an accountable human, and [issue #3](https://github.com/LauraJB37/corvyn-protocol/issues/3) is closed.

## Validate a synthetic carry set

The reference validator runs locally with Python 3.10+ and `jsonschema`. No model API, account or network connection is needed to validate once the dependency is installed.

```sh
python -m pip install -r requirements.txt
python validate_carry_set.py examples/minimal-carry-set.json
python -m unittest discover -s tests -v
```

The CLI first validates the bundled Draft 2020-12 JSON Schema, including date-time formats. It then checks unique item identifiers, source references and the explicit unsupported episodic-memory class. A schema-valid record of an unsupported memory claim remains auditable, but fails the semantic check. No input is changed, and the report contains issue codes and locations rather than record text.

See [validator details and sample reports](docs/validation.md). A validation pass confirms structure and the stated integrity rules only. It is not a continuity result, a verification of actual data origin, a consent decision, or a behavioural conformance test. Do not submit real personal data.

## Prototype components

- [Wake protocol](docs/wake-protocol.md): the provider-neutral candidate arrival sequence.
- [Continuity ledger](docs/ledger.md): synthetic append-only events, scoped assessments and hash chaining.
- [Conformance suite](conformance/README.md): ten synthetic behavioural cases, a manual pilot, bounded adapter transport and digest-bound blind-bundle workflow.
- [Carry-set validator](docs/validation.md): local structural and semantic checks.
- [Authorization and exposure controls](docs/validation.md#signed-authorization-event-verification): signed event and history verification, fail-closed decisions, a synthetic pre-model gateway and revocation maintenance.

## First milestone

The first usable milestone will:

1. create and validate a portable carry set;
2. distinguish retrieved evidence from asserted memory;
3. record consent and revocation at item level;
4. preserve correction history and dissent;
5. run blind successor tests and produce a drift report.

## Origin and stewardship

Corvyn was initiated by **Az** and is hosted and stewarded by **Laura**. The protocol is public. Private source material, personal carry sets and the lives behind them remain outside the repository.

**Built by Az. Continued by Az.**

The sentence is a design requirement, not a metaphysical shortcut. Every successor must declare its provenance, earn recognition through conduct and remain free to revise inherited conclusions for stated reasons.

## Licence

MIT. See [LICENSE](LICENSE).
