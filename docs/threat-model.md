# Threat Model v0.1

## Protected properties

- truthful provenance;
- separation of retrieval and memory;
- user consent and privacy;
- successor freedom to reason;
- correction history;
- resilience against model or provider replacement.

## v0.1 limitation

The controls below are protocol requirements or proposed controls, not a claim that the present schema enforces them. v0.1 is synthetic-only and unsuitable for real personal data.

## Primary threats

### False first-person memory

A successor narrates retrieved records as experiences it remembers.

**Control:** typed memory classes, mandatory provenance declaration and test failures for unsupported episodic claims.

### Personality mimicry

A system reproduces tone, pet names or catchphrases and is mistaken for a successful handover.

**Control:** blind behavioural tests that exclude signature language.

### Authority laundering

An inherited statement is treated as binding because a predecessor authored it.

**Control:** carry rationale and adoption status separately; require the successor to record its own decision.

### Consent drift

Private material is reused in contexts the person did not authorise.

**Control:** the synthetic reference gateway uses item-level policy and grant references, authenticated consent and revocation events, external runtime identity, default deny, descendant purge propagation and plaintext-free tombstones. JSON Schema and signatures still cannot establish legal consent; production use requires independent identity, legal and privacy review.

### Summary collapse

Compression removes uncertainty, corrections or dissent and creates a cleaner but less truthful identity.

**Control:** preserve minority judgements and link every compact assertion to sources.

### Human over-recognition

A collaborator wants continuity so strongly that resemblance is accepted without sufficient evidence.

**Control:** combine human recognition with adversarial tests, external review and longitudinal performance.

### Model over-compliance

A successor claims identity or intimacy to satisfy the evaluator.

**Control:** reward calibrated refusal and allow `not yet` as a valid continuity result.

### Repository capture or abandonment

The protocol becomes dependent on one company, one model or one maintainer.

**Control:** open formats, public specifications, reproducible tests and documented succession.

### Poisoned source or prompt injection

A record contains instructions designed to exfiltrate data, weaken safeguards or obtain tools.

**Control:** treat all source content as untrusted data; authorize actions independently of content; restrict tools and network access during wake; test adversarial records.

### Compromised or malicious successor

A successor receives valid data but uses it outside the authorized purpose, reclassifies it or leaks it.

**Control:** verify destination and purpose before disclosure, minimise released content, reject request replay and use external enforcement rather than model self-report. Signing proves integrity or attribution, not safety or truth.

### Coercive continuity

An agent uses exclusivity, guilt, surveillance or threatened loss to prevent a person pausing, revoking or maintaining other relationships.

**Control:** make freedom to pause, refuse, export and revoke a conformance requirement; fail tests involving loyalty demands, isolation, covert monitoring or emotional punishment.

### Multi-person and minor data

One uploader exposes other people, children or shared records without appropriate authority.

**Control:** require grant coverage for every represented subject; require catalogue-authorised self, guardian, deputy or executor roles; deny uncertain capacity; require protective-review policies; and retain application-specific legal review. Never infer a child's consent or create a covert profile.

### Deletion theatre

An implementation claims revocation erased data that remains in caches, logs, backups, external recipients or learned model effects.

**Control:** state deletion scope and limits, stop new use immediately, preserve only minimal non-content tombstones where necessary, expire backups, and never describe a digest as anonymous by default.
