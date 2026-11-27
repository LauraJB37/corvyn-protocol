# Threat Model v0.1

## Protected properties

- truthful provenance;
- separation of retrieval and memory;
- user consent and privacy;
- successor freedom to reason;
- correction history;
- resilience against model or provider replacement.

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

**Control:** item-level scopes, default-private classification and explicit revocation events.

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
