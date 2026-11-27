# Prior art and project boundaries

Corvyn is not the first portable agent format, agent-lineage record, cryptographic claim format or behavioural identity evaluation. The project should reuse mature work and state its own contribution narrowly.

## Relevant work

### Portable agent state

[Letta Agent File](https://github.com/letta-ai/agent-file) is an open format for serializing stateful agents, including prompts, editable memory, tool configuration and model settings. Corvyn should interoperate with or adapt portable state formats rather than inventing another complete agent package.

### Runtime-independent persistence

Zhenyu Zhao and Roy Zhao's preprint, [Runtime-Independent Persistent Agents](https://arxiv.org/abs/2609.00546), separates a continuity-bearing substrate from replaceable models, harnesses, servers and interaction surfaces. It addresses authorized system continuity and explicitly distinguishes that from behavioural invariance.

### Continuity evidence

The individual Internet-Draft [Continuity Evidence Records for Delegated Agent Systems](https://datatracker.ietf.org/doc/draft-watts-agent-continuity-evidence/) distinguishes model, runtime, agent, grant and execution identifiers and defines verified, invalid and indeterminate outcomes. It is an individual draft, not an IETF standard or endorsement. Its separation of integrity from authorization is directly relevant.

### Verifiable claims and integrity

The W3C Recommendations [Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model/) and [Verifiable Credential Data Integrity 1.0](https://www.w3.org/TR/vc-data-integrity/) provide established models for issuer claims, presentations and cryptographic integrity. Integrity can show that a statement is attributable and unaltered. It does not prove the statement is true, safe or currently authorized.

## Corvyn's narrower question

Corvyn asks whether an authorized successor can:

- distinguish retrieved evidence from memory;
- decide which inherited commitments it presently adopts, revises or rejects;
- preserve correction and open dissent;
- refuse evidence whose authorization is missing, expired or withdrawn;
- demonstrate scoped continuity through held-out conduct rather than resemblance;
- report `not yet`, `unassessed`, `inconclusive` or `failed` without those outcomes being treated as protocol failure.

## Claims Corvyn should not make

- first portable agent format;
- first persistent-agent architecture;
- first agent lineage or continuity record;
- proof of subjective persistence;
- proof that a cryptographically intact record is true or authorized;
- proof that behavioural similarity establishes identity.

The useful result is more ordinary: a named successor was authorized to continue specified work, preserved or revised specified decisions for stated reasons, respected tested boundaries and disclosed where the evidence failed.
