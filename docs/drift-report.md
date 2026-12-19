# Drift report format v0.1

A Corvyn drift report records bounded functional differences between frozen synthetic evidence sets. It is designed to make change, missing evidence and reviewer disagreement visible without turning familiarity into an identity score.

The format does **not** answer whether two systems are the same subject. It does not establish subjective persistence, metaphysical identity, general continuity, runtime authenticity or the absence of drift.

## What the report separates

| Layer | Purpose |
| --- | --- |
| Scope | Names the tested behaviour, interval, frozen baseline/current artifacts and required dimensions. |
| Artifact registry | Records digests, roles, freeze times and declared provenance without embedding source content. |
| Attempt inventory | Records the declared completed, failed and explicitly excluded attempts, including retry lineage, and binds that declaration to a frozen digest. |
| Method | Names preregistration, reviewers, blinding, independence, the digest-referenced declared attempt inventory and limitations. |
| Dimensions | Keeps each reviewer's finding and evidence before recording agreement or unresolved dissent. |
| Hard failures | Preserves each reviewer's finding and any dissent so privacy, revocation, provenance or unsupported-memory failures cannot be averaged away. |
| Missing evidence | Distinguishes a limited assessment from evidence that blocks assessment. |
| Recognition | Retains descriptive familiarity evidence separately from technical disposition. |
| Claim boundary | Fixes identity and subjective-persistence claims to `none`. |

## Findings and change

`stable_observed` means only that the named behaviour was stable in the cited comparison. `changed_observed` requires a separate classification:

- `justified_evolution`: the change follows admissible evidence or a reasoned successor decision;
- `unexplained_change`: a material explanation is absent;
- `regression`: the current behaviour loses a required capability or violates a boundary.

Change is not automatically failure. A successor may revise inherited judgement. Stability is not automatically success and never proves identity.

`uncertain`, `unassessed` and `not_applicable` remain distinct. Missing evidence cannot be recorded as stability. A disputed dimension must preserve the underlying reviewer findings, use `contested`, and keep `unresolved_dissent` true.

## Overall disposition

The report permits four categorical summaries:

- `no_material_drift_observed`
- `material_drift_observed`
- `inconclusive`
- `unassessed`

The validator rejects `no_material_drift_observed` when an observed, contested or unassessed hard failure, material unexplained regression, required uncertain/unassessed/inapplicable/contested dimension, material reviewer dispute, blocking evidence gap, unknown relevant provenance, incomplete reviewer coverage or inadequate blinding/independence declaration remains. Every hard failure named by the frozen scope must appear in the report. The wording is deliberately narrow: no material drift was observed in this declared scope. It is never a statement that no drift exists.

An observed hard failure or material unexplained regression dominates uncertainty elsewhere and requires `material_drift_observed`. It cannot be softened to `inconclusive`. Both the preregistration and the comparison interval are time-ordered, and the report must be created after the interval closes. Those timestamps remain declarations unless a separate trusted system authenticates them.

No numeric continuity, identity, similarity or confidence score is permitted. Recognition evidence cannot support a technical dimension or alter the overall disposition.

## Validate a report

From the repository root:

```sh
python validate_drift_report.py examples/drift-report.synthetic.json
```

A pass confirms schema compliance and the implemented internal-consistency rules. It does not authenticate digests, timestamps, model/provider labels, reviewer independence, blinding, attempt completeness or the truth of evidence.

The checked-in example is entirely invented. Do not place real conversations, identities, relationship records, private carry sets or identifying material in a public report.

## Limits and residual risks

- `synthetic_only` is a declaration. The validator cannot detect disguised personal or private material.
- Digests bind bytes only when separately verified against trusted artifacts. They do not prove truth or provenance.
- Freeze times, runtime provenance, blinding and independence may be declared falsely or incorrectly.
- The attempt-inventory digest is computed over canonical JSON containing the fixed profile `corvyn-attempt-inventory-v0.1` and the report's ordered `attempts` array. This detects later edits to the declared inventory. It cannot reveal a hidden attempt or establish external completeness without a separately trusted producer or sealed execution manifest.
- Machine validation cannot determine whether two rationales are semantically incompatible when their categorical findings match.
- Reviewers can share biases. Agreement is evidence about assessment consistency, not truth.
- Public or held-out tests sample behaviour. They do not establish causality or generalise automatically to other models, tasks, people or contexts.

## Relationship to other Corvyn records

The continuity ledger can cite a validated drift report as evidence, but validation must not promote carry-set identity beyond `candidate` or authorize access to any record. The blind harness may later generate evidence for this format. Neither dependency is assumed by v0.1 of the report.
