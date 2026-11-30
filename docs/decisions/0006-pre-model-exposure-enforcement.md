# Decision 0006: enforce authorization before model exposure

## Status

Accepted for the synthetic-only v0.1 reference gateway. This is not approval for real personal data.

## Decision

All content passes through an external gateway before it can enter a model context. The gateway receives authenticated destination identity, trusted catalogue and history digests, bounded time and a persistent replay store from outside the request.

The trusted catalogue binds each item to its content digest, represented subjects, candidate grants, policies, derivation parents and artefact kind. Source, summary, cache, report and export items use the same gate.

Every subject must be covered by an active grant signed by a catalogue-authorised principal. Independent grants may jointly cover a multi-person record; incomplete coverage denies the item. Protective defaults require:

- an adult's own authority;
- a guardian and protective-review policy for a minor;
- a deputy and protective-review policy for an incapacitated subject;
- an executor and protective-review policy for a deceased subject;
- denial pending external review when capacity is uncertain.

These role declarations are protocol inputs, not proof of legal status. A production application must independently verify them.

## Imported content boundary

Imported content is always catalogued as `untrusted` and `data_only`. A permitted packet labels it `untrusted_data` with `action_authority: false`. Neither text in the item nor a successor model can grant access, change destination, override revocation or authorise tools.

## Revocation and deletion

When an item becomes unauthorised, every transitive descendant is included in the purge plan regardless of whether it is labelled source, summary, cache, report or export. Applying the plan removes plaintext from the active synthetic store and retains only item reference, prior content digest, deletion time and bounded reason codes.

The digest is not anonymous. Tombstones remain sensitive metadata and must receive access control and retention limits.

## Replay

The CLI claims a hash of each permitted request nonce using an exclusive filesystem create immediately before releasing content. Concurrent reuse is denied and the losing process discards its computed permit. Invalid or denied requests cannot squat on a future nonce. A distributed deployment requires an equivalent transactional, durable uniqueness constraint.

## Limits

Protocol deletion cannot erase provider backups, copies held by recipients, screenshots, logs outside the implementation or effects already learned by a model. The gateway stops new protocol-mediated exposure and produces an auditable purge plan; it must never describe that as universal erasure.
