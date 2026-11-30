# Decision 0006: enforce authorization before model exposure

## Status

Accepted for the synthetic-only v0.1 reference gateway. This is not approval for real personal data.

## Decision

All content passes through an external gateway before it can enter a model context. The gateway receives authenticated destination identity, trusted catalogue and history digests, bounded time and a persistent replay store from outside the request.

The trusted catalogue binds each item to its content digest, represented subjects, candidate grants, authorization context, policies, derivation parents and artefact kind. Every signed grant also binds each opaque resource reference to its exact content digest, so a catalogue cannot repurpose a valid grant for another item or another version of its bytes. Source, summary, cache, report and export items use the same gate. Derived items cannot omit their parent lineage.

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

Exposure denial never grants deletion authority. A separate privileged maintenance command selects effective revocations and supersessions directly from the verified signed history. A withdrawn item survives only when a different, currently authority-qualified grant independently permits the complete item under current policy. Every transitive descendant of an item selected for deletion is then included regardless of whether it is labelled source, summary, cache, report or export.

The maintenance command atomically replaces the authoritative synthetic store generation in place. It removes active plaintext and retains only item reference, prior content digest, deletion time and enumerated reason codes. Unrelated records under another valid destination or purpose remain active. Restored content cannot coexist with its tombstone; reauthorization requires an explicit new item identity and ingestion decision.

The digest is not anonymous. Tombstones remain sensitive metadata and must receive access control and retention limits.

## Replay

The content-free evaluator can compute a permit but cannot return plaintext. The only release entry point claims a hash of each permitted request nonce using an exclusive filesystem create immediately before attaching content. The claim and its directory are fsynced, the directory must be owned and non-writable by other users, concurrent reuse is denied, and the losing process discards its permit. A crash after claim is fail-safe: it may deny a retry but cannot duplicate release. A distributed deployment requires an equivalent transactional, durable uniqueness constraint.

## Limits

Protocol deletion cannot erase provider backups, copies held by recipients, screenshots, logs outside the implementation or effects already learned by a model. The gateway stops new protocol-mediated exposure; the separate privileged maintenance command performs and receipts an in-scope purge. Neither may describe that as universal erasure.
