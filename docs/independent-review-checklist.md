# Independent privacy and security review checklist

Issue #3 cannot close until a reviewer independent of the implementation records a verdict against the exact reviewed commit.

## Reviewer independence

The reviewer must not be the author of the implementation under review. Record their name or organisation, relevant expertise, conflicts of interest, review date, repository commit and tool versions.

## Required privacy review

- verify that content cannot reach an adapter before authorization succeeds;
- assess whether catalogue subject and authority claims can be trusted in the intended deployment;
- review multi-person, minor, capacity, incapacity and deceased-subject defaults;
- trace revocation through source, summary, cache, report and export descendants;
- inspect tombstones, logs and error paths for plaintext or identifying metadata;
- validate published backup, external-recipient and learned-model deletion limits;
- confirm data minimisation, retention and purpose limitation for the intended jurisdiction;
- confirm that real-data claims remain disabled until every finding is resolved or explicitly accepted by an accountable human.

## Required security review

- attempt request, event, history and catalogue replay;
- attempt checkpoint rollback, truncation and reordering;
- attempt destination, purpose, scope, subject, policy and content-digest substitution;
- attempt poisoned-source instruction injection and action-authority laundering;
- attempt partial-batch release when one item is denied;
- attempt lineage cycles, missing ancestors and descendant-cache bypass;
- attempt nonce-store races and unsafe filesystem targets;
- inspect cryptographic key separation, canonicalization and failure handling;
- run dependency and static analysis appropriate to the exact commit;
- review denial receipts for oracle behaviour and sensitive content leakage.

## Required verdict

The final report must contain:

- exact commit SHA;
- scope and exclusions;
- methods and evidence;
- findings with severity and remediation status;
- residual risks;
- an explicit `approved`, `approved with accepted risks`, or `not approved` verdict;
- the reviewer signature or other independently verifiable attestation.

An automated scan may support this review but cannot alone establish legal consent, identity authority or privacy compliance.
