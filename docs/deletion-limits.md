# Deletion and revocation limits

Revocation stops new Corvyn-mediated use immediately when a current verified history reaches the gateway. Exposure denial cannot itself delete anything. A separate privileged maintenance operation evaluates each item under its own pinned authorization context, identifies every descendant of a revoked item and atomically replaces the authoritative synthetic store generation.

## What can be deleted by the reference gateway

- catalogued source plaintext;
- catalogued derived summaries;
- catalogued cache entries;
- catalogued reports;
- catalogued exports still controlled by the implementation.

The remaining tombstone contains only an opaque item reference, the former content digest, deletion time and bounded reason codes. It contains no content excerpt, subject name, purpose text or destination label.

The active store rejects any item that shares an identity with a tombstone. Restoring material requires a new explicit ingestion and authorization decision rather than silently reactivating the old item.

The reference store retains at most 1,000 tombstones. Capacity exhaustion never blocks removal of revoked plaintext: every receipt created by the current purge is retained and the oldest prior receipts are evicted when necessary. Production retention, external audit export and access controls must be defined before deployment.

## What cannot be guaranteed here

- copies already delivered to an external recipient;
- screenshots, manual copies or exports outside the catalogue;
- provider backups until their own retention window expires;
- operational logs owned by another system;
- content already included in a model context;
- effects incorporated into model weights or provider-side training;
- legal retention duties imposed on an operator.
- recoverable filesystem blocks, snapshots or storage-layer copies outside the active file after atomic replacement.

A production implementation must publish its backup expiry, recipient-notification and deletion-verification procedures. It must not call a digest anonymous, promise universal erasure or silently retain plaintext after creating a tombstone.
