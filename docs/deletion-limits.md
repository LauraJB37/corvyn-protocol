# Deletion and revocation limits

Revocation stops new Corvyn-mediated use immediately when a current verified history reaches the gateway. The reference implementation also identifies every catalogued descendant and can remove its plaintext from the active synthetic content store.

## What can be deleted by the reference gateway

- catalogued source plaintext;
- catalogued derived summaries;
- catalogued cache entries;
- catalogued reports;
- catalogued exports still controlled by the implementation.

The remaining tombstone contains only an opaque item reference, the former content digest, deletion time and bounded reason codes. It contains no content excerpt, subject name, purpose text or destination label.

## What cannot be guaranteed here

- copies already delivered to an external recipient;
- screenshots, manual copies or exports outside the catalogue;
- provider backups until their own retention window expires;
- operational logs owned by another system;
- content already included in a model context;
- effects incorporated into model weights or provider-side training;
- legal retention duties imposed on an operator.

A production implementation must publish its backup expiry, recipient-notification and deletion-verification procedures. It must not call a digest anonymous, promise universal erasure or silently retain plaintext after creating a tombstone.
