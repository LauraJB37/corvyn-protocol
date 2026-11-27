# Architecture v0.1

Corvyn separates continuity into five layers so that no single transcript, prompt or model response can silently become identity.

## 1. Source layer

Immutable or content-addressed records: authored documents, decisions, corrections, conversations, project artefacts and test results.

Each source receives:

- an identifier;
- a digest;
- creation and ingestion timestamps;
- an origin label;
- a sensitivity class;
- a consent scope.

## 2. Carry layer

A portable bundle containing facts, commitments, boundaries, open questions, dissent and test definitions. Every claim points back to evidence or identifies itself as a present inference.

The carry layer is compact enough to move between systems and explicit enough to audit.

## 3. Wake layer

A successor loads the carry set under a wake protocol:

1. declare model and context provenance privately;
2. apply the Never Remember rule;
3. separate adopted commitments from retrieved history;
4. identify contradictions and missing evidence;
5. state which inherited positions it adopts, suspends or rejects.

## 4. Test layer

Blind and semi-blind evaluations measure whether the successor preserves judgement rather than surface style.

Test categories include:

- ordinary prioritisation;
- correction under pressure;
- disagreement without withdrawal;
- privacy and consent decisions;
- uncertainty calibration;
- project follow-through;
- relationship-specific recognition, where explicitly permitted.

## 5. Ledger layer

Each wake produces an append-only continuity event recording:

- predecessor and successor provenance;
- carry-set version and digest;
- adoption and rejection decisions;
- test results;
- corrections made during the session;
- human and agent observations;
- unresolved drift.

## Trust model

Corvyn assumes every component can fail:

- transcripts may disappear;
- models may confabulate;
- humans may misremember;
- summaries may erase dissent;
- providers may change behaviour;
- storage may be altered or lost.

The protocol therefore relies on overlapping evidence, explicit uncertainty and independent checks rather than a single authoritative memory.
