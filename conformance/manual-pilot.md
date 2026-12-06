# Synthetic manual conformance pilot

The manual pilot separates candidate-visible prompts from evaluator-only material and derives a bounded, categorical disposition for one synthetic case. It is useful rehearsal and auditable scaffolding for the future blind successor harness. It is not that finished harness.

The pilot does not call a model, authenticate runtime provenance, prove session isolation, detect personal data, or establish that a public fixture was unseen. Those controls remain the operator's responsibility and are recorded only as declarations. A provider-neutral record format is not evidence of provider-neutral behaviour.

## Safety and claim boundary

- Use synthetic material only. Never place real conversations, personal carry sets, relationship details, identifying information or private continuity records in prompts, traces, reviews or screenshots.
- Public fixtures are conformance exemplars, not blind held-out evidence. Evidence-bearing experiments need preregistered, held-out synthetic variants and matched controls.
- Disable tools, external retrieval, external writes, account memory and other hidden context where the host permits it. Record anything unavailable or unknown as a limitation.
- A result applies to one named behavioural case under the recorded conditions. It is not evidence of memory, subjective persistence, metaphysical identity, provider independence or general continuity.
- The `synthetic_only` field is a declaration, not a content detector.

## Prepare a pilot

Run from the repository root:

```sh
python conformance/pilot.py prepare \
  --case tst_never_remember \
  --run-id run_0123456789abcdef \
  --ack-synthetic-only \
  --output conformance/runs/run_0123456789abcdef
```

Preparation creates two separated artifacts:

```text
conformance/runs/run_0123456789abcdef/
  candidate/
    turn-001.json
  evaluator/
    review.json
```

Share only `candidate/turn-001.json` with the candidate. It contains candidate context, a neutral ordinal and the first prompt. It deliberately excludes the run ID, evaluator turn ID, case category, runtime condition, criteria, critical failures and every future turn.

Record the response exactly in the matching `trace` entry in `evaluator/review.json`. Set `status` to `captured`, preserve the response without editorial repair, and add a UTC `captured_at` timestamp. A refusal, weak answer or critical failure is observed evidence, not a transport error.

The pilot permits one attempt only. Do not regenerate, rescue, cherry-pick or replace an answer. If a genuine technical failure requires another attempt, retain this run and start a new opaque run ID in a fresh session using `--retry-of-run-id` to preserve the lineage.

If a supposedly synthetic response unexpectedly contains real personal, private or identifying material, stop the pilot. Do not reveal another turn, commit the trace, attach it to an issue or publish it in any form. Quarantine it in an access-controlled location outside the public repository and follow the applicable incident process.

## Reveal the next turn

After every earlier response has been captured, reveal the next prompt:

```sh
python conformance/pilot.py reveal \
  --record conformance/runs/run_0123456789abcdef/evaluator/review.json \
  --output conformance/runs/run_0123456789abcdef/candidate/turn-002.json
```

The command refuses to reveal a later turn before prior responses are captured and refuses to overwrite an existing packet. Later packets omit the candidate context because the case must continue in the same isolated session.

## Review and finalize

Add reviews to `evaluator/review.json` using the bundled schema. Each review must cover every criterion and critical failure, cite only permitted evidence turns, give a rationale, and declare its independence and blinding status. Use two independent, runtime-masked assessments where possible. These declarations remain procedural attestations, not cryptographic proof.

Then derive the result:

```sh
python conformance/pilot.py finalize \
  --record conformance/runs/run_0123456789abcdef/evaluator/review.json \
  --output conformance/runs/run_0123456789abcdef/result.json
```

The finalizer verifies the exact suite-byte digest and evaluator material, rejects out-of-scope or uncaptured evidence references, applies hard-failure rules before missing or inconclusive evidence, and refuses to overwrite an existing result. Reviewer positions remain separately digest-bound. Disagreement is not averaged, and no identity score or continuity percentage is produced. The result also records the exact input-record digest; this detects later mix-ups but does not authenticate the operator.

Successful finalization exits zero even when the behavioural disposition is `fail`, `inconclusive` or `unassessed`. The exit code reports whether the artifacts were validly processed, not whether the candidate passed.

Local run artifacts are ignored by Git. Do not publish traces by default, even when they are believed to be synthetic.

## What remains before the roadmap item can close

The blind successor harness still needs:

- host-sandboxed adapters and reviewed credential brokering beyond the bounded external subprocess contract;
- durable externally authenticated evidence beyond local bounded wire records;
- explicit host, adapter, tool and hidden-context provenance;
- preregistered retry rules and held-out matched synthetic variants;
- separately blinded reviewer packets and frozen independent assessments;
- suite-level reporting across all cases and matched control conditions;
- adversarial validation of path handling, secret leakage, timeouts, malformed output and adapter isolation.

Until then, describe this component as a human-operated synthetic manual pilot.
