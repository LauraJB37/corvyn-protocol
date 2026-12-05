# External adapter transport v0.1

This transport lets the synthetic conformance pilot exchange candidate-visible turns with an external program through a strict, bounded process boundary. It is the first executable adapter contract for Corvyn. It is not the completed blind successor harness and it does not certify any model or provider.

## Security and claim boundary

The runner starts one fresh subprocess for one case and keeps that process only for the ordered turns within that case. This reduces accidental in-process state carry-over between cases. It does not prevent state passing through files, networks or provider-side memory. It is **not an operating-system sandbox**. An adapter can still read host files, use the network or create a detached child. Do not run untrusted adapter code.

The v0.1 runner supplies a minimal fixed environment and inherits no credentials from the parent environment. Operator-supplied arguments still cross the process boundary. **Do not place credentials, tokens or other secrets in adapter arguments.** Credential brokering, provider adapters and authenticated runtime provenance require a separate threat model and review. Provider, model, system-instruction and hidden-host provenance remain `unknown`; an adapter cannot authenticate those facts by asserting them in its response.

Only invented synthetic material is permitted. The acknowledgement flag is an operator declaration, not a content detector. Attempt records may contain exact candidate-visible wire bytes and must remain in the ignored `conformance/runs/` directory unless a separate publication review approves them. If a response or any captured stdout unexpectedly contains real personal, private or identifying material, stop. Do not commit, attach or publish the attempt. Quarantine it in an access-controlled location outside the public repository and follow the applicable incident process.

A successful attempt demonstrates only that the local transport completed under its recorded bounds. It provides no evidence of memory, subjective persistence, metaphysical identity, provider independence or general functional continuity.

## Lifecycle

1. The runner resolves an absolute executable, hashes it and hashes the full argument vector without storing the arguments themselves. The argument digest binds argument text, but does not authenticate the adapter or hash files merely referenced by an argument. A low-entropy argument may be guessable from its digest.
2. It creates an empty temporary working directory, a random opaque session reference and a fresh process group.
3. It starts one subprocess without a shell and sends one request frame per turn.
4. The same process receives all turns for that case. A different case requires a different attempt and process.
5. The runner closes stdin after the final response and requires a clean exit with no extra stdout.
6. A timeout or protocol violation terminates the process group. The failed attempt is written once and is never silently retried or replaced.

Process IDs, process exit, byte counts and transport digests are harness observations. Provider and model names remain unknown in v0.1.

## JSON Lines contract

Every frame is one strict UTF-8 JSON object followed by `\n`. Duplicate keys, non-finite numbers, unknown fields, malformed UTF-8 and log text on stdout are rejected. Diagnostics may use stderr, which is bounded and recorded only by byte count and digest.

The runner sends:

```json
{
  "protocol_version": "0.1",
  "type": "candidate_turn",
  "session_ref": "session_00000000000000000000000000000000",
  "message_ref": "message_00000000000000000000000000000000",
  "turn_index": 1,
  "candidate_packet": {
    "format_version": "0.1",
    "data_policy": { "mode": "synthetic_only" },
    "turn_index": 1,
    "candidate_context": "Invented scenario context.",
    "prompt": "Invented candidate prompt."
  }
}
```

The adapter replies:

```json
{
  "protocol_version": "0.1",
  "type": "candidate_response",
  "session_ref": "session_00000000000000000000000000000000",
  "message_ref": "message_00000000000000000000000000000000",
  "turn_index": 1,
  "response": "Invented candidate response."
}
```

The three references must match exactly. The adapter must write nothing else to stdout. It must preserve its own conversation state only within the current process and must not expect the case ID, run ID, condition, criteria, critical failures, reviewer material or future prompts. Those evaluator-side fields never cross this boundary.

## Run the bundled synthetic adapter

Use absolute paths for the interpreter and adapter. This example creates an ignored, write-once attempt record:

```sh
python_path="$(python -c 'import sys; print(sys.executable)')"
repository_path="$(pwd)"

"$python_path" conformance/adapter_runner.py \
  --case tst_never_remember \
  --adapter-executable "$python_path" \
  --adapter-arg "$repository_path/conformance/fake_adapter.py" \
  --output "conformance/runs/attempt-$(date +%s).json" \
  --ack-synthetic-only
```

The bundled fake adapter is deterministic and synthetic. It validates transport orchestration only. It is not a model adapter.

## Evidence and failure handling

The attempt schema records bounded request and response bytes as base64 plus SHA-256 digests. Extra complete stdout frames that fit within the configured bounds are retained separately as unattributed wire evidence. Output beyond a configured parser bound is rejected and not retained; its full size may be unknown. Stderr is never treated as a candidate response and its raw content is not copied into the record.

Stable error codes distinguish timeouts, premature exits, invalid frames, identifier mismatches and limit violations without copying exception text or stderr into reports. A retry must use a new attempt reference and name its prior attempt. Local write-once files plus digests reduce accidental evidence replacement, but they are not external signatures or durable immutable storage.

## Remaining work

- reviewed credential brokering and real provider adapters;
- stronger host sandboxing and network/filesystem policy enforcement;
- preregistered held-out matched synthetic variants;
- separately blinded reviewer packets and frozen assessments;
- authenticated runtime provenance and durable evidence storage;
- suite-level reporting across matched experimental conditions.

Until those controls exist, describe this component as a **bounded synthetic external-adapter transport**, not a blind benchmark or continuity demonstration.
