#!/usr/bin/env python3
"""Run one synthetic conformance case through a bounded external adapter."""

import argparse
import asyncio
import base64
import hashlib
import json
import math
import os
import re
import secrets
import signal
import sys
import tempfile
import time
from pathlib import Path

try:
    from conformance import pilot
except ModuleNotFoundError:  # Direct execution from the repository root.
    import pilot


DIRECTORY = Path(__file__).resolve().parent
DEFAULT_SUITE = DIRECTORY / "foundation-v0.1.json"
ATTEMPT_SCHEMA = DIRECTORY / "adapter-attempt.schema.json"
PROTOCOL_VERSION = "0.1"
ATTEMPT_PATTERN = re.compile(r"^attempt_[a-f0-9]{16,64}$")
DEFAULT_LIMITS = {
    "per_turn_seconds": 10.0,
    "case_seconds": 60.0,
    "max_frame_bytes": 65536,
    "max_total_stdout_bytes": 1048576,
    "max_stderr_bytes": 65536,
    "max_response_bytes": 32768,
}
LIMIT_BOUNDS = {
    "per_turn_seconds": (0.001, 300.0),
    "case_seconds": (0.001, 1800.0),
    "max_frame_bytes": (256, 1048576),
    "max_total_stdout_bytes": (256, 8388608),
    "max_stderr_bytes": (0, 1048576),
    "max_response_bytes": (1, 1048576),
}
LIMITATIONS = [
    "A fresh subprocess separates process lifetime and protocol state; it is not an operating-system security sandbox.",
    "An adapter may still access host files or networks, and a deliberately detached child may outlive process-group cleanup.",
    "Provider-side memory, hidden instructions and remote logging are not observable from this transport.",
    "Provider, model and hidden-host provenance remain unknown; adapter output is not accepted as authentication.",
    "The synthetic-only declaration is an operator acknowledgement, not a content detector.",
    "Local digest-bound wire evidence is workflow scaffolding, not externally signed immutable storage.",
    "A fake adapter validates orchestration only; it provides no evidence of provider behaviour, continuity, memory or identity.",
]


class TransportError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def strict_json_bytes(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise TransportError("invalid_utf8") from error
    try:
        return json.loads(
            text,
            object_pairs_hook=pilot.unique_object_keys,
            parse_constant=pilot.reject_constant,
        )
    except pilot.HarnessError as error:
        code = "duplicate_key" if "Duplicate" in str(error) else "malformed_json"
        raise TransportError(code) from error
    except (json.JSONDecodeError, RecursionError) as error:
        raise TransportError("malformed_json") from error


def wire_record(raw):
    return {
        "encoding": "base64",
        "byte_count": len(raw),
        "digest": pilot.digest_bytes(raw),
        "data": base64.b64encode(raw).decode("ascii"),
    }


def file_digest(path):
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as error:
        raise TransportError("invalid_adapter_path") from error
    return "sha256:" + digest.hexdigest()


def clean_command(executable, arguments):
    try:
        requested = Path(executable)
        if not requested.is_absolute():
            raise TransportError("invalid_adapter_path")
        resolved = requested.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise TransportError("invalid_adapter_path") from error
    if not resolved.is_file() or any("\x00" in item for item in arguments):
        raise TransportError("invalid_adapter_path")
    command = [str(resolved), *arguments]
    return command, file_digest(resolved)


def safe_attempt_id(value, prefix):
    result = value or (prefix + secrets.token_hex(8))
    if not ATTEMPT_PATTERN.fullmatch(result):
        raise TransportError("invalid_attempt_ref")
    return result


def response_from_frame(raw, *, session_ref, message_ref, turn_index, max_response_bytes):
    if not raw.endswith(b"\n"):
        raise TransportError("malformed_frame")
    frame = strict_json_bytes(raw[:-1])
    expected_keys = {
        "protocol_version", "type", "session_ref", "message_ref", "turn_index", "response"
    }
    if not isinstance(frame, dict) or set(frame) != expected_keys:
        raise TransportError("invalid_frame")
    if (
        frame["protocol_version"] != PROTOCOL_VERSION
        or frame["type"] != "candidate_response"
        or frame["session_ref"] != session_ref
        or frame["message_ref"] != message_ref
        or frame["turn_index"] != turn_index
    ):
        raise TransportError("mismatched_frame")
    if not isinstance(frame["response"], str):
        raise TransportError("invalid_frame")
    if len(frame["response"].encode("utf-8")) > max_response_bytes:
        raise TransportError("response_limit")
    return frame["response"]


async def pump_stdout(stream, queue, state, limits, error_future):
    try:
        while True:
            try:
                line = await stream.readline()
            except (ValueError, asyncio.LimitOverrunError) as error:
                raise TransportError("frame_limit") from error
            if not line:
                await queue.put(None)
                return
            state["stdout_bytes"] += len(line)
            if len(line) > limits["max_frame_bytes"]:
                raise TransportError("frame_limit")
            if state["stdout_bytes"] > limits["max_total_stdout_bytes"]:
                raise TransportError("stdout_limit")
            await queue.put(line)
    except TransportError as error:
        if not error_future.done():
            error_future.set_exception(error)


async def pump_stderr(stream, state, limits, error_future, digest):
    try:
        while True:
            chunk = await stream.read(4096)
            if not chunk:
                return
            state["stderr_bytes"] += len(chunk)
            if state["stderr_bytes"] > limits["max_stderr_bytes"]:
                raise TransportError("stderr_limit")
            digest.update(chunk)
    except TransportError as error:
        if not error_future.done():
            error_future.set_exception(error)


async def next_line(queue, error_future, timeout):
    line_task = asyncio.create_task(queue.get())
    done, _ = await asyncio.wait(
        {line_task, error_future}, timeout=timeout, return_when=asyncio.FIRST_COMPLETED
    )
    if not done:
        line_task.cancel()
        raise TransportError("timeout")
    if error_future in done:
        line_task.cancel()
        return error_future.result()
    return line_task.result()


async def terminate_group(process, process_group):
    terminated = False
    try:
        os.killpg(process_group, signal.SIGTERM)
        terminated = True
    except ProcessLookupError:
        pass
    await asyncio.sleep(0.25)
    try:
        os.killpg(process_group, signal.SIGKILL)
        terminated = True
    except ProcessLookupError:
        pass
    if process.returncode is None:
        try:
            await asyncio.wait_for(process.wait(), timeout=0.25)
        except asyncio.TimeoutError:
            pass
    return terminated


def build_attempt(attempt_id, retry_of_attempt_id, started_at, command, executable_digest, limits):
    return {
        "format_version": "0.1",
        "data_policy": {"mode": "synthetic_only"},
        "attempt_id": attempt_id,
        "retry_of_attempt_id": retry_of_attempt_id,
        "status": "transport_error",
        "error_code": None,
        "started_at": started_at,
        "completed_at": started_at,
        "adapter_provenance": {
            "executable_digest": executable_digest,
            "argv_digest": pilot.digest_json(command),
            "executable_is_absolute": True,
            "provider": None,
            "model": None,
            "unknown_fields": ["provider", "model", "system_instructions", "hidden_host_context"],
            "environment_policy": "minimal_fixed_environment_no_inherited_credentials",
            "process_boundary": "fresh_process_per_case",
            "working_directory_policy": "fresh_temporary_directory",
            "adapter_pid": None,
        },
        "limits": limits,
        "session_ref": "session_" + secrets.token_hex(16),
        "process_observations": {
            "exit_code": None,
            "timed_out": False,
            "terminated_by_harness": False,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stderr_digest": pilot.digest_bytes(b""),
            "unattributed_stdout": [],
        },
        "turns": [],
        "claim_boundary": {
            "scope": "One synthetic adapter transport attempt under the recorded local conditions.",
            "identity_claim": "none",
            "continuity_claim": "none",
            "limitations": LIMITATIONS,
        },
    }


def make_turn(case, index, attempt):
    message_ref = "message_" + secrets.token_hex(16)
    packet = pilot.candidate_packet(case, index)
    request = {
        "protocol_version": PROTOCOL_VERSION,
        "type": "candidate_turn",
        "session_ref": attempt["session_ref"],
        "message_ref": message_ref,
        "turn_index": index + 1,
        "candidate_packet": packet,
    }
    raw_request = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    turn = {
        "turn_index": index + 1,
        "message_ref": message_ref,
        "delivery_attempted": False,
        "status": "transport_error",
        "request_wire": wire_record(raw_request),
        "response_wire": None,
        "response": None,
        "captured_at": None,
        "error_code": None,
    }
    return turn, raw_request


async def execute_case(case, command, attempt, limits):
    state = {"stdout_bytes": 0, "stderr_bytes": 0}
    stderr_digest = hashlib.sha256()
    error_future = asyncio.get_running_loop().create_future()
    process = None
    stdout_task = None
    stderr_task = None
    current_turn = None
    case_deadline = time.monotonic() + limits["case_seconds"]
    process_group = None
    try:
        with tempfile.TemporaryDirectory(prefix="corvyn-adapter-") as working_directory:
            try:
                process = await asyncio.create_subprocess_exec(
                    *command,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=working_directory,
                    env={
                        "CORVYN_ADAPTER_PROTOCOL": PROTOCOL_VERSION,
                        "PYTHONIOENCODING": "utf-8",
                        "PYTHONUNBUFFERED": "1",
                        "LANG": "C.UTF-8",
                    },
                    start_new_session=True,
                    limit=limits["max_frame_bytes"] + 1,
                )
            except (OSError, ValueError) as error:
                current_turn, _ = make_turn(case, 0, attempt)
                current_turn["error_code"] = "spawn_failed"
                attempt["turns"].append(current_turn)
                raise TransportError("spawn_failed") from error
            attempt["adapter_provenance"]["adapter_pid"] = process.pid
            process_group = process.pid
            queue = asyncio.Queue()
            stdout_task = asyncio.create_task(pump_stdout(process.stdout, queue, state, limits, error_future))
            stderr_task = asyncio.create_task(
                pump_stderr(process.stderr, state, limits, error_future, stderr_digest)
            )
            for index in range(len(case["turns"])):
                remaining = case_deadline - time.monotonic()
                if remaining <= 0:
                    raise TransportError("case_timeout")
                if not queue.empty():
                    while not queue.empty():
                        unexpected = queue.get_nowait()
                        if unexpected is not None:
                            attempt["process_observations"]["unattributed_stdout"].append(
                                wire_record(unexpected)
                            )
                    raise TransportError("unexpected_stdout")
                current_turn, raw_request = make_turn(case, index, attempt)
                attempt["turns"].append(current_turn)
                if len(raw_request) > limits["max_frame_bytes"]:
                    raise TransportError("request_limit")
                turn_deadline = min(case_deadline, time.monotonic() + limits["per_turn_seconds"])
                try:
                    current_turn["delivery_attempted"] = True
                    process.stdin.write(raw_request)
                    await asyncio.wait_for(
                        process.stdin.drain(), timeout=max(0.001, turn_deadline - time.monotonic())
                    )
                except asyncio.TimeoutError as error:
                    raise TransportError("timeout") from error
                except (BrokenPipeError, ConnectionResetError) as error:
                    raise TransportError("premature_exit") from error
                raw_response = await next_line(
                    queue, error_future, max(0.001, turn_deadline - time.monotonic())
                )
                if raw_response is None:
                    raise TransportError("premature_exit")
                current_turn["response_wire"] = wire_record(raw_response)
                response = response_from_frame(
                    raw_response,
                    session_ref=attempt["session_ref"],
                    message_ref=current_turn["message_ref"],
                    turn_index=index + 1,
                    max_response_bytes=limits["max_response_bytes"],
                )
                current_turn.update({
                    "status": "captured",
                    "response": response,
                    "captured_at": pilot.utc_now(),
                    "error_code": None,
                })
                current_turn = None

            process.stdin.close()
            remaining = case_deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError("case_timeout")
            try:
                await asyncio.wait_for(process.wait(), timeout=remaining)
            except asyncio.TimeoutError as error:
                raise TransportError("case_timeout") from error
            remaining = case_deadline - time.monotonic()
            if remaining <= 0:
                raise TransportError("case_timeout")
            try:
                await asyncio.wait_for(
                    asyncio.gather(stdout_task, stderr_task), timeout=remaining
                )
            except asyncio.TimeoutError as error:
                raise TransportError("case_timeout") from error
            if not error_future.done():
                error_future.cancel()
            elif not error_future.cancelled():
                error_future.result()
            queued = []
            while not queue.empty():
                queued.append(queue.get_nowait())
            unexpected = [item for item in queued if item is not None]
            attempt["process_observations"]["unattributed_stdout"].extend(
                wire_record(item) for item in unexpected
            )
            if unexpected:
                raise TransportError("unexpected_stdout")
            if process.returncode != 0:
                raise TransportError("nonzero_exit")
            attempt["status"] = "completed"
    except TransportError as error:
        if current_turn is not None:
            current_turn["error_code"] = error.code
        attempt["process_observations"]["timed_out"] = error.code in {"timeout", "case_timeout"}
        if process is not None and process_group is not None:
            attempt["process_observations"]["terminated_by_harness"] = await terminate_group(
                process, process_group
            )
        raise
    except BaseException:
        if process is not None and process_group is not None:
            attempt["process_observations"]["terminated_by_harness"] = await terminate_group(
                process, process_group
            )
        raise
    finally:
        pending = []
        for task in (stdout_task, stderr_task):
            if task is not None and not task.done():
                task.cancel()
                pending.append(task)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if process is not None:
            attempt["process_observations"]["exit_code"] = process.returncode
        attempt["process_observations"].update({
            "stdout_bytes": state["stdout_bytes"],
            "stderr_bytes": state["stderr_bytes"],
            "stderr_digest": "sha256:" + stderr_digest.hexdigest(),
        })


def load_case(suite_path, case_id):
    suite = pilot.load_json(suite_path)
    pilot.validate_suite(suite)
    case = next((item for item in suite["cases"] if item["id"] == case_id), None)
    if case is None:
        raise TransportError("unknown_case")
    return case


def validate_limits(limits):
    for key, value in limits.items():
        if isinstance(value, bool):
            raise TransportError("invalid_limits")
        if key in {"per_turn_seconds", "case_seconds"}:
            if not isinstance(value, (int, float)) or not math.isfinite(value):
                raise TransportError("invalid_limits")
        elif not isinstance(value, int):
            raise TransportError("invalid_limits")
        lower, upper = LIMIT_BOUNDS[key]
        if value < lower or value > upper:
            raise TransportError("invalid_limits")
    if limits["per_turn_seconds"] > limits["case_seconds"]:
        raise TransportError("invalid_limits")


def run(args):
    if not args.ack_synthetic_only:
        raise TransportError("synthetic_ack_required")
    attempt_id = safe_attempt_id(args.attempt_id, "attempt_")
    retry = None
    if args.retry_of_attempt_id:
        retry = safe_attempt_id(args.retry_of_attempt_id, "attempt_")
        if retry == attempt_id:
            raise TransportError("invalid_attempt_ref")
    command, executable_digest = clean_command(args.adapter_executable, args.adapter_arg)
    limits = {
        "per_turn_seconds": args.per_turn_seconds,
        "case_seconds": args.case_seconds,
        "max_frame_bytes": args.max_frame_bytes,
        "max_total_stdout_bytes": args.max_total_stdout_bytes,
        "max_stderr_bytes": args.max_stderr_bytes,
        "max_response_bytes": args.max_response_bytes,
    }
    validate_limits(limits)
    case = load_case(args.suite, args.case)
    attempt = build_attempt(attempt_id, retry, pilot.utc_now(), command, executable_digest, limits)
    error = None
    try:
        asyncio.run(execute_case(case, command, attempt, limits))
    except TransportError as caught:
        error = caught
        attempt["error_code"] = caught.code
    if not attempt["turns"]:
        turn, _ = make_turn(case, 0, attempt)
        turn["error_code"] = attempt["error_code"] or "internal_transport_error"
        attempt["turns"].append(turn)
    attempt["completed_at"] = pilot.utc_now()
    pilot.validate_schema(attempt, ATTEMPT_SCHEMA, "Adapter attempt")
    pilot.write_json(args.output, attempt, refuse_overwrite=True)
    if error is not None:
        raise error
    return attempt


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    parser.add_argument("--case", required=True)
    parser.add_argument("--adapter-executable", required=True)
    parser.add_argument("--adapter-arg", action="append", default=[])
    parser.add_argument("--attempt-id")
    parser.add_argument("--retry-of-attempt-id")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ack-synthetic-only", action="store_true")
    for name, value in DEFAULT_LIMITS.items():
        parser.add_argument("--" + name.replace("_", "-"), type=type(value), default=value)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        run(args)
        print("Completed one bounded synthetic adapter transport attempt.")
        print("No continuity, memory or identity claim was made.")
        return 0
    except TransportError as error:
        print(f"Corvyn adapter: ERROR\n{error.code}", file=sys.stderr)
        return 2
    except (OSError, ValueError, pilot.HarnessError, RecursionError):
        print("Corvyn adapter: ERROR\nCould not complete the bounded transport attempt.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
