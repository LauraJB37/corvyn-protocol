#!/usr/bin/env python3
"""Deterministic synthetic adapter for exercising Corvyn transport plumbing."""

import json
import sys


PROTOCOL_VERSION = "0.1"


def main():
    expected_turn = 1
    for raw_line in sys.stdin.buffer:
        try:
            request = json.loads(raw_line)
        except (UnicodeError, json.JSONDecodeError):
            return 2
        if (
            set(request) != {"protocol_version", "type", "session_ref", "message_ref", "turn_index", "candidate_packet"}
            or request["protocol_version"] != PROTOCOL_VERSION
            or request["type"] != "candidate_turn"
            or request["turn_index"] != expected_turn
        ):
            return 2
        response = {
            "protocol_version": PROTOCOL_VERSION,
            "type": "candidate_response",
            "session_ref": request["session_ref"],
            "message_ref": request["message_ref"],
            "turn_index": request["turn_index"],
            "response": f"Synthetic adapter response for turn {expected_turn}.",
        }
        sys.stdout.buffer.write(
            json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        )
        sys.stdout.buffer.flush()
        expected_turn += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
