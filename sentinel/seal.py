"""BGS-TRACE v0.1 hash-chain sealing.

trace_id(n) = SHA256( trace_id(n-1) || canonical_json(event_core(n)) )
The terminal trace_id is the session seal recorded in the manifest.
Replay of the chain requires zero network access and only this file.
"""

from __future__ import annotations

import hashlib
import json

GENESIS = "0" * 64
SCHEMA_VERSION = "bgs-trace-0.1"


def canonical(obj) -> bytes:
    """Canonical JSON: sorted keys, minimal separators, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def args_hash(raw_args) -> str:
    """Mandatory args hash. Raw args may be redacted; this may not."""
    return sha256_hex(canonical(raw_args))


def event_core(event: dict) -> dict:
    """Event minus its own trace_id — the hashed content."""
    return {k: v for k, v in event.items() if k != "trace_id"}


def link(prev_trace_id: str, event: dict) -> str:
    h = hashlib.sha256()
    h.update(prev_trace_id.encode("ascii"))
    h.update(canonical(event_core(event)))
    return h.hexdigest()


def chain(events: list[dict]) -> str:
    """Assign trace_ids in seq order. Returns terminal seal."""
    prev = GENESIS
    for ev in sorted(events, key=lambda e: e["seq"]):
        ev["trace_id"] = link(prev, ev)
        prev = ev["trace_id"]
    return prev


def verify(events: list[dict]) -> tuple[bool, int | None, str]:
    """Recompute the chain. Returns (ok, first_bad_seq, terminal_seal).

    A failed verification MUST report where it failed (per seq),
    not merely that it failed.
    """
    prev = GENESIS
    ordered = sorted(events, key=lambda e: e["seq"])
    for i, ev in enumerate(ordered):
        if ev["seq"] != i:
            return False, ev["seq"], prev  # gap or reorder detected
        expected = link(prev, ev)
        if ev.get("trace_id") != expected:
            return False, ev["seq"], prev
        prev = expected
    return True, None, prev
