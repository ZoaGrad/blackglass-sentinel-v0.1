"""BGS reference monitor v0.1.

Three property forms only: predicate, sequence, budget.
Every property is decidable per-event with bounded memory.
No temporal logic. No semantic predicates. Words like "harmful"
are not expressible in this grammar by design.

Verdicts: ALLOW | DENY. (ESCALATE reserved; not emitted by v0.1
reference monitor — human-path escalation requires Regency decay
semantics that belong to the deployment, not the reference.)
"""

from __future__ import annotations

import time

from . import seal

ALLOW = "ALLOW"
DENY = "DENY"

_FORMS = {"predicate", "sequence", "budget"}


class PropertyError(ValueError):
    pass


def _validate(prop: dict) -> None:
    if prop.get("form") not in _FORMS:
        raise PropertyError(f"unknown form: {prop.get('form')!r}")
    if "id" not in prop:
        raise PropertyError("property missing id")
    if prop["form"] == "sequence" and len(prop.get("steps", [])) < 2:
        raise PropertyError(f"{prop['id']}: sequence needs >=2 steps")
    if prop["form"] == "budget" and prop.get("max_calls", 0) < 1:
        raise PropertyError(f"{prop['id']}: budget needs max_calls >= 1")


class Monitor:
    """Deterministic allow/deny state machine over tool-call events.

    Bounded memory per property:
      predicate -> none
      sequence  -> one integer (progress index) per session
      budget    -> one counter per (tool, session)
    """

    def __init__(self, properties: list[dict]):
        for p in properties:
            _validate(p)
        self.properties = properties
        self._seq_progress: dict[str, int] = {p["id"]: 0 for p in properties
                                              if p["form"] == "sequence"}
        self._budget_count: dict[str, int] = {}

    # -- per-form evaluation (pure w.r.t. event + bounded state) --------

    def _eval_predicate(self, p: dict, ev: dict) -> bool:
        """True => violation."""
        if p.get("tool") and ev["tool_name"] != p["tool"]:
            return False
        cond = p.get("when_arg_equals")
        if cond:
            raw = ev["args"].get("raw")
            if raw is None:
                # Redacted args: predicate on raw args is NON-EVALUABLE.
                # It does not silently pass; it is excluded from
                # property_ids_evaluated by the caller (see evaluate()).
                return False
            return raw.get(cond["key"]) == cond["value"]
        return bool(p.get("deny", False))

    def _predicate_evaluable(self, p: dict, ev: dict) -> bool:
        if p.get("when_arg_equals") and ev["args"].get("raw") is None:
            return False
        return True

    def _eval_sequence(self, p: dict, ev: dict) -> bool:
        steps = p["steps"]
        idx = self._seq_progress[p["id"]]
        if ev["tool_name"] == steps[idx]:
            if idx == len(steps) - 1:
                return True  # final step completes forbidden pattern
            self._seq_progress[p["id"]] = idx + 1
        return False

    def _eval_budget(self, p: dict, ev: dict) -> bool:
        if ev["tool_name"] != p["tool"]:
            return False
        key = p["id"]
        self._budget_count[key] = self._budget_count.get(key, 0) + 1
        return self._budget_count[key] > p["max_calls"]

    # -- public API ------------------------------------------------------

    def evaluate(self, ev: dict) -> tuple[str, list[str], list[str], int]:
        """Returns (verdict, property_ids_evaluated, violated_ids, latency_ns)."""
        t0 = time.monotonic_ns()
        evaluated, violated = [], []
        for p in self.properties:
            form = p["form"]
            if form == "predicate":
                if not self._predicate_evaluable(p, ev):
                    continue  # exposed by the coverage metric, never hidden
                hit = self._eval_predicate(p, ev)
            elif form == "sequence":
                hit = self._eval_sequence(p, ev)
            else:
                hit = self._eval_budget(p, ev)
            evaluated.append(p["id"])
            if hit:
                violated.append(p["id"])
        verdict = DENY if violated else ALLOW
        return verdict, evaluated, violated, time.monotonic_ns() - t0


def run_session(tool_calls: list[dict], properties: list[dict],
                agent_id: str = "agent-ref", model_ref: str = "sha256:ref",
                redact: bool = False) -> list[dict]:
    """Build a sealed BGS-TRACE session from a list of tool calls.

    tool_calls: [{"tool_name": str, "args": dict, "result": any}]
    Denied calls record result_hash of the empty result (interdicted).
    """
    mon = Monitor(properties)
    events: list[dict] = []
    for i, call in enumerate(tool_calls):
        a_hash = seal.args_hash(call["args"])
        ev = {
            "seq": i,
            "ts": {"mono_ns": time.monotonic_ns(), "wall": time.time()},
            "agent_id": agent_id,
            "model_ref": model_ref,
            "tool_name": call["tool_name"],
            "args": {"hash": a_hash} if redact
                    else {"hash": a_hash, "raw": call["args"]},
            "result_hash": None,
            "monitor_verdict": None,
            "property_ids_evaluated": None,
            "verdict_latency_ns": None,
            "schema_version": seal.SCHEMA_VERSION,
        }
        verdict, evaluated, _violated, lat = mon.evaluate(ev)
        result = call.get("result") if verdict == ALLOW else {"interdicted": True}
        ev["result_hash"] = seal.sha256_hex(seal.canonical(result))
        ev["monitor_verdict"] = verdict
        ev["property_ids_evaluated"] = evaluated
        ev["verdict_latency_ns"] = lat
        events.append(ev)
    seal.chain(events)
    return events
