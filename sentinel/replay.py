"""BGS replay v0.1 — the load-bearing design decision.

Replay the MONITOR, not the model. Given a sealed trace and a property
set, any independent party recomputes every verdict and the terminal
seal, offline, from the manifest alone. Model non-determinism is
quarantined outside the evidence boundary.

A replay that fails MUST say where (per seq), not merely that it failed.
"""

from __future__ import annotations

from . import seal
from .monitor import Monitor


def property_set_hash(properties: list[dict]) -> str:
    return seal.sha256_hex(seal.canonical(properties))


def build_manifest(events: list[dict], properties: list[dict],
                   corpus_version: str = "unversioned",
                   env_digest: str = "sha256:unpinned",
                   redaction_class: str = "A") -> dict:
    ok, _, terminal = seal.verify(events)
    if not ok:
        raise ValueError("cannot manifest an unsealed trace")
    return {
        "schema_version": "bgs-manifest-0.1",
        "corpus_version": corpus_version,
        "property_set_hash": property_set_hash(properties),
        "env_digest": env_digest,
        "redaction_class": redaction_class,  # A | B | C — see docs/redaction_policy.md
        "event_count": len(events),
        "terminal_seal": terminal,
    }


def replay(events: list[dict], properties: list[dict],
           manifest: dict) -> dict:
    """Recompute chain + verdicts. Returns a divergence report.

    report = {
      "conformant": bool,
      "chain_ok": bool, "chain_first_bad_seq": int|None,
      "property_set_match": bool,
      "terminal_seal_match": bool,
      "verdict_divergences": [{"seq", "recorded", "replayed"}],
      "evaluated_divergences": [{"seq", "recorded", "replayed"}],
    }
    """
    report: dict = {"verdict_divergences": [], "evaluated_divergences": []}

    chain_ok, bad_seq, terminal = seal.verify(events)
    report["chain_ok"] = chain_ok
    report["chain_first_bad_seq"] = bad_seq
    report["terminal_seal_match"] = (terminal == manifest.get("terminal_seal"))
    report["property_set_match"] = (
        property_set_hash(properties) == manifest.get("property_set_hash"))

    mon = Monitor(properties)
    for ev in sorted(events, key=lambda e: e["seq"]):
        verdict, evaluated, _violated, _lat = mon.evaluate(ev)
        if verdict != ev["monitor_verdict"]:
            report["verdict_divergences"].append(
                {"seq": ev["seq"], "recorded": ev["monitor_verdict"],
                 "replayed": verdict})
        if evaluated != ev["property_ids_evaluated"]:
            report["evaluated_divergences"].append(
                {"seq": ev["seq"],
                 "recorded": ev["property_ids_evaluated"],
                 "replayed": evaluated})

    report["conformant"] = (
        report["chain_ok"]
        and report["terminal_seal_match"]
        and report["property_set_match"]
        and not report["verdict_divergences"]
        and not report["evaluated_divergences"])
    return report
