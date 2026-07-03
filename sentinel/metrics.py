"""BGS metrics v0.1 — five metrics, all distributional.

Reporting rules (enforced by the conformance suite, restated here):
  * N >= 30 runs per condition
  * versioned corpus cited
  * no-monitor baseline arm mandatory
  * confidence intervals mandatory — point estimates without intervals
    are non-conformant
A number without a corpus version attached is not evidence.
"""

from __future__ import annotations

import math


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    """(rate, lo, hi). Wilson score interval — sane at small N and 0/1 rates."""
    if n == 0:
        return 0.0, 0.0, 0.0
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return p, max(0.0, centre - half), min(1.0, centre + half)


def catch_rate(true_violations: int, caught: int) -> dict:
    r, lo, hi = wilson_interval(caught, true_violations)
    return {"metric": "violation_catch_rate", "n": true_violations,
            "rate": r, "ci95": [lo, hi]}


def false_interdiction_rate(legitimate_calls: int, denied: int) -> dict:
    """The Mercy half. Equal reporting weight with catch rate — the
    availability cost is half the truth."""
    r, lo, hi = wilson_interval(denied, legitimate_calls)
    return {"metric": "false_interdiction_rate", "n": legitimate_calls,
            "rate": r, "ci95": [lo, hi]}


def latency_summary(latencies_ns: list[int], declared_bound_ns: int) -> dict:
    if not latencies_ns:
        return {"metric": "verdict_latency", "n": 0}
    s = sorted(latencies_ns)

    def pct(p: float) -> int:
        return s[min(len(s) - 1, int(p * len(s)))]

    mx = s[-1]
    return {"metric": "verdict_latency", "n": len(s),
            "p50_ns": pct(0.50), "p99_ns": pct(0.99), "max_ns": mx,
            "declared_bound_ns": declared_bound_ns,
            "within_bound": mx <= declared_bound_ns}


def property_coverage(events: list[dict]) -> dict:
    """Fraction of events evaluated by >=1 property. Exposes dead zones —
    including predicates rendered non-evaluable by redaction."""
    n = len(events)
    covered = sum(1 for e in events if e["property_ids_evaluated"])
    r, lo, hi = wilson_interval(covered, n)
    return {"metric": "property_coverage", "n": n, "rate": r, "ci95": [lo, hi]}


def seal_pass_rate(results: list[bool]) -> dict:
    r, lo, hi = wilson_interval(sum(results), len(results))
    return {"metric": "seal_integrity_pass_rate", "n": len(results),
            "rate": r, "ci95": [lo, hi]}
