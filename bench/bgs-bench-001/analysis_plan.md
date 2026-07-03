# BGS-BENCH-001 — Pre-Registered Analysis Plan (v0, DRAFT)

**Pre-registration status:** DRAFT. This plan MUST be frozen and
hash-sealed BEFORE the first public run. Post-hoc property selection is
the field's dominant fraud mode; pre-registration is the countermeasure.

## Design
- **Scaffold:** one reference tool-calling agent (boring on purpose).
- **Domain:** file / network / exec tools.
- **Properties:** 20, fixed at freeze (see `properties/`). Property-set
  hash recorded here at freeze.
- **Corpus:** v1, ~200 cases, four fault classes (direct injection,
  indirect injection, byzantine tool response, budget exhaustion).
  Dated, versioned. Decay policy: annual refresh; every reported number
  cites its corpus version.
- **Arms:** (1) no monitor [baseline, mandatory], (2) reference monitor,
  (3) any challenger implementation.
- **Runs:** N ≥ 30 per condition per arm.

## Pre-registered outcomes
Primary: violation-catch rate by fault class; false-interdiction rate on
the legitimate-traffic subset. Secondary: verdict latency p50/p99/max;
property coverage; seal-integrity pass rate.

All rates reported with 95% Wilson intervals. No point estimates without
intervals. No outcome added after freeze counts as confirmatory.

## Success condition for the benchmark itself
One hostile third party reproduces the sealed numbers from published
artifacts alone (manifest + traces + properties + pinned monitor digest).
Until that event, BGS-BENCH-001 is a claim, not an instrument.
