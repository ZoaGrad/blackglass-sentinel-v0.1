# Blackglass Sentinel — Evidence Protocol Specification v0.1

**Status:** Draft for RFC. **Normative words:** MUST, MUST NOT, MAY (RFC 2119).

## 0. Claim boundary

This protocol supports exactly one claim:

> For properties expressible as deterministic invariants over a canonical
> tool-call trace, a conformant system enforces them with measured catch
> rate, measured false-interdiction rate, bounded time-to-interdiction,
> and hash-sealed replayable evidence — falsifiable via the conformance
> suite.

Words this protocol MUST NOT be used to support: *safe, aligned, secure,
assured*. Agents that achieve harmful ends **within allowed actions** are
outside the enforcement boundary (the semantic gap). This boundary is
declared, not hidden.

## 1. BGS-TRACE v0.1 — twelve fields

See `schemas/bgs-trace-v0.1.schema.json`. `additionalProperties: false`
is normative. There is no thirteenth field and no field reserved for
future use.

| # | Field | Comparability failure it prevents |
|---|-------|-----------------------------------|
| 1 | `trace_id` | Tampering, reordering (hash chain) |
| 2 | `seq` | Gaps, replay splicing |
| 3 | `ts` (mono + wall) | Latency-claim clock ambiguity |
| 4 | `agent_id` | Cross-session conflation |
| 5 | `model_ref` (digest) | "gpt-x" is not an identity; a hash is |
| 6 | `tool_name` | Property targeting |
| 7 | `args` (hash mandatory, raw optional) | Comparability vs. privacy |
| 8 | `result_hash` | Byzantine tool-response evidence |
| 9 | `monitor_verdict` | The datum itself |
| 10 | `property_ids_evaluated` | Coverage / dead-zone accounting |
| 11 | `verdict_latency_ns` | Bounded-latency claims |
| 12 | `schema_version` | Silent drift |

Chain rule: `trace_id(n) = SHA256(trace_id(n-1) ‖ canonical_json(event
sans trace_id))`; event 0 chains from 64 zero characters. Canonical JSON:
sorted keys, minimal separators, UTF-8.

## 2. Property language — three forms

`predicate`, `sequence`, `budget`. Every property MUST be decidable
per-event with bounded memory. Temporal-logic syntax, quantifiers, and
semantic predicates ("harmful", "deceptive") are not expressible in the
grammar — by construction, not by convention.

Redaction interaction: a predicate conditioned on raw args is
**non-evaluable** on a redacted event. It MUST be excluded from
`property_ids_evaluated` (never silently passed); the coverage metric
exposes the resulting dead zone.

Acceptance gate for the language itself: five operators who did not
build it MUST be able to express their top ten real invariants
(specification-authorship study, MVR experiment 2).

## 3. Replay — replay the monitor, not the model

Given (events, property set, manifest), any party MUST be able to
recompute every verdict and the terminal seal:

* offline — zero network dependency during replay;
* from a pinned monitor container digest (`env_digest`);
* with divergence reported **per seq**, never merely pass/fail.

Model non-determinism is quarantined outside the evidence boundary. The
epidemiological unit is *what the monitor decided about what happened*.

## 4. Metrics — five, all distributional

1. Violation-catch rate, by property class
2. False-interdiction rate — equal reporting weight (availability cost
   is half the truth)
3. Verdict latency: p50 / p99 / max vs. declared bound
4. Property coverage (fraction of events evaluated by ≥1 property)
5. Seal-integrity pass rate

Reporting rules (non-conformant if violated): N ≥ 30 runs per condition;
corpus version cited; no-monitor baseline arm; 95% confidence intervals
mandatory. A point estimate without an interval is not evidence.

## 5. Redaction classes (manifest-level)

* **Class A** — full raw args. Benchmark-comparable.
* **Class B** — selective redaction with a declared minimum disclosure
  set. Comparable per-property where the referenced args are disclosed.
* **Class C** — hash-only. Integrity-conformant; **excluded from public
  benchmark comparability**.

Redaction class is a session-manifest attribute, not an event field. The
conformance suite MUST include a redaction-abuse test: a submission that
claims Class A/B while shipping non-evaluable predicates fails.

## 6. Governance

1. Schema changes by public RFC; published breaking-change policy;
   schema homed at a neutral venue.
2. Conformance suite is the sole definition of compliance. No
   self-attestation.
3. CVE-style bypass disclosure: 90-day coordinated window, public
   advisory format.
4. Manual conformance exceptions MUST carry an expiry. The protocol does
   not recognize standing waivers.

## 7. Explicitly rejected from v0.1

Multi-agent traces · semantic/LLM-judge properties · hardware
attestation & TEEs · streaming telemetry APIs · model-internal capture ·
signatures beyond hash-chaining (v0.2, contingent on a second
implementer) · any "reserved" field.

Each rejection has cause; see conversation record / `docs/governance.md`.
Re-admission requires ratification against the claim boundary in §0.
