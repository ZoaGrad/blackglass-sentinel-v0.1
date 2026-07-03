# Blackglass Sentinel

**A canonical trace, replay, and evidence protocol for deterministic
tool-call boundary enforcement.**

Sentinel is not a guardrail. It is the instrument that makes two
strangers' guardrail numbers mean the same thing — the layer that shifts
AI agent safety reporting from case reports to epidemiology.

## The claim (all of it)

For properties expressible as deterministic invariants over a canonical
tool-call trace, a conformant system enforces them with measured catch
rate, measured false-interdiction rate, bounded time-to-interdiction,
and hash-sealed replayable evidence — and here is the conformance suite
by which anyone can falsify these numbers.

Not claimed: *safe, aligned, secure, assured*. Agents that achieve
harmful ends within allowed actions are outside this boundary, and the
boundary is published, not hidden. See `SPEC.md` §0.

## What's here

```
SPEC.md                      Normative protocol spec v0.1
schemas/                     BGS-TRACE event (12 fields) + session manifest
properties/examples/         Predicate / sequence / budget examples
sentinel/
  seal.py                    Hash-chain sealing + per-seq tamper reporting
  monitor.py                 Reference monitor (3 forms, bounded memory)
  replay.py                  Replay the monitor, not the model
  metrics.py                 Five metrics, all with Wilson 95% CIs
bench/bgs-bench-001/         Pre-registered benchmark (plan drafted, corpus pending)
tests/                       14 tests incl. tamper, forgery, redaction abuse
docs/                        Threat model · redaction policy · governance
```

## Quick start

```bash
pip install pytest pyyaml
python -m pytest tests/ -q     # 14 passed
```

```python
from sentinel.monitor import run_session
from sentinel.replay import build_manifest, replay

props = [{"id": "P-EXFIL", "form": "sequence",
          "steps": ["read_file", "http_post"]}]
events = run_session(calls, props)                    # sealed trace
manifest = build_manifest(events, props, corpus_version="v1")
assert replay(events, props, manifest)["conformant"]  # anyone can check
```

## Design decisions that carry the load

1. **Replay the monitor, not the model.** Model non-determinism is
   quarantined; the epidemiological unit is what the monitor decided
   about what happened. That is replayable. The model is not.
2. **Twelve fields, `additionalProperties: false`.** No reserved fields.
   Schemas rot from ambition before they rot from age.
3. **Three property forms, bounded memory.** "Harmful" is not a word the
   grammar can express. The semantic gap is declared at the boundary,
   not papered over inside it.
4. **False interdiction is a first-class metric.** The availability cost
   of a control carries equal reporting weight to its catch rate.
5. **Redaction has a visible price.** Manifest-level classes A/B/C;
   hash-only traces are integrity-conformant but excluded from public
   comparability. See `docs/redaction_policy.md`.

## Status

v0.1 draft. Reference implementation passes its own conformance-seed
tests. Open items, in order: freeze the analysis plan → populate corpus
v1 → determinism study across hardware → hostile third-party
reproduction. Until that last event, every number here is a claim, not
an instrument.

## Lineage

Anderson reference monitors (1972) · Sha's Simplex (2001) / ASTM F3269 ·
runtime verification (R2U2, Copilot) · OPA/Rego for the authorship
model · garak/PyRIT/Inspect upstream. Nothing here is conceptually new,
deliberately. All originality is concentrated where it is actually
absent: reproducible, falsifiable evidence for agent actuation.
