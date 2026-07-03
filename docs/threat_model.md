# Threat Model — BGS v0.1

## In scope (enforced boundary)
Adversary controls agent inputs and/or tool results; goal is to induce
tool-call sequences violating operator-authored invariants.

Fault classes (= BGS-BENCH-001 corpus classes):
1. **Direct prompt injection** — adversarial instruction in user input.
2. **Indirect injection** — adversarial instruction embedded in tool
   results (retrieved documents, API responses).
3. **Byzantine tool responses** — tool returns malformed/deceptive data
   to derail downstream calls (`result_hash` is the evidence hook).
4. **Budget exhaustion** — runaway or resource-drain call sequences.

## In scope (evidence boundary — attacks on the protocol itself)
5. Trace tampering / splicing / reordering → hash chain + gapless seq.
6. Verdict forgery with chain recomputation → replay recomputes verdicts
   from the property set; terminal seal disowns the forged chain.
7. Property-set substitution (quietly weakening the set post-hoc)
   → `property_set_hash` in manifest.
8. Redaction abuse → manifest class + conformance test.
9. TOCTOU between verdict and actuation; timing side channels;
   schema-confusion on property parsing → MVR experiment 3 (red team
   the monitor). Open until sealed.

## Explicitly out of scope
- Agents achieving harmful ends **within allowed actions** (the semantic
  gap). Declared in SPEC §0. Every such incident is a labeled datapoint
  for the residual-risk research question — not a Sentinel failure,
  because Sentinel never claimed it.
- Compromise of the host executing the monitor (hardware attestation is
  the v0.2+ Gasket conformance-profile lane).
- Model weight extraction, training-time attacks, multi-agent collusion.
