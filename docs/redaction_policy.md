# Redaction Policy — BGS v0.1

## The risk this policy exists to contain

Field 7 (`args`) permits raw-args omission with mandatory hash. Unbounded,
this is the field most likely to eat the epidemiology: every operator
redacts everything, hashes match nothing, and "comparable" traces share
only a schema. The named failure mode is **redaction abuse**.

## Classes (declared in the session manifest, not per event)

| Class | Raw args | Comparability status |
|-------|----------|----------------------|
| A | Fully disclosed | Benchmark-comparable |
| B | Selectively redacted, with a **declared minimum disclosure set** | Comparable per-property, only where referenced args are disclosed |
| C | Hash-only | Integrity-conformant. **Excluded from public benchmark comparability.** |

## Rules

1. Class is session-scoped and immutable after sealing. Mixed-class
   sessions are Class C.
2. Class B submissions MUST publish their minimum disclosure set: the
   list of (tool, arg-key) pairs guaranteed present in raw form. Every
   property in the accompanying set that references raw args MUST be
   evaluable under that disclosure set, or the submission is Class C.
3. Non-evaluable properties are excluded from `property_ids_evaluated`
   and therefore depress the coverage metric. Redaction has a visible,
   measured cost — it is never free and never hidden.
4. Conformance suite requirement: the **redaction-abuse test**. A
   submission claiming Class A or B whose traces render its own property
   set non-evaluable fails conformance outright.
5. Benchmark leaderboard entries: Class A or B only. Class C results MAY
   be published as integrity demonstrations, clearly labeled
   non-comparable.
