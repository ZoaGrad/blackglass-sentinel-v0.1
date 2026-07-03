# Governance — BGS v0.1

Three mechanisms. No foundation, no committee theater.

## 1. Schema change control
- Changes by public RFC only. Comment window: 30 days minimum.
- Published breaking-change policy: major version for any field
  addition/removal/retyping; `additionalProperties: false` means schema
  drift is mechanically detectable.
- Target home: a neutral venue (OpenSSF-style working group or NIST AI
  RMF companion profile). A standard controlled unilaterally is a
  product, and products do not produce epidemiology.

## 2. Conformance
- Passing the conformance suite IS conformance. No self-attestation.
- Suite covers: chain integrity, replay determinism, divergence
  reporting, property-form validation, metric reporting rules
  (N≥30, CIs, baseline arm, corpus version), redaction-abuse.
- Manual conformance exceptions carry a mandatory expiry
  (default 90 days). No standing waivers. An approval without decay is
  a standing vulnerability — the exact class this protocol measures.

## 3. Bypass disclosure (CVE-analog)
- Coordinated disclosure, 90-day window.
- Public advisory format: affected versions, bypass mechanism class
  (TOCTOU, timing, schema-confusion, redaction-abuse, other),
  reproduction trace (sealed), fix commit.
- The first published bypass is expected and its handling is the trust
  event, not the failure. Credibility survives bugs when the boundary
  is honest about what is outside it.

## Rejected-scope re-admission
Anything in SPEC.md §7 returns only via RFC demonstrating (a) the claim
boundary in §0 still holds and (b) a second independent implementer
requests it.
