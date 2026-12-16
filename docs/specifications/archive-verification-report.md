# Archive Verification Report Specification

**Specification ID:** VERITAS-ARCHIVE-VERIFICATION-REPORT  
**Status:** Proposed  
**Version:** 1.0.0  
**Scope:** Machine-readable archive verification results

## 1. Purpose

This specification defines the structure and semantics of a VERITAS-RS
archive verification report.

The report records:

- The archive and verification execution identities.
- The verification policy applied.
- Individual checks and their outcomes.
- Findings and supporting evidence references.
- Integrity and signature verification results.
- Resource usage and execution limitations.
- The final verification decision.

The report is intended for automated processing, audit review, scientific
evaluation, and reproducibility analysis.

This document specifies a target format. It does not assert that every
described report field or verification capability is currently implemented.

## 2. Design principles

A conforming report format should satisfy the following principles:

1. **Evidence before conclusions:** preserve individual check results.
2. **Explicit uncertainty:** distinguish failures from incomplete checks.
3. **Reproducibility:** identify the policy and software execution context.
4. **Machine readability:** use stable field names and finding codes.
5. **Privacy:** avoid exposing secrets or unnecessary sensitive information.
6. **Determinism:** define stable ordering and canonical serialization.
7. **Extensibility:** support schema evolution without silently changing
   existing field meanings.

A report must not claim authenticity merely because a digest matches.
Integrity, signature validity, signer trust, and provenance are separate
properties.

## 3. Report identity

A report should contain the following top-level fields:

| Field | Type | Required | Description |
|---|---|---|---|
| schema | string | Yes | Report schema identifier |
| schema_version | string | Yes | Schema version |
| report_id | string | Yes | Unique report identifier |
| archive_id | string | Yes | Identifier of the evaluated archive |
| execution_id | string | Yes | Identifier of this verification execution |
| generated_at | string | Yes | UTC generation timestamp |
| tool | object | Yes | VERITAS-RS tool identity |
| decision | object | Yes | Final verification decision |
| policy | object | Yes | Effective policy snapshot |
| checks | array | Yes | Individual verification checks |
| findings | array | Yes | Collected findings |
| evidence | array | No | Evidence references |
| integrity | object | No | Digest verification summary |
| signatures | array | No | Signature verification summaries |
| provenance | object | No | Provenance verification summary |
| resources | object | No | Resource accounting |
| limitations | array | No | Known limitations |

Identifiers should be opaque, stable within their intended scope, and
validated against their respective formats.

Timestamps should use RFC 3339 with an explicit UTC offset. UTC `Z`
representation is recommended.

The report generation timestamp is not necessarily the archive creation
timestamp.

## 4. Final decision

The decision object contains:

- `status`
- `reason_codes`
- `summary`

The final status vocabulary is:

| Status | Meaning |
|---|---|
| Accepted | All mandatory verification requirements were satisfied |
| Rejected | A mandatory requirement failed or a blocking policy violation occurred |
| Incomplete | Verification could not establish the required result |
| NotEvaluated | No meaningful verification decision was produced |

`Accepted` must not be interpreted as proof that an archive is harmless,
that its publisher is trustworthy, or that its contents are scientifically
valid.

`Rejected` indicates a failed requirement under the effective policy.
It does not necessarily mean malicious intent.

`Incomplete` indicates insufficient evidence, unavailable checks,
interrupted execution, resource exhaustion, or another condition that
prevents a complete decision.

`NotEvaluated` is reserved for executions that did not reach a meaningful
evaluation stage.

The final decision must be consistent with the check outcomes and policy
rules defined by the applicable verification policy.

## 5. Individual verification checks

Every executed check should have a stable identifier.

Recommended fields:

| Field | Type | Description |
|---|---|---|
| check_id | string | Stable check identifier |
| category | string | Verification category |
| description | string | Human-readable purpose |
| required | boolean | Whether policy requires this check |
| state | string | Check execution state |
| reason_codes | array | Machine-readable explanations |
| started_at | string | Optional start timestamp |
| completed_at | string | Optional completion timestamp |
| duration_ms | integer | Measured execution duration |
| evidence_refs | array | References to supporting evidence |

The check state vocabulary is:

- `Pending`
- `Running`
- `Passed`
- `Failed`
- `Skipped`
- `NotApplicable`
- `Cancelled`
- `TimedOut`
- `Incomplete`

These states must follow the semantics in
`archive-validation-states.md`.

A check that was not executed must not be reported as `Passed`.

A skipped optional check must remain distinguishable from a passed check.

A required check that is unavailable or incomplete must not silently
be treated as successful.

Durations must be non-negative. If a duration cannot be measured, the
field should be omitted rather than fabricated.

## 6. Findings

Findings describe conditions discovered during verification.

Recommended fields:

| Field | Type | Description |
|---|---|---|
| finding_id | string | Unique finding identifier |
| code | string | Stable machine-readable finding code |
| severity | string | Finding severity |
| message | string | Human-readable explanation |
| check_id | string | Associated check |
| entry_path | string | Optional archive entry path |
| evidence_refs | array | Supporting evidence references |
| remediation | string | Optional recommended corrective action |

Recommended severity vocabulary:

- `Info`
- `Warning`
- `Error`
- `Critical`

Finding codes should be stable identifiers, preferably uppercase
snake case, for example:

- `ARCHIVE_MANIFEST_INVALID`
- `ENTRY_DIGEST_MISMATCH`
- `UNSAFE_ARCHIVE_PATH`
- `DUPLICATE_ARCHIVE_ENTRY`
- `SIGNATURE_INVALID`
- `SIGNER_UNTRUSTED`
- `RESOURCE_LIMIT_EXCEEDED`
- `VERIFICATION_TIMEOUT`
- `PROVENANCE_MISSING`

These codes are proposed examples, not a claim that all are implemented.

A finding's severity and its effect on the final decision are separate.
The effective policy determines whether a warning or other finding blocks
acceptance.

Entry paths must be sanitized before inclusion. Reports must not expose
host filesystem paths or uncontrolled terminal escape sequences.

## 7. Policy snapshot

The report should record the effective policy used for verification.

Recommended fields:

- `profile`: selected policy profile.
- `policy_id`: stable policy identifier.
- `policy_version`: policy version.
- `policy_digest`: digest of the canonical policy representation.
- `resource_limits`: effective limits.
- `allowed_digest_algorithms`: permitted digest algorithms.
- `signature_requirements`: applicable signature requirements.
- `trust_requirements`: applicable signer trust requirements.
- `required_checks`: checks required by policy.
- `exceptions`: explicitly authorized exceptions.

The report should distinguish requested settings from effective settings
after defaults and profile overrides have been applied.

Secrets, private keys, and sensitive trust-store contents must never be
embedded in the policy snapshot.

## 8. Integrity summary

The integrity object records digest verification results.

Recommended fields:

- `algorithm`
- `declared_digest`
- `computed_digest`
- `digest_match`
- `expected_digest_source`
- `expected_digest_trusted`

A digest match proves agreement between the compared values. It does not
prove that either value came from a trusted source.

The report should identify whether an expected digest was obtained from:

- An archive manifest.
- A separately supplied reference.
- An authenticated external record.
- Another explicitly identified source.

The trust status of the expected digest must not be inferred from the
comparison result.

Digest values must conform to `digest-format.md`.

## 9. Signature summary

Each signature result should distinguish cryptographic validity from
identity and trust decisions.

Recommended fields:

- `signature_id`
- `algorithm`
- `key_id`
- `public_key_fingerprint`
- `cryptographic_status`
- `trust_status`
- `revocation_status`
- `expiration_status`
- `reason_codes`

Possible cryptographic statuses include:

- `Valid`
- `Invalid`
- `Unsupported`
- `NotChecked`
- `Incomplete`

Possible trust statuses include:

- `Trusted`
- `Untrusted`
- `Unknown`
- `NotEvaluated`

A cryptographically valid signature does not automatically establish
that the signer is trusted.

The report must not include private keys, secret key material, or
unnecessary private identity information.

## 10. Provenance summary

The provenance object should describe whether provenance evidence was
available and whether its applicable verification requirements were met.

Recommended fields:

- `status`
- `records_examined`
- `records_accepted`
- `records_rejected`
- `missing_evidence`
- `reason_codes`

Provenance availability, provenance integrity, provenance authenticity,
and provenance completeness must remain distinguishable.

A missing provenance record must not be represented as successful
provenance verification.

## 11. Extraction readiness

Verification and extraction are separate operations.

If extraction readiness is evaluated, report it independently using
a status such as:

- `Ready`
- `NotReady`
- `Unknown`
- `NotEvaluated`

Readiness means that the evaluated archive satisfies the applicable
pre-extraction requirements. It does not mean that extraction has
actually succeeded.

An extraction result belongs in a separate execution record or a
clearly separated report section.

## 12. Resource accounting

The resources object should distinguish configured limits, measured
usage, and unavailable measurements.

Recommended fields:

| Field | Description |
|---|---|
| input_bytes | Archive input size |
| expanded_bytes | Measured or declared expanded size |
| entry_count | Number of entries examined |
| duration_ms | Total verification duration |
| peak_memory_bytes | Peak memory, if measured |
| configured_limits | Effective resource limits |
| measurements | Measurement availability and source |

A measurement should not be confused with a declared manifest value.

Where measurement is unavailable, the report should explicitly indicate
that it was unavailable rather than using zero.

Resource values must be non-negative and must not overflow their
defined integer representation.

## 13. Evidence references

Evidence records should be referenced by stable identifiers.

An evidence reference may identify:

- A digest comparison.
- A signature verification result.
- A manifest validation result.
- A provenance record.
- A policy evaluation result.
- A resource-limit event.

Evidence records should identify their type, source, and relevant digest
where applicable.

Large binary payloads should not be embedded directly in the report.
Instead, use content-addressed references or separately managed evidence
artifacts.

Evidence references must not imply that external evidence remains
available indefinitely.

## 14. JSON representation

JSON is the recommended initial interchange representation.

The report should use UTF-8 encoding and conform to the canonicalization
rules specified in `canonicalization.md`.

A simplified example follows:

```json
{
  "schema": "veritas.archive-verification-report",
  "schema_version": "1.0.0",
  "report_id": "report-example-001",
  "archive_id": "archive-example-001",
  "execution_id": "execution-example-001",
  "generated_at": "2026-01-01T12:00:00Z",
  "tool": {
    "name": "VERITAS-RS",
    "version": "0.1.0"
  },
  "decision": {
    "status": "Incomplete",
    "reason_codes": [
      "REQUIRED_SIGNATURE_CHECK_UNAVAILABLE"
    ]
  },
  "policy": {
    "profile": "Standard",
    "policy_version": "1.0.0"
  },
  "checks": [
    {
      "check_id": "archive.manifest",
      "category": "Structure",
      "required": true,
      "state": "Passed",
      "reason_codes": []
    },
    {
      "check_id": "archive.signature",
      "category": "Authenticity",
      "required": true,
      "state": "Incomplete",
      "reason_codes": [
        "SIGNATURE_VERIFIER_UNAVAILABLE"
      ]
    }
  ],
  "findings": [],
  "limitations": [
    "Signature verification was not completed."
  ]
}