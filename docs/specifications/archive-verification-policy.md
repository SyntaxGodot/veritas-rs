
# Archive Verification Policy Specification

**Specification ID:** VERITAS-ARCHIVE-VERIFICATION-POLICY  
**Status:** Proposed  
**Version:** 1.0.0  
**Scope:** Archive verification policy definition and enforcement

## 1. Purpose

This specification defines how VERITAS-RS describes and evaluates
policies governing archive verification.

A verification policy determines:

- Which checks must be executed.
- Which checks may be skipped.
- Which algorithms are permitted.
- Which signatures and trust conditions are required.
- Which archive structures are acceptable.
- Which resource limits apply.
- Which findings prevent acceptance.
- How incomplete verification is handled.

The policy is an explicit input to verification, not an implicit
collection of undocumented defaults.

This specification describes the intended policy contract. It does not
claim that every policy feature is currently implemented.

## 2. Policy principles

A conforming policy system should follow these principles:

1. Fail closed for mandatory security requirements.
2. Make security-relevant defaults explicit.
3. Distinguish mandatory checks from optional checks.
4. Separate cryptographic validity from signer trust.
5. Apply resource limits before expensive processing.
6. Preserve the reason for every skipped or unavailable check.
7. Make policy decisions reproducible and auditable.
8. Prevent silent weakening of security requirements.
9. Avoid ambiguous precedence between policy sources.
10. Keep policy evaluation separate from archive parsing.

## 3. Policy identity

A policy document should contain:

| Field | Type | Required | Description |
|---|---|---|---|
| policy_id | string | Yes | Stable policy identifier |
| policy_version | string | Yes | Policy version |
| schema | string | Yes | Policy schema identifier |
| schema_version | string | Yes | Schema version |
| description | string | No | Human-readable description |
| profile | string | Yes | Selected security profile |
| created_at | string | No | Creation timestamp |
| rules | array | Yes | Policy rules |
| resource_limits | object | Yes | Effective resource constraints |
| algorithms | object | Yes | Algorithm allowlists |
| signatures | object | Yes | Signature requirements |
| trust | object | Yes | Trust requirements |
| exceptions | array | No | Explicit exceptions |

Policy identifiers should be stable and should not depend on a local
filesystem path.

Policy versions should follow a documented versioning scheme.

## 4. Security profiles

The initial proposed profiles are:

### 4.1 Standard

Intended for ordinary archive verification.

Recommended behavior:

- Validate archive structure.
- Reject unsafe paths.
- Reject duplicate archive entries.
- Verify available declared digests.
- Apply configured resource limits.
- Report signature availability and verification results.
- Preserve warnings and incomplete outcomes.

A missing optional signature does not automatically imply rejection
under this profile.

### 4.2 Strict

Intended for security-sensitive archive processing.

Recommended behavior:

- Require signature verification when configured by the profile.
- Require explicitly trusted signers when trust is mandatory.
- Reject unsafe paths and duplicate entries.
- Reject unsupported or disallowed algorithms.
- Enforce strict resource limits.
- Reject configured blocking findings.
- Prevent mandatory checks from being silently skipped.

### 4.3 Paranoid

Intended for high-assurance verification workflows.

Recommended behavior:

- Require authenticated expected integrity information.
- Require trusted signer verification.
- Enforce explicit algorithm allowlists.
- Reject unknown or unsupported security-critical conditions.
- Require all mandatory checks to complete.
- Reject policy exceptions unless explicitly authorized.
- Record detailed evidence for audit review.

A profile name alone is not evidence of enforcement. The effective
policy must record the actual resolved requirements.

## 5. Rule model

A policy rule should contain:

- `rule_id`: stable rule identifier.
- `category`: rule category.
- `enabled`: whether the rule is active.
- `required`: whether successful evaluation is mandatory.
- `parameters`: typed rule parameters.
- `failure_action`: action when the rule fails.
- `description`: human-readable explanation.

Rule identifiers must be unique within a policy.

Unknown security-critical rules must not be silently ignored.

Rules should be evaluated in a deterministic order, but rule ordering
must not change the logical result unless the policy explicitly defines
an ordered dependency.

## 6. Verification categories

Policies may define rules in the following categories:

| Category | Purpose |
|---|---|
| Structure | Validate archive structure and manifest |
| Paths | Detect traversal and unsafe names |
| Integrity | Verify content digests |
| Authenticity | Verify cryptographic signatures |
| Trust | Evaluate signer trust |
| Provenance | Validate provenance evidence |
| Resources | Enforce processing limits |
| Metadata | Validate archive metadata |
| Reproducibility | Evaluate reproducibility evidence |
| Audit | Verify audit records and checkpoints |

A policy may require only a subset of these categories, but omitted
categories must remain identifiable as not required or not evaluated.

## 7. Mandatory and optional checks

Every check must be classified as mandatory or optional.

A mandatory check must not be considered successful if it is:

- Skipped.
- Cancelled.
- Timed out.
- Unsupported.
- Incomplete.
- Not evaluated.

An optional check may be skipped if policy permits it.

The report must preserve the distinction between a skipped optional
check and a passed check.

A policy that requires all checks must not accept a report containing
an unresolved mandatory check.

## 8. Failure actions

The proposed failure actions are:

- `Reject`: the policy requires rejection.
- `Warn`: record a warning without automatic rejection.
- `Incomplete`: verification cannot establish acceptance.
- `Abort`: stop further processing when continuing is unsafe.
- `Ignore`: permit a condition only when explicitly authorized.

`Ignore` must not be available for mandatory security requirements.

An abort action must preserve any safely collectable verification
evidence and must not produce a misleading accepted decision.

## 9. Algorithm policy

The policy should define explicit allowlists for:

- Content digest algorithms.
- Manifest digest algorithms.
- Signature algorithms.
- Public-key types.
- Key sizes or security parameters where applicable.

An algorithm not present in the effective allowlist must be rejected
or marked unsupported according to the rule's failure action.

Algorithm names must use stable identifiers.

An algorithm allowlist does not establish that an implementation is
correct or that the algorithm remains secure indefinitely.

Algorithm deprecation should be handled through versioned policy updates.

## 10. Signature requirements

Signature policy should define:

- Whether a signature is required.
- Whether at least one signature must verify.
- Whether all supplied signatures must verify.
- Which signature algorithms are allowed.
- Which public-key types are accepted.
- Whether expired keys are rejected.
- Whether revoked keys are rejected.
- Whether signer trust is mandatory.
- Whether the signed content must use a specific domain-separated format.

A valid signature proves that the signature verifies under the supplied
public key and signed representation.

It does not independently establish the identity or trustworthiness
of the signer.

A policy requiring trusted signatures must evaluate trust separately.

## 11. Trust policy

Trust configuration may contain:

- Trusted public-key fingerprints.
- Trusted key identifiers.
- Trusted signer identities.
- Revoked key identifiers.
- Revoked fingerprints.
- Trust source identifiers.
- Trust-store version.
- Trust evaluation timestamp.

Trust decisions must be based on validated public-key material and
authenticated trust information.

A caller-supplied key label or metadata field must not be treated as
proof of key identity.

Revocation and expiration checks must report unavailable evidence
explicitly.

Trust-store changes should be versioned and auditable.

## 12. Resource limits

The policy must define effective resource limits.

Recommended limit categories:

| Limit | Purpose |
|---|---|
| max_archive_bytes | Maximum input archive size |
| max_entry_bytes | Maximum individual entry size |
| max_total_expanded_bytes | Maximum expanded content size |
| max_entry_count | Maximum number of entries |
| max_path_bytes | Maximum path length |
| max_metadata_bytes | Maximum metadata size |
| max_nesting_depth | Maximum nested archive depth |
| max_verification_time_ms | Maximum verification duration |
| max_report_bytes | Maximum report size |

All limits must be validated before processing.

Implementations must guard against integer overflow, decompression bombs,
excessive nesting, and unbounded metadata.

A missing resource limit must not be interpreted as unlimited unless
the policy explicitly defines that behavior.

See `archive-resource-limits.md` for the corresponding resource model.

## 13. Path and entry policy

Policies should define:

- Whether absolute paths are rejected.
- Whether parent-directory traversal is rejected.
- Whether duplicate paths are rejected.
- Whether case-colliding paths are rejected.
- Whether symbolic links are supported.
- Whether hard links are supported.
- Whether special filesystem entries are supported.
- Whether hidden entries are allowed.
- Whether platform-reserved names are rejected.

The initial secure archive profile should reject symbolic links,
hard links, and special filesystem entries unless a later specification
defines safe handling.

Path validation must occur before extraction or filesystem writes.

## 14. Provenance policy

Provenance requirements may specify:

- Whether provenance records are required.
- Which provenance schema versions are accepted.
- Whether records must be authenticated.
- Whether record chains must be complete.
- Whether referenced artifacts must be available.
- Whether reproducibility evidence is mandatory.

A policy must not treat provenance presence as provenance validity.

A provenance record that cannot be authenticated must not satisfy a
requirement for authenticated provenance.

## 15. Exceptions

Exceptions are explicit, bounded deviations from policy.

An exception should contain:

- `exception_id`
- `rule_id`
- `reason`
- `authorized_by`
- `created_at`
- `expires_at`
- `scope`
- `approval_reference`

Exceptions must be narrowly scoped.

An exception must not silently disable unrelated rules.

Expired exceptions must not be applied.

Exceptions that weaken mandatory requirements should require explicit
authorization and must be visible in the final verification report.

## 16. Policy resolution and precedence

A verification execution may receive policy information from multiple
sources:

1. Built-in security defaults.
2. Organization policy.
3. User-supplied policy.
4. Command-line overrides.
5. Explicit execution constraints.

The implementation must define deterministic precedence.

Security-sensitive settings must not be weakened by an ordinary
command-line override when a higher-priority policy forbids weakening.

A recommended model is:

- Built-in defaults establish minimum safe behavior.
- Organization policy may strengthen requirements.
- User policy may add restrictions.
- Command-line options may select or strengthen policy settings.
- Explicit exceptions require authorization.

The effective resolved policy must be recorded in the report.

## 17. Policy conflict handling

Conflicting requirements must be resolved before archive processing.

Examples include:

- One source requires signatures while another forbids them.
- One source permits an algorithm while another disallows it.
- A user requests a higher resource limit than organizational policy.
- A command-line override disables a mandatory check.
- An exception conflicts with a revoked-key requirement.

If a conflict cannot be resolved deterministically, policy evaluation
must fail before verification begins.

Security-critical conflicts must not be resolved by choosing the weaker
requirement.

## 18. Policy integrity

Policies used in high-assurance environments should be authenticated
or otherwise obtained from a trusted source.

Recommended controls:

- Canonical policy serialization.
- Stable policy digest.
- Optional policy signatures.
- Trusted policy distribution.
- Versioned policy updates.
- Audit records for policy changes.

A policy digest identifies policy content but does not establish its
origin.

A signed policy requires independent signer trust evaluation.

## 19. Policy evaluation result

Policy evaluation should produce:

- Effective policy identity.
- Resolved rule set.
- Effective resource limits.
- Effective algorithm allowlists.
- Mandatory check list.
- Optional check list.
- Authorized exceptions.
- Policy conflicts.
- Evaluation status.

The evaluation status should be one of:

- `Valid`
- `Invalid`
- `Conflict`
- `Unsupported`

Archive verification must not proceed under an invalid or unresolved
security-critical policy.

## 20. Relationship to verification reports

The effective policy must be included or referenced by the archive
verification report.

The report should preserve:

- Policy identifier and version.
- Policy digest, where available.
- Selected profile.
- Effective settings.
- Applied exceptions.
- Required checks.
- Skipped checks and reasons.
- Policy evaluation result.

The report must distinguish policy configuration from observed
verification evidence.

A policy requirement being configured does not prove that the
corresponding check was executed.

## 21. Security considerations

Implementations must consider:

- Policy downgrade attacks.
- Unauthorized policy modification.
- Untrusted policy distribution.
- Conflicting configuration sources.
- Algorithm downgrade.
- Trust-store substitution.
- Revocation information unavailability.
- Resource exhaustion.
- Exception abuse.
- Ambiguous rule identifiers.
- Unsupported policy extensions.

Policy parsing must enforce size and nesting limits.

Untrusted policy documents must be validated before use.

## 22. Testing requirements

The implementation should include tests for:

- Valid policy documents.
- Missing mandatory fields.
- Duplicate rule identifiers.
- Unknown security-critical rules.
- Invalid resource limits.
- Conflicting policy sources.
- Unauthorized weakening of requirements.
- Expired exceptions.
- Revoked keys.
- Disallowed algorithms.
- Missing mandatory signatures.
- Optional checks being skipped.
- Mandatory checks being skipped.
- Deterministic policy resolution.
- Canonical policy digest calculation.
- Unsupported policy versions.

Property-based tests should explore combinations of rules, profiles,
overrides, and exceptions.

Fuzz testing should target policy deserialization and validation.

## 23. Acceptance criteria

A conforming policy implementation must:

1. Validate policy identity and schema versions.
2. Reject duplicate rule identifiers.
3. Resolve configuration precedence deterministically.
4. Preserve mandatory security requirements.
5. Validate effective resource limits.
6. Enforce configured algorithm restrictions.
7. Separate signature validity from signer trust.
8. Represent unavailable trust evidence explicitly.
9. Reject unauthorized exceptions.
10. Produce an auditable effective policy snapshot.
11. Prevent invalid policies from reaching archive verification.
12. Preserve policy and verification outcomes independently.

## 24. Relationship to other specifications

This specification complements:

- `archive-verification-report.md`
- `archive-validation-states.md`
- `archive-resource-limits.md`
- `archive-path-security.md`
- `archive-manifest-schema.md`
- `digest-format.md`
- `canonicalization.md`
- `threat-model.md`

It defines the requirements that govern verification, while the
verification report records the resulting evidence and decisions.

## 25. Implementation status

This document defines a proposed policy contract.

Implementation work must separately establish:

- The concrete Rust policy model.
- Policy parsing and schema validation.
- Deterministic policy resolution.
- Profile semantics.
- Trust-store integration.
- Exception authorization.
- CLI integration.
- Policy digest and signature verification.
- Security and compatibility tests.

Documentation alone does not establish that a policy control is
implemented or enforced.
