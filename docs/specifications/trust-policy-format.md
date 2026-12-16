# VERITAS-RS Trust Policy Format

**Specification ID:** VERITAS-TRUST-POLICY-1  
**Status:** Proposed  
**Version:** 1.0.0  
**Last updated:** 2026-12-16

## 1. Purpose

This document defines a machine-readable policy format for controlling
trust evaluation in VERITAS-RS.

A trust policy specifies the conditions under which a cryptographic key
or signer identity may be accepted for a particular operation.

It covers:

- Trusted signer requirements.
- Key and signature algorithm restrictions.
- Key-strength requirements.
- Identity authorization.
- Trust-anchor requirements.
- Delegation restrictions.
- Revocation and freshness requirements.
- Validity periods.
- Object and namespace restrictions.
- Policy composition and precedence.
- Policy versioning and auditability.

This document defines a proposed specification, not a claim that a
complete trust-policy engine has been implemented.

## 2. Conformance

A conforming implementation MUST:

- Parse and validate policy documents deterministically.
- Reject unsupported policy versions.
- Distinguish mandatory and optional rules.
- Apply explicit policy precedence.
- Avoid silently weakening mandatory restrictions.
- Preserve policy provenance.
- Record the policy version used in each trust decision.
- Produce structured policy evaluation results.
- Fail safely when a mandatory rule cannot be evaluated.

## 3. Design principles

### 3.1 Explicit authorization

A policy MUST explicitly define the operations and objects for which
trust is granted.

### 3.2 Least privilege

The default policy SHOULD grant the minimum required authority.

### 3.3 Monotonic restriction

Combining policies MUST NOT silently weaken a mandatory restriction.

### 3.4 Deterministic evaluation

The same policy version and evaluation inputs MUST produce the same
policy result.

### 3.5 Auditable decisions

Every trust decision MUST be traceable to the policies and rules that
contributed to it.

## 4. Policy document structure

A policy document MUST contain:

| Field | Required | Description |
|---|---:|---|
| `schema` | Yes | Policy schema identifier |
| `policy_id` | Yes | Stable policy identifier |
| `version` | Yes | Policy version |
| `revision` | Yes | Monotonic revision |
| `created_at` | Yes | Creation timestamp |
| `updated_at` | Yes | Last update timestamp |
| `description` | No | Human-readable description |
| `scope` | Yes | Policy applicability |
| `mode` | Yes | Enforcement mode |
| `rules` | Yes | Policy rules |
| `constraints` | Yes | Global constraints |
| `inheritance` | No | Parent policy references |
| `exceptions` | No | Explicit exception records |
| `extensions` | No | Non-critical extension data |
| `integrity` | No | Digest and signature metadata |

The policy identifier MUST remain stable across revisions of the same
logical policy.

## 5. Policy modes

The following modes are proposed:

- `permissive`
- `standard`
- `strict`
- `paranoid`
- `custom`

### 5.1 Permissive

Permissive mode MAY allow selected optional checks to be skipped.

It MUST NOT bypass cryptographic signature verification or accept
explicitly revoked keys.

### 5.2 Standard

Standard mode requires baseline key validity, signature validity,
and applicable trust authorization.

### 5.3 Strict

Strict mode SHOULD require authenticated trust sources, fresh
revocation information, and explicit signer authorization.

### 5.4 Paranoid

Paranoid mode SHOULD require:

- Explicit trust anchors.
- Authenticated delegation chains.
- Fresh revocation information.
- Strong algorithm restrictions.
- Authenticated identity bindings.
- Complete policy evaluation.
- No unresolved mandatory warnings.

### 5.5 Custom

Custom mode permits explicitly defined combinations of rules.

A custom policy MUST NOT bypass mandatory global security requirements.

## 6. Policy scope

A policy scope MAY specify:

- `object_types`
- `namespaces`
- `repositories`
- `organizations`
- `signing_purposes`
- `identities`
- `key_fingerprints`

A policy MUST define how omitted scope fields are interpreted.

A policy MUST NOT become universally applicable by accident.

A request outside the policy scope MUST be classified as not applicable
or rejected according to the enclosing verification policy.

## 7. Rule structure

Each rule MUST contain:

| Field | Required | Description |
|---|---:|---|
| `rule_id` | Yes | Stable rule identifier |
| `category` | Yes | Rule category |
| `effect` | Yes | Enforcement effect |
| `condition` | Yes | Matching condition |
| `priority` | No | Deterministic ordering hint |
| `description` | No | Human-readable explanation |
| `enabled` | Yes | Whether the rule is active |

Recognized effects:

- `require`
- `deny`
- `allow`
- `constrain`
- `audit`

A rule MUST NOT be considered applicable unless its condition is
successfully evaluated.

An evaluation error MUST NOT be interpreted as a successful condition.

## 8. Rule categories

The following categories are proposed:

- `signature`
- `algorithm`
- `key_strength`
- `key_lifecycle`
- `identity`
- `trust_anchor`
- `delegation`
- `revocation`
- `freshness`
- `object_scope`
- `namespace`
- `timestamp`
- `resource`
- `evidence`

Additional categories MAY be introduced through versioned extensions.

## 9. Mandatory and optional rules

A policy SHOULD distinguish mandatory rules from optional rules.

Mandatory rules MUST pass for the policy to accept a request.

An optional rule MAY be skipped only when the policy explicitly allows it.

A skipped mandatory rule MUST result in rejection or an indeterminate
decision, depending on whether the failure is conclusive or caused by
unavailable information.

A rule MUST NOT be silently skipped because its implementation is missing.

## 10. Algorithm restrictions

Policies MAY define:

- Allowed signature algorithms.
- Denied algorithms.
- Minimum key strength.
- Required digest algorithms.
- Permitted public-key encodings.
- Algorithm transition dates.

Algorithm identifiers MUST be stable and explicit.

A policy MUST NOT accept an unsupported algorithm merely because its
name appears in an allowlist.

Deprecated algorithms SHOULD have explicit transition and rejection
rules.

The implementation MUST validate the actual public key and signature,
not rely exclusively on metadata claims.

## 11. Key lifecycle restrictions

Policies MAY specify acceptable lifecycle states.

A typical policy SHOULD accept only active keys for new signatures.

The following states MUST NOT be treated as equivalent:

- Pending.
- Active.
- Expired.
- Revoked.
- Retired.
- Archived.
- Compromised.
- Unknown.

Historical verification MAY use additional time-dependent rules.

## 12. Identity requirements

A policy MAY require:

- Authenticated identity binding.
- Organization membership.
- Repository ownership.
- Namespace authorization.
- Signer-role authorization.

Identity requirements MUST be checked against authenticated evidence.

Display names and aliases MUST NOT establish authorization.

A policy requiring a particular identity MUST reject a key whose
authenticated identity binding is missing or contradictory.

## 13. Trust-anchor requirements

A policy MAY require one or more specific trust anchors.

It MAY specify:

- Required anchor identifiers.
- Required anchor fingerprints.
- Accepted authority types.
- Minimum trust-path evidence.
- Maximum path length.
- Permitted delegation authorities.

A key MUST NOT be accepted through an anchor outside the policy scope.

## 14. Delegation requirements

Policies MAY define:

- Whether delegation is allowed.
- Maximum delegation depth.
- Required issuer permissions.
- Required delegation signatures.
- Permitted delegated purposes.
- Maximum delegation lifetime.
- Whether nested delegation is permitted.

A delegated key MUST NOT receive greater authority than its parent.

When delegation is prohibited, a direct authorized trust relationship
MUST be required.

## 15. Revocation requirements

Policies MUST define revocation behavior for relevant verification
contexts.

Possible fields include:

- `require_revocation_check`
- `require_fresh_revocation_data`
- `maximum_revocation_age_seconds`
- `allow_offline_snapshot`
- `fail_on_unavailable`
- `fail_on_stale`
- `require_anti_rollback`

A policy MUST NOT interpret unavailable revocation information as
evidence of a clear status.

An effective authenticated revocation MUST override positive trust.

## 16. Freshness requirements

Policies MAY define maximum ages for:

- Trust-store snapshots.
- Revocation snapshots.
- Delegation records.
- Identity bindings.
- Trust-source metadata.

Freshness MUST be evaluated against an explicit reference time.

If freshness cannot be established, the result MUST reflect that
uncertainty.

## 17. Timestamp requirements

Policies MAY require:

- Authenticated signature timestamps.
- Maximum signature age.
- Maximum clock uncertainty.
- Historical trust evaluation.
- Trusted timestamp evidence for compromised keys.

A signer-supplied timestamp MUST NOT satisfy an authenticated timestamp
requirement.

## 18. Resource restrictions

Policies MAY define maximum values for:

- Trust-store size.
- Number of candidate trust paths.
- Delegation depth.
- Number of assertions.
- Number of revocation records.
- Evaluation duration.
- Evidence size.
- Maximum policy document size.

A resource limit MUST NOT be bypassed to obtain a trusted result.

## 19. Policy composition

Multiple policies MAY apply to one verification request.

The effective policy MUST be derived deterministically.

The following precedence is proposed:

1. Non-overridable system security requirements.
2. Explicit organization-level mandatory policy.
3. Repository or namespace mandatory policy.
4. Artifact-specific mandatory policy.
5. Optional contextual policy.
6. Explicitly authorized exceptions.

A lower-level policy MUST NOT weaken a higher-level mandatory
restriction.

### 19.1 Constraint intersection

For allowlists, the effective set SHOULD be the intersection of all
applicable sets.

For maximum values, the effective maximum SHOULD be the minimum
applicable value.

For minimum security requirements, the effective minimum SHOULD be
the strongest applicable requirement.

For mandatory boolean checks, a requirement from any applicable
mandatory policy MUST remain enabled.

### 19.2 Conflicts

Unresolvable mandatory policy conflicts MUST produce rejection or
an indeterminate result.

The evaluator MUST NOT resolve a conflict by selecting the most
permissive rule.

### 19.3 Duplicate rules

Rule identifiers MUST be unique within one policy.

Rules with the same identifier but different contents MUST be rejected
during policy composition unless a documented versioning mechanism
resolves the conflict.

## 20. Exceptions

Exceptions MUST be explicit, authenticated, scoped, and time-bounded.

An exception SHOULD include:

- `exception_id`
- `rule_id`
- `scope`
- `reason`
- `approved_by`
- `issued_at`
- `valid_until`
- `evidence_refs`

An exception MUST NOT override a non-overridable system security rule.

An expired exception MUST NOT be applied.

Every applied exception MUST appear in the final evaluation report.

## 21. Policy inheritance

A policy MAY reference parent policies.

The parent relationship MUST be authenticated or established by
an explicitly trusted administrative configuration.

A child policy MUST inherit mandatory restrictions.

A child policy MAY add restrictions.

A child policy MUST NOT remove parent restrictions unless the parent
explicitly delegates that authority.

Inheritance cycles MUST be rejected.

## 22. Policy versioning

Every policy MUST have a stable identifier, semantic version, and
monotonic revision.

A revision MUST increase whenever the policy's effective contents change.

A policy update MUST NOT reuse an existing revision for different
canonical contents.

Verification reports MUST record:

- Policy identifier.
- Semantic version.
- Revision.
- Policy digest.
- Evaluator version.

An old verification result MUST remain traceable to the exact policy
revision used.

## 23. Canonicalization and integrity

Policies MUST use deterministic canonical serialization.

The proposed canonicalization profile is VERITAS-CJSON-1.

The policy digest MUST cover the canonical policy payload, excluding
the integrity envelope.

The policy signature MUST cover the canonical payload and its
domain-separated digest.

Unknown critical extensions MUST be rejected.

Duplicate JSON keys MUST be rejected.

## 24. Example policy

The following example is illustrative and does not represent an
implemented or active VERITAS-RS policy.

```json
{
  "schema": "VERITAS-TRUST-POLICY-1",
  "policy_id": "research-artifact-policy",
  "version": "1.0.0",
  "revision": 1,
  "created_at": "2026-12-16T10:00:00Z",
  "updated_at": "2026-12-16T10:00:00Z",
  "description": "Trust policy for research artifact publication",
  "scope": {
    "object_types": [
      "research-artifact"
    ],
    "namespaces": [
      "research.example"
    ],
    "signing_purposes": [
      "artifact-signing"
    ]
  },
  "mode": "strict",
  "rules": [
    {
      "rule_id": "require-signature",
      "category": "signature",
      "effect": "require",
      "condition": {
        "field": "signature.present",
        "operator": "equals",
        "value": true
      },
      "priority": 100,
      "enabled": true
    },
    {
      "rule_id": "require-ed25519",
      "category": "algorithm",
      "effect": "constrain",
      "condition": {
        "field": "signature.algorithm",
        "operator": "in",
        "value": [
          "ed25519"
        ]
      },
      "priority": 90,
      "enabled": true
    },
    {
      "rule_id": "require-revocation",
      "category": "revocation",
      "effect": "require",
      "condition": {
        "field": "revocation.status",
        "operator": "equals",
        "value": "clear"
      },
      "priority": 80,
      "enabled": true
    }
  ],
  "constraints": {
    "require_trusted_anchor": true,
    "require_authenticated_identity": true,
    "allow_delegation": true,
    "maximum_delegation_depth": 2,
    "require_revocation_check": true,
    "require_fresh_revocation_data": true,
    "maximum_revocation_age_seconds": 86400,
    "require_anti_rollback": true
  },
  "inheritance": [],
  "exceptions": [],
  "extensions": {},
  "integrity": {
    "digest_algorithm": "sha256",
    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "signature_reference": null
  }
}