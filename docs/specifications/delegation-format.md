# VERITAS-RS Delegation Format

**Specification ID:** VERITAS-DELEGATION-1  
**Status:** Proposed  
**Version:** 1.0.0  
**Last updated:** 2026-12-16

## 1. Purpose

This document specifies the representation, authentication, validation,
and evaluation of delegated authority in VERITAS-RS.

Delegation permits an authorized key or identity to grant a limited
subset of its authority to another key or identity.

The format is designed to support:

- Organizational signing hierarchies.
- Research-team signing authorization.
- Repository-specific signing permissions.
- Short-lived delegated signing credentials.
- Scoped artifact publication.
- Verifiable authorization chains.
- Auditable delegation and withdrawal.

Delegation MUST NOT be interpreted as unrestricted transfer of trust.

## 2. Scope and conformance

This document defines a proposed logical format.

It does not claim that VERITAS-RS currently implements a complete
delegation engine or cryptographic delegation-chain verifier.

A conforming implementation MUST:

- Authenticate every delegation.
- Resolve issuer and subject keys by complete fingerprints.
- Verify issuer authority.
- Enforce scope intersection.
- Enforce validity intervals.
- Detect cycles.
- Enforce maximum chain depth.
- Check issuer lifecycle and revocation state.
- Prevent privilege escalation.
- Preserve delegation provenance.

## 3. Terminology

**Issuer:** The key or identity granting authority.

**Subject:** The key or identity receiving delegated authority.

**Delegation:** An authenticated statement granting bounded authority.

**Trust anchor:** An explicitly configured starting authority.

**Delegation chain:** A sequence of delegations connecting a subject
to an authorized trust anchor.

**Scope:** The set of operations and objects for which authority is granted.

**Parent delegation:** The delegation from which another delegation derives.

## 4. Design principles

### 4.1 Least privilege

A delegation MUST grant only the minimum authority needed by its subject.

### 4.2 No implicit inheritance

A subject MUST NOT inherit permissions that are not explicitly included
in the effective scope.

### 4.3 Authenticated authority

A delegation MUST be authenticated by the issuer or by an independently
specified authorization mechanism.

### 4.4 Bounded lifetime

A delegation MUST have an explicit validity interval.

### 4.5 Traceability

Every delegation MUST be traceable to its issuer, subject, parent
authority, and supporting evidence.

## 5. Delegation record structure

A delegation record MUST contain:

| Field | Required | Description |
|---|---:|---|
| `schema` | Yes | Schema identifier |
| `delegation_id` | Yes | Unique delegation identifier |
| `issuer_key_id` | Yes | Issuer key identifier |
| `issuer_fingerprint` | Yes | Complete issuer fingerprint |
| `subject_key_id` | Yes | Subject key identifier |
| `subject_fingerprint` | Yes | Complete subject fingerprint |
| `scope` | Yes | Granted authority |
| `issued_at` | Yes | Issuance timestamp |
| `valid_from` | Yes | Start of validity |
| `valid_until` | Yes | End of validity |
| `delegation_depth` | Yes | Declared chain depth |
| `parent_delegation_id` | No | Parent delegation |
| `source_id` | Yes | Authenticated source reference |
| `evidence_refs` | Yes | Supporting evidence |
| `signature` | Yes | Issuer authentication |

Optional fields MAY include:

- `identity_id`
- `reason`
- `constraints`
- `supersedes`
- `extensions`

## 6. Delegation identifiers

`delegation_id` MUST be unique within the applicable authority domain.

It MUST NOT be treated as cryptographic proof.

Issuer and subject identities MUST be bound to complete public-key
fingerprints.

An implementation MUST reject a delegation if the key identifier
resolves to a different fingerprint.

## 7. Issuer requirements

The issuer MUST possess sufficient authority to grant the requested scope.

The issuer MUST:

- Be trusted for delegation issuance.
- Be valid at the relevant time.
- Not be revoked or compromised.
- Possess the required delegation permission.
- Remain within its own authorized scope.
- Satisfy applicable algorithm constraints.

A valid issuer signature alone MUST NOT establish delegation authority.

## 8. Subject requirements

The subject MUST resolve to an unambiguous public key or supported
identity reference.

The subject MUST satisfy applicable algorithm and key-strength policies.

A delegation MAY identify a subject that is not yet active, provided
the delegation's policy explicitly permits pending activation.

A pending subject MUST NOT sign before the required activation conditions
are met.

## 9. Scope model

A delegation scope MAY contain:

- `object_types`
- `purposes`
- `namespaces`
- `repositories`
- `organizations`
- `allowed_algorithms`
- `maximum_artifact_size`
- `required_identity`
- `constraints`

Example:

```json
{
  "object_types": [
    "research-artifact"
  ],
  "purposes": [
    "artifact-signing"
  ],
  "namespaces": [
    "research.example/project-a"
  ],
  "repositories": [
    "repository-a"
  ],
  "allowed_algorithms": [
    "ed25519"
  ]
}