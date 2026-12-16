cd "$HOME/Desktop/github repository/veritas-rs" || exit 1

FILE="docs/specifications/trust-distribution-format.md"

if [ -e "$FILE" ]; then
    echo "ERROR: $FILE already exists. Refusing to overwrite."
    exit 1
fi

mkdir -p "$(dirname "$FILE")"

cat > "$FILE" <<'EOF'
# VERITAS-RS Trust Distribution Format

**Specification ID:** VERITAS-TRUST-DISTRIBUTION-001  
**Status:** Proposed  
**Version:** 1.0.0  
**Category:** Trust management and distribution

## 1. Purpose

This specification defines a portable format for distributing trust-store
snapshots, authenticated updates, revocation information, delegations,
and supporting trust evidence.

The distribution format is designed to support:

- Independent verification by recipients.
- Offline and online distribution.
- Reproducible package construction.
- Authenticated synchronization.
- Efficient incremental updates.
- Version and rollback protection.
- Auditable distribution history.
- Multiple distribution transports.

Distribution MUST NOT be confused with trust establishment. Receiving a
package does not make its contents trusted.

## 2. Scope

This specification defines:

1. Distribution package structure.
2. Snapshot and update package types.
3. Content-addressed objects.
4. Manifest and index requirements.
5. Authentication and signatures.
6. Distribution channels.
7. Synchronization and version checks.
8. Offline verification.
9. Caching and availability.
10. Security and testing requirements.

It does not define a mandatory server implementation, network protocol,
or universal trust authority.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are normative.

A conforming implementation MUST document supported package types,
signature algorithms, transports, and verification limitations.

## 4. Distribution principles

A distribution package MUST be independently verifiable.

The recipient MUST distinguish:

- Package integrity.
- Package authenticity.
- Publisher authorization.
- Trust-store validity.
- Update applicability.
- Freshness.
- Availability.

An authenticated transport MUST NOT replace package-level verification.

A valid publisher signature MUST NOT automatically authorize every
trust assertion included in the package.

The recipient MUST evaluate package contents against local policy.

## 5. Package types

The initial package types are:

| Type | Description |
|---|---|
| TRUST_SNAPSHOT | Complete trust-store snapshot |
| TRUST_UPDATE | Incremental trust-store update |
| REVOCATION_BUNDLE | Revocation records and related evidence |
| EVIDENCE_BUNDLE | Supporting trust evidence |
| POLICY_BUNDLE | Trust and distribution policy |
| CHECKPOINT_BUNDLE | Authenticated state checkpoints |
| COMPOSITE_BUNDLE | Multiple related package types |

Each package MUST declare exactly one primary package type.

Composite bundles MUST explicitly identify the types and relationships
of their contained objects.

## 6. Distribution package structure

A logical package contains:

| Field | Required | Description |
|---|---|---|
| schema_version | Yes | Distribution schema version |
| package_id | Yes | Stable package identifier |
| package_type | Yes | Declared package type |
| publisher | Yes | Claimed publisher identity |
| store_id | Conditional | Target trust store |
| sequence_number | Yes | Publisher sequence number |
| created_at | Yes | Package creation time |
| issued_at | Yes | Publisher issuance time |
| expires_at | No | Package expiration |
| manifest | Yes | Object inventory |
| content_digest | Yes | Canonical package digest |
| signatures | Conditional | Package authentication |
| dependencies | No | Required package references |
| metadata | No | Bounded extension metadata |

Packages MUST use explicit identifiers and version semantics.

A package identifier MUST NOT depend on a temporary download location.

## 7. Manifest

The manifest describes every object included in the package.

Each manifest entry SHOULD contain:

- Object identifier.
- Object type.
- Content digest.
- Digest algorithm.
- Media type.
- Uncompressed size.
- Optional compression information.
- Optional logical path.
- Optional dependency references.
- Optional access classification.

Manifest entries MUST have deterministic ordering.

Duplicate object identifiers MUST be rejected unless the format explicitly
defines a valid deduplication representation.

The manifest MUST NOT refer to undeclared content as though it were
included in the package.

## 8. Content addressing

Distribution objects SHOULD be addressed by cryptographic digest.

The proposed identifier form is:

`object:sha256:<lowercase-hex-digest>`

The identifier MUST be derived from the exact bytes or a documented
canonical representation of the object.

Digest algorithms MUST be explicitly declared.

The implementation MUST reject unsupported algorithms and malformed
digest values.

A digest match establishes integrity relative to the declared digest.
It does not establish publisher identity or authority.

## 9. Package digest and canonicalization

The package digest MUST cover a canonical manifest and all required
object descriptors.

The canonical representation MUST define:

- Field ordering.
- String encoding.
- Number representation.
- Null handling.
- Array ordering.
- Duplicate-key rejection.
- Extension-field handling.

The package digest MUST use domain separation.

The signature envelope MUST bind the package identifier, package type,
publisher, sequence number, manifest digest, and package digest.

The signature fields MUST be excluded from the signed payload only
according to an explicit signature-envelope definition.

## 10. Publisher authentication

A distribution publisher MUST be authenticated according to the
recipient's configured policy.

Authentication MAY use:

- Digital signatures.
- Threshold signatures.
- Delegated publisher credentials.
- Authenticated offline signing procedures.

A recipient MUST verify:

1. Signature correctness.
2. Signer key identity.
3. Signer key status.
4. Publisher identity binding.
5. Publisher authorization.
6. Package scope.
7. Signature policy requirements.

A package MUST NOT be accepted merely because its signature is
cryptographically valid.

## 11. Snapshot distribution

A TRUST_SNAPSHOT package represents a complete trust-store state at a
specific version.

It SHOULD include:

- Store identifier.
- Snapshot version.
- Monotonic sequence number.
- Previous snapshot reference, when available.
- Canonical store digest.
- Trust anchors.
- Key records.
- Delegation records.
- Identity bindings.
- Revocation state.
- Trust policy.
- Required evidence references.

A snapshot MUST explicitly state whether omitted object classes mean
empty, unsupported, or unavailable.

A partial export MUST NOT be presented as a complete snapshot.

A recipient MUST validate the complete snapshot before activating it.

## 12. Incremental update distribution

A TRUST_UPDATE package represents a transition from one known store
version to another.

It MUST identify:

- Base store version.
- Target store version.
- Base store digest.
- Target store digest.
- Update sequence number.
- Ordered update operations.
- Supporting evidence.
- Authorization signatures.

The recipient MUST verify that its active state matches the expected
base version and digest.

An update MUST NOT be applied to an unrelated snapshot.

The update operation semantics MUST follow the trust-store update
protocol specification.

## 13. Revocation distribution

A REVOCATION_BUNDLE distributes revocation records and associated
evidence.

It SHOULD contain:

- Revoked object identifiers.
- Revocation reason.
- Issuer.
- Effective time.
- Publication time.
- Sequence number.
- Expiration or freshness information.
- Supersession references.
- Authentication material.

Recipients MUST detect stale or conflicting revocation information.

A missing revocation bundle MUST NOT be interpreted as proof that no
revocation exists.

Policies requiring current revocation state MUST return an incomplete
or indeterminate result when that state cannot be established.

## 14. Evidence distribution

An EVIDENCE_BUNDLE distributes evidence records and their required
payloads.

It SHOULD preserve:

- Original evidence identifiers.
- Issuer and source information.
- Content digests.
- Authentication references.
- Provenance relationships.
- Temporal information.
- Validation history where appropriate.

Evidence MUST NOT be rewritten in a way that changes its original
meaning without recording the transformation.

External evidence references MUST be clearly distinguished from payloads
actually included in the package.

## 15. Policy distribution

A POLICY_BUNDLE distributes machine-readable trust policies.

It MUST identify:

- Policy identifier.
- Policy version.
- Issuer.
- Effective time.
- Scope.
- Required verification rules.
- Signature and authorization requirements.

A policy update MUST NOT silently weaken mandatory local security
constraints.

Recipients SHOULD support policy pinning and explicitly authorized
policy replacement.

## 16. Dependencies

Packages MAY depend on other packages or external objects.

Every dependency SHOULD specify:

- Dependency identifier.
- Required version or digest.
- Required package type.
- Whether the dependency is mandatory.
- Resolution policy.

Missing mandatory dependencies MUST prevent successful package
validation.

Optional missing dependencies MUST be reported.

Dependency resolution MUST be bounded and protected against cycles,
unbounded recursion, and excessive retrieval.

## 17. Distribution transports

Packages MAY be delivered through:

- HTTPS repositories.
- Version-controlled repositories.
- Object storage.
- Local files.
- Removable media.
- Authenticated synchronization services.
- Offline release channels.

Transport mechanisms MUST NOT change the canonical package content.

Recipients MUST validate the downloaded bytes independently.

Network retrieval SHOULD use configured allowlists and size limits.

Implementations SHOULD avoid unrestricted URL fetching.

## 18. Repository layout

A distribution repository MAY use the following logical layout:

```text
trust-repository/
├── repository.json
├── snapshots/
│   ├── snapshot-000041.json
│   └── snapshot-000042.json
├── updates/
│   ├── update-000042.json
│   └── update-000043.json
├── revocations/
│   └── revocations-000043.json
├── evidence/
│   └── evidence-index.json
├── objects/
│   └── sha256/
│       └── <digest>
├── checkpoints/
│   └── checkpoint-000043.json
└── signatures/
    └── repository-signatures.json



