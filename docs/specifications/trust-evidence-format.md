# VERITAS-RS Trust Evidence Format

**Specification ID:** VERITAS-TRUST-EVIDENCE-001  
**Status:** Proposed  
**Version:** 1.0.0  
**Category:** Trust and security  
**Intended audience:** Implementers, security researchers, auditors, and maintainers

## 1. Purpose

This specification defines a structured representation for evidence used
to establish, evaluate, and explain trust decisions.

Evidence may describe:

- Possession or control of a cryptographic key.
- A binding between a public key and an identity.
- Authorization to perform an action.
- Key issuance, activation, rotation, or retirement.
- Establishment of a trust anchor.
- Delegation of authority.
- Revocation or compromise.
- Trusted timestamp observations.
- Audit events and verification results.
- Security incidents and corrective actions.

The format is intended to support deterministic processing, provenance
tracking, historical verification, and independent auditing.

## 2. Scope

This document specifies:

1. Evidence record structure.
2. Evidence identity and content addressing.
3. Evidence types and source classification.
4. Authentication and integrity requirements.
5. Temporal semantics and lifecycle.
6. Provenance and evidence relationships.
7. Evidence bundles and manifests.
8. Privacy and retention considerations.
9. Validation requirements.
10. Integration with trust evaluation.

It does not define a complete certificate infrastructure, identity provider,
revocation service, timestamp authority, or cryptographic implementation.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

An implementation claiming conformance MUST document its supported evidence
types, authentication mechanisms, validation rules, and limitations.

## 4. Design principles

Evidence processing MUST distinguish:

- **Integrity:** Whether evidence content has changed.
- **Authenticity:** Whether the claimed source can be authenticated.
- **Authority:** Whether the source is authorized to make the assertion.
- **Relevance:** Whether evidence applies to the current subject and decision.
- **Freshness:** Whether evidence is sufficiently current.
- **Completeness:** Whether required evidence is available.

A valid digest alone MUST NOT establish authenticity or authority.

An authenticated record MUST NOT automatically be treated as trustworthy:
its issuer, scope, temporal validity, and policy relevance must also be
evaluated.

## 5. Evidence record

A logical evidence record contains the following fields:

| Field | Required | Description |
|---|---|---|
| schema_version | Yes | Evidence schema version |
| evidence_id | Yes | Stable content-addressed identifier |
| evidence_type | Yes | Registered evidence classification |
| subject | Yes | Entity or object described |
| issuer | Yes | Claimed evidence producer |
| source | Yes | Origin and collection information |
| issued_at | Conditional | Time the issuer created the evidence |
| observed_at | Conditional | Time the underlying event was observed |
| collected_at | Yes | Time the evidence entered the system |
| effective_at | Conditional | Beginning of the asserted validity period |
| expires_at | Conditional | End of the asserted validity period |
| media_type | Yes | Payload representation |
| content_digest | Yes | Digest of the payload |
| locator | No | External or local payload location |
| authentication | Yes | Authentication status and method |
| signature_reference | No | Reference to an associated signature |
| relationships | No | Links to related evidence |
| metadata | No | Bounded, non-sensitive extension data |

Conditional fields MUST be present when required by the evidence type.

### 5.1 Evidence identifier

Evidence identifiers MUST be derived from a canonical representation
of the evidence record.

The proposed identifier form is:

`evidence:sha256:<lowercase-hex-digest>`

The digest MUST use domain separation and a documented canonical encoding.

The identifier MUST NOT be calculated from mutable transport metadata,
such as a temporary download URL or collection timestamp, unless that
metadata is explicitly part of the canonical record.

Implementations MUST reject conflicting records that claim the same
identifier but have different canonical content.

### 5.2 Subject

The subject identifies the entity or object about which the evidence
makes an assertion.

A subject SHOULD include:

- Subject type.
- Stable identifier.
- Optional namespace.
- Optional key fingerprint.
- Optional version or revision.

Subject identifiers MUST NOT be interpreted as proof of identity.

### 5.3 Issuer

The issuer identifies the entity that created or asserted the evidence.

Issuer information SHOULD include:

- Issuer type.
- Stable issuer identifier.
- Key identifier, when applicable.
- Identity namespace.
- Optional organizational metadata.

A claimed issuer identity MUST be independently authenticated before
its authority is relied upon.

### 5.4 Source

Source metadata records how the evidence was obtained.

It SHOULD include:

- Source type.
- Source identifier.
- Acquisition method.
- Collection agent identifier.
- Original locator, if retained.
- Collection timestamp.
- Transport authentication information.
- Optional acquisition event reference.

Collection metadata MUST NOT silently replace the original issuer's
claims or timestamps.

## 6. Evidence classes

The following initial classes are proposed.

| Class | Description |
|---|---|
| KEY_POSSESSION | Evidence of control of a private key |
| IDENTITY_BINDING | Assertion connecting a key or subject to an identity |
| AUTHORIZATION | Permission or capability assertion |
| KEY_ISSUANCE | Evidence of key creation or issuance |
| TRUST_ANCHOR | Evidence supporting trust-anchor establishment |
| DELEGATION | Evidence granting scoped authority |
| REVOCATION | Evidence of key or authorization revocation |
| TIMESTAMP | Evidence of a time assertion |
| AUDIT | Evidence describing an auditable event |
| INCIDENT | Evidence describing a security incident |
| VERIFICATION | Evidence of a completed verification operation |
| OTHER | Explicitly registered extension evidence |

Unknown evidence classes MUST NOT be interpreted as trusted by default.

Extensions MUST use collision-resistant identifiers or a documented
registration mechanism.

## 7. Content and digest requirements

Evidence payloads MUST have a declared media type and content digest.

The digest MUST be calculated over the exact payload bytes or over a
specified canonical representation.

A digest declaration MUST identify:

- Algorithm.
- Digest encoding.
- Digest value.
- Digest input definition.
- Canonicalization profile, if applicable.

The implementation MUST reject malformed digest encodings and unsupported
algorithms.

The system SHOULD support a migration mechanism when an algorithm becomes
deprecated or insecure.

Digest verification establishes content integrity only. It does not
establish who created the content.

## 8. Authentication

Evidence authentication MUST be represented separately from content
integrity.

Supported authentication mechanisms MAY include:

- Digital signatures.
- Authenticated transport with retained verification metadata.
- Authenticated audit-log inclusion proofs.
- Trusted timestamp attestations.
- Explicitly configured local acquisition authority.

Authentication records SHOULD contain:

- Authentication mechanism.
- Signer or authenticated source identifier.
- Key identifier and fingerprint, where applicable.
- Signed object digest.
- Signature algorithm.
- Verification result.
- Verification time.
- Trust-policy reference.
- Verification evidence references.

A signature reference MUST identify the exact object and digest covered
by the signature.

The implementation MUST distinguish cryptographic signature validity
from trust in the signing key.

Unsigned evidence MAY be retained for analysis, but MUST NOT satisfy a
policy requiring authenticated evidence.

## 9. Temporal semantics

Evidence timestamps have distinct meanings:

- `issued_at`: time the issuer claims to have produced the record.
- `observed_at`: time the underlying event was observed.
- `collected_at`: time the system acquired the evidence.
- `effective_at`: beginning of the asserted validity period.
- `expires_at`: end of the asserted validity period.

All timestamps MUST use an explicitly defined UTC representation.

Implementations MUST reject invalid timestamp encodings.

Where both effective and expiration times exist:

`effective_at < expires_at`

A system MUST NOT assume that collection time proves event time.

Clock uncertainty, timestamp authority, and time-source reliability SHOULD
be recorded where they materially affect a decision.

Historical evaluation MUST use the relevant evaluation time and MUST NOT
silently substitute the current time.

## 10. Evidence lifecycle

Evidence lifecycle states are:

| State | Meaning |
|---|---|
| COLLECTED | Acquired but not yet authenticated or validated |
| PENDING | Awaiting required dependencies |
| AUTHENTICATED | Source authentication succeeded |
| VALIDATED | Structural and semantic validation succeeded |
| EXPIRED | Evidence is outside its permitted validity interval |
| SUPERSEDED | Replaced by newer evidence |
| WITHDRAWN | Explicitly withdrawn by an authorized source |
| REJECTED | Validation or policy requirements failed |
| UNAVAILABLE | Required content cannot currently be retrieved |

Lifecycle state MUST be distinguished from evidence authenticity and
trust evaluation outcome.

For example, an authenticated record can still be expired or irrelevant.

State transitions MUST be auditable. A transition MUST identify its
reason, evaluation time, and responsible actor or process.

A previously rejected record MUST NOT become trusted merely because it
is reprocessed without new evidence or an explicit policy change.

## 11. Validation states and reason codes

Validation outcomes SHOULD use stable machine-readable reason codes.

Initial reason codes include:

| Code | Meaning |
|---|---|
| EVIDENCE_VALID | All applicable checks succeeded |
| EVIDENCE_MALFORMED | Record structure is invalid |
| EVIDENCE_UNSUPPORTED_VERSION | Schema version is unsupported |
| EVIDENCE_DIGEST_MISMATCH | Payload digest does not match |
| EVIDENCE_AUTHENTICATION_FAILED | Authentication failed |
| EVIDENCE_ISSUER_UNKNOWN | Issuer cannot be identified |
| EVIDENCE_ISSUER_UNTRUSTED | Issuer lacks required trust |
| EVIDENCE_SUBJECT_MISMATCH | Subject does not match the expected entity |
| EVIDENCE_TYPE_UNSUPPORTED | Evidence type is unsupported |
| EVIDENCE_EXPIRED | Evidence has expired |
| EVIDENCE_NOT_YET_EFFECTIVE | Evidence is not yet effective |
| EVIDENCE_REVOKED | Evidence has been revoked |
| EVIDENCE_CONFLICT | Conflicting assertions exist |
| EVIDENCE_MISSING_DEPENDENCY | Required referenced evidence is unavailable |
| EVIDENCE_POLICY_DENIED | Active policy rejects the evidence |
| EVIDENCE_RESOURCE_LIMIT | Processing exceeded a configured limit |

Implementations SHOULD preserve the original failure reason and avoid
replacing specific errors with generic success or failure states.

## 12. Provenance chain

Every evidence record SHOULD preserve its acquisition provenance.

A provenance chain may contain:

1. Original producer.
2. Original source.
3. Acquisition event.
4. Transport or import operation.
5. Content digest verification.
6. Authentication operation.
7. Validation operation.
8. Trust evaluation operation.
9. Storage or export operation.

Each transformation SHOULD identify its input and output digests.

Derived evidence MUST reference its parent evidence records and document
the derivation procedure.

A derived assertion MUST NOT be presented as a direct observation.

Provenance chains SHOULD be append-only or protected by an auditable
change-detection mechanism.

## 13. Evidence relationships

The evidence graph supports the following initial relationships:

| Relationship | Meaning |
|---|---|
| SUPPORTS | Evidence supports another assertion |
| CONTRADICTS | Evidence conflicts with another assertion |
| SUPERSEDES | Evidence replaces earlier evidence |
| DERIVED_FROM | Evidence was derived from another record |
| AUTHENTICATES | Evidence authenticates another record |
| REVOKES | Evidence revokes a key or assertion |
| DELEGATES | Evidence establishes delegated authority |
| CORROBORATES | Evidence independently supports an assertion |
| REFERENCES | Evidence refers to another record |

Relationships MUST identify their source and target evidence IDs.

Implementations MUST detect missing references and SHOULD detect cycles
where the relationship semantics prohibit them.

Conflicting evidence MUST be preserved and surfaced to the trust evaluator.
The system MUST NOT silently discard contradictory records.

## 14. Evidence bundles

An evidence bundle groups related records for transport or verification.

A bundle SHOULD contain:

- Bundle schema version.
- Bundle identifier.
- Creation timestamp.
- Evidence record references.
- Payload descriptors.
- Content digests.
- Relationship declarations.
- Optional signature references.
- Optional manifest metadata.

The bundle manifest MUST define deterministic ordering and canonicalization.

A bundle digest MUST cover the canonical manifest and the exact payload
digests according to a documented domain-separated construction.

A bundle signature MUST bind the signer to the bundle digest, not merely
to an arbitrary filename or transport container.

Bundle verification MUST detect:

- Missing payloads.
- Duplicate identifiers.
- Digest mismatches.
- Invalid references.
- Unsupported schema versions.
- Unauthorized signatures.
- Resource-limit violations.

## 15. Confidentiality and privacy

Evidence may contain personal, organizational, operational, or security
sensitive information.

Implementations MUST:

- Minimize collection of sensitive information.
- Avoid placing secrets in ordinary metadata.
- Restrict access to sensitive payloads.
- Avoid logging private keys, credentials, or secret payload contents.
- Apply configured retention and deletion requirements.
- Record redaction operations when they affect evidentiary interpretation.

Redacted evidence MUST clearly identify which content was removed and
whether the original content remains independently verifiable.

A redacted representation MUST NOT claim to be byte-identical to the
original evidence.

## 16. Trust evaluation integration

Trust evaluation consumes validated evidence as inputs.

The evaluator SHOULD consider:

1. Evidence authenticity.
2. Issuer authority.
3. Subject and scope matching.
4. Temporal validity.
5. Revocation status.
6. Evidence freshness.
7. Provenance quality.
8. Conflicts and corroboration.
9. Active trust policy.
10. Completeness of required dependencies.

The evaluator MUST distinguish:

- Trusted.
- Untrusted.
- Unknown.
- Indeterminate.

Missing, malformed, expired, or unauthenticated mandatory evidence MUST
NOT be converted into a trusted result.

When a required evidence source is unavailable, the evaluator SHOULD
return an indeterminate or incomplete outcome rather than silently
accepting the assertion.

Evidence validation and trust evaluation MUST remain separate operations.

## 17. Resource limits and parser safety

Evidence processing MUST be bounded.

Implementations SHOULD enforce configurable limits for:

- Maximum record size.
- Maximum payload size.
- Maximum bundle size.
- Maximum number of records.
- Maximum relationship count.
- Maximum graph depth.
- Maximum metadata size.
- Maximum nesting depth.
- Maximum external retrieval size.
- Maximum processing time.

External locators MUST be treated as untrusted input.

Implementations MUST defend against path traversal, unsafe archive entries,
resource exhaustion, recursive reference attacks, and malicious payloads.

Network retrieval SHOULD be disabled by default unless explicitly enabled
by policy.

A parser MUST NOT execute payload content.

## 18. Canonical JSON representation

The following is an illustrative logical record. It is not a complete
schema or a claim of implementation conformance.

```json
{
  "schema_version": "1.0",
  "evidence_id": "evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "evidence_type": "KEY_ISSUANCE",
  "subject": {
    "type": "cryptographic_key",
    "id": "key:research-signer-01",
    "fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "issuer": {
    "type": "authority",
    "id": "authority:research-lab"
  },
  "source": {
    "type": "signed_record",
    "id": "source:issuance-log",
    "collection_method": "authenticated_import"
  },
  "issued_at": "2026-01-10T12:00:00Z",
  "collected_at": "2026-01-10T12:05:00Z",
  "effective_at": "2026-01-10T12:00:00Z",
  "expires_at": "2027-01-10T12:00:00Z",
  "media_type": "application/json",
  "content_digest": {
    "algorithm": "sha256",
    "encoding": "lowercase-hex",
    "value": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  },
  "authentication": {
    "status": "PENDING",
    "mechanism": "digital_signature"
  },
  "signature_reference": "signature:issuance-record-01",
  "relationships": [],
  "metadata": {
    "purpose": "research_artifact_signing"
  }
}The example uses illustrative identifiers and digest values. It is not
cryptographic test data.
19. Versioning and extensions
The schema version MUST be explicit.

Incompatible structural changes MUST increment the major version.

Backward-compatible optional additions MAY increment the minor version.

Clarifications and non-semantic corrections MAY increment the patch version.

Unknown mandatory fields or unsupported major versions MUST cause rejection
or an explicit unsupported result.

Extensions MUST use a documented namespace and MUST NOT redefine existing
field semantics.
20. Auditability
Evidence operations SHOULD produce audit events for:
- Collection.
- Import and export.
- Authentication.
- Validation.
- Rejection.
- Supersession.
- Withdrawal.
- Revocation.
- Redaction.
- Trust evaluation.
Audit events SHOULD bind the evidence identifier, operation, actor,
timestamp, policy version, and resulting status.

Audit records SHOULD be tamper-evident and independently verifiable.
21. Testing requirements
A conforming implementation SHOULD include tests for:
21.1 Structural validation
- Valid records.
- Missing mandatory fields.
- Unknown evidence types.
- Unsupported schema versions.
- Invalid identifiers.
- Malformed timestamps.
- Invalid media types.
- Oversized metadata.
21.2 Integrity and authentication
- Correct payload digest.
- Digest mismatch.
- Unsupported digest algorithm.
- Valid signature.
- Invalid signature.
- Unknown signer.
- Authenticated but untrusted issuer.
- Signature over the wrong object digest.
21.3 Temporal behavior
- Not-yet-effective evidence.
- Expired evidence.
- Boundary timestamps.
- Clock uncertainty.
- Historical evaluation.
- Conflicting validity intervals.
21.4 Relationships and provenance
- Missing references.
- Duplicate identifiers.
- Contradictory evidence.
- Supersession chains.
- Derived evidence.
- Cyclic relationship detection.
- Provenance discontinuity.
21.5 Bundles and security
- Deterministic bundle digest.
- Missing payload.
- Payload substitution.
- Duplicate records.
- Malicious nesting.
- Oversized bundles.
- External locator abuse.
- Redaction integrity.
22. Acceptance criteria
An implementation claiming conformance MUST demonstrate:
1. Deterministic record parsing and canonicalization.
2. Stable evidence identifier calculation.
3. Payload digest verification.
4. Explicit separation of integrity and authenticity.
5. Explicit separation of validation and trust decisions.
6. Temporal validation with documented semantics.
7. Relationship and provenance validation.
8. Bounded bundle processing.
9. Stable machine-readable error reporting.
10. Tests for malformed and adversarial input.
11. Documented privacy and retention behavior.
12. Reproducible verification results for identical inputs and policies.
23. Implementation status
This document defines a proposed VERITAS-RS specification.

It does not claim that:
- A complete evidence registry exists.
- All evidence classes are implemented.
- All authentication mechanisms are available.
- Evidence retrieval is secure by default.
- The example JSON has passed schema validation.
- Cryptographic interoperability has been demonstrated.
- Formal verification or external security review has been completed.
Implementation status MUST be established through source code, automated
tests, interoperability experiments, and independent review.
24. References
Relevant standards and technical references include:
- RFC 8785: JSON Canonicalization Scheme.
- RFC 3339: Date and Time on the Internet.
- RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA).
- RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- RFC 6962: Certificate Transparency.
- W3C PROV-O: The PROV Ontology.
- NIST SP 800-57: Recommendation for Key Management.
These references provide related concepts; this specification does not
claim full conformance to any one of them.
