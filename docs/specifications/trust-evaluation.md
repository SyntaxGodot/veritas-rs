# VERITAS-RS Trust Evaluation

**Specification ID:** VERITAS-TRUST-EVALUATION-1  
**Status:** Proposed  
**Version:** 1.0.0  
**Last updated:** 2026-12-16

## 1. Purpose

This document specifies the deterministic evaluation of trust decisions
for cryptographic keys and signer identities in VERITAS-RS.

It defines how an implementation determines whether a key is acceptable
for a particular signed object, considering:

- Cryptographic key identity.
- Key lifecycle state.
- Trust assertions.
- Trust anchors.
- Delegation chains.
- Identity bindings.
- Signature purpose.
- Object type and namespace.
- Validity intervals.
- Revocation information.
- Trust-source authentication.
- Information freshness.
- Applicable security constraints.

The result MUST be reproducible from the same authenticated trust-store
snapshot, verification input, evaluation time, and policy.

## 2. Scope

This specification defines trust evaluation semantics.

It does not implement a cryptographic signature verifier, trust-store
parser, certificate authority, online revocation service, or trusted
timestamp authority.

A conforming implementation MUST keep cryptographic verification and
trust evaluation as separate stages.

## 3. Fundamental distinction

Three independent properties MUST be evaluated.

### 3.1 Cryptographic validity

The signature is mathematically valid for the supplied public key and
message under the selected signature algorithm.

### 3.2 Key validity

The public key is correctly identified, supported, within its applicable
validity interval, and not invalidated by relevant lifecycle or revocation
information.

### 3.3 Trust authorization

An authenticated trust path authorizes the key to sign the particular
object for the requested purpose and scope.

A signature MUST NOT be accepted merely because its cryptographic
verification succeeds.

## 4. Evaluation input

A trust evaluation request SHOULD contain:

| Field | Description |
|---|---|
| `request_id` | Unique evaluation request identifier |
| `key_id` | Referenced key identifier |
| `fingerprint` | Expected complete key fingerprint |
| `object_type` | Type of signed object |
| `object_id` | Stable object identifier |
| `namespace` | Artifact or repository namespace |
| `purpose` | Intended signing purpose |
| `evaluation_time` | Explicit UTC evaluation time |
| `signature_time` | Authenticated signing time, if available |
| `identity_id` | Claimed signer identity, if available |
| `policy_id` | Applicable trust policy |
| `store_id` | Trust-store identifier |
| `store_revision` | Authenticated store revision |

The evaluation request MUST identify the exact public-key fingerprint.

A key ID alone is insufficient.

The evaluation time MUST be explicit. An implementation MUST NOT silently
substitute an undocumented local clock value in reproducible evaluation.

If the current time is used, the actual UTC time and its source MUST be
recorded.

## 5. Evaluation result

The evaluator MUST return one of the following top-level decisions:

- `trusted`
- `untrusted`
- `unknown`
- `indeterminate`

### 5.1 Trusted

The key satisfies all mandatory trust requirements for the requested
object and purpose.

### 5.2 Untrusted

The evaluator has sufficient authenticated evidence to reject the key.

Examples include:

- Explicit denial.
- Effective revocation.
- Compromise.
- Expired authorization.
- Invalid delegation.
- Mandatory policy violation.

### 5.3 Unknown

The evaluator cannot establish a sufficient trust relationship.

Examples include:

- No matching trust assertion.
- No applicable trust anchor.
- Missing identity binding.
- No valid delegation path.

### 5.4 Indeterminate

The evaluator cannot complete a reliable decision because required
information is unavailable, stale, malformed, contradictory, or cannot
be authenticated.

Examples include:

- Required revocation data unavailable.
- Trust-store authentication failure.
- Required source freshness cannot be established.
- Resource limits prevent complete evaluation.

An implementation MUST NOT convert `unknown` or `indeterminate` into
`trusted`.

## 6. Evaluation stages

Evaluation MUST follow a documented deterministic sequence.

### Stage 1: Input validation

Validate:

- Request structure.
- Required identifiers.
- Fingerprint syntax.
- Object type.
- Purpose.
- Evaluation timestamp.
- Policy identifier.
- Store identity and revision.

Invalid requests MUST produce a structured failure.

### Stage 2: Trust-store validation

Validate the trust-store structure and integrity.

Check:

- Supported schema.
- Store digest.
- Optional store signature.
- Revision consistency.
- Reference consistency.
- Duplicate identifiers.
- Canonical serialization requirements.

An unauthenticated store MUST NOT establish trusted identities or keys.

### Stage 3: Key resolution

Resolve the requested key using its complete fingerprint.

The resolved key MUST match:

- Requested key identifier, when supplied.
- Expected fingerprint.
- Supported algorithm.
- Canonical public-key representation.

If multiple records resolve ambiguously, evaluation MUST fail safely.

### Stage 4: Cryptographic verification

The signature verifier MUST independently report whether the signature is
valid.

A failed signature MUST result in rejection of the signed object,
regardless of the trust decision.

A successful signature MUST NOT itself imply trust.

### Stage 5: Lifecycle validation

Evaluate key state and validity intervals at the relevant time.

The evaluator MUST consider:

- Pending state.
- Active state.
- Expiration.
- Revocation.
- Retirement.
- Archival state.
- Compromise.
- Unknown state.

An unknown lifecycle state MUST NOT be interpreted as active.

### Stage 6: Revocation evaluation

Check applicable authenticated revocation records.

Verify:

- Fingerprint binding.
- Revocation source authentication.
- Sequence consistency.
- Effective timestamp.
- Freshness requirements.
- Evidence references.

If policy requires fresh revocation information and it is unavailable,
the result MUST be indeterminate.

### Stage 7: Identity binding

When policy requires signer identity, verify that the key is bound to
the requested identity through authenticated evidence.

Names, aliases, email addresses, and display labels MUST NOT be used as
the sole basis for identity authorization.

### Stage 8: Trust-path construction

Construct candidate paths from the subject key to an authorized trust
anchor.

Every delegation edge MUST be authenticated and valid.

### Stage 9: Scope and constraint evaluation

Check whether the resulting authorization permits:

- Requested object type.
- Requested purpose.
- Requested namespace.
- Requested identity.
- Selected algorithm.
- Applicable validity interval.

### Stage 10: Final decision

Apply the decision rules in this specification.

The result MUST include structured reasons and evidence references.

## 7. Trust assertion matching

An assertion matches an evaluation request only if:

1. Its subject resolves to the exact key or identity.
2. Its scope includes the requested object type.
3. Its scope includes the requested purpose.
4. Its namespace restrictions are satisfied.
5. Its validity interval includes the relevant evaluation time.
6. Its source is authenticated.
7. Its issuer is authorized to make that assertion.

An assertion outside the requested scope MUST NOT authorize the request.

## 8. Assertion precedence

The evaluator MUST NOT select the most permissive assertion.

The following principles apply:

1. Effective authenticated revocation overrides positive trust.
2. Explicit authenticated denial overrides positive trust in overlapping
   scope unless a valid superseding record exists.
3. Compromise state blocks ordinary new-signature authorization.
4. Mandatory policy constraints override permissive assertions.
5. A narrower assertion MUST NOT expand the scope of a broader authority.
6. Conflicting assertions MUST be preserved in the evaluation evidence.

A superseding assertion MUST identify the assertion it replaces and
establish an authenticated sequence or revision relationship.

An implementation MUST NOT infer supersession from timestamps alone.

## 9. Validity-time semantics

The evaluator MUST distinguish:

- `evaluation_time`: time at which the trust decision is made.
- `signature_time`: time at which the signature was created.
- `effective_at`: time at which a lifecycle or revocation event applies.
- `issued_at`: time at which an assertion or source record was published.

These values MUST NOT be conflated.

### 9.1 Current-time verification

For ordinary current verification, key validity and authorization are
evaluated at the evaluation time unless policy specifies otherwise.

### 9.2 Historical verification

Historical verification MAY evaluate authorization at a trusted signature
time.

However, historical acceptance requires reliable evidence of that time.

An untrusted timestamp supplied by the signer MUST NOT establish historical
validity.

### 9.3 Compromise handling

When a key is reported compromised, policy MUST define whether signatures
created before the compromise effective time can be accepted.

Historical acceptance SHOULD require:

- Reliable signature-time evidence.
- Evidence of key validity at that time.
- Applicable revocation semantics.
- An authenticated trust history.

Without sufficient evidence, the evaluator MUST NOT claim that a
signature predates compromise.

## 10. Trust-path construction

A trust path is a sequence of authenticated authorization relationships
connecting a subject key to an authorized trust anchor.

A path MUST satisfy:

- Every key reference resolves uniquely.
- Every delegation is authenticated.
- Every delegation is within its validity interval.
- Every delegation respects its issuer's scope.
- No revoked or compromised issuer is used.
- No cycles exist.
- Maximum depth constraints are respected.
- The final anchor authorizes the requested purpose.

The evaluator SHOULD enumerate paths in a deterministic order, such as
lexicographic ordering by complete key fingerprint.

If multiple valid paths exist, the evaluator MAY select one according
to policy while recording all relevant alternatives.

An invalid path MUST NOT be repaired by silently skipping a delegation.

## 11. Scope intersection

Authorization through a delegation chain MUST be no broader than the
intersection of the scopes granted by every link.

For example:

- Root anchor permits archive signing.
- Delegation permits research archive signing.
- Subject key requests research archive signing.

The request is potentially authorized.

If the subject instead requests software-release signing, the request
MUST be rejected or classified as outside the authorized scope.

A delegated key MUST NOT acquire permissions absent from its issuer.

## 12. Constraints

The evaluator MUST enforce applicable constraints, including:

- Allowed signature algorithms.
- Minimum cryptographic strength.
- Permitted key usages.
- Object-type restrictions.
- Namespace restrictions.
- Maximum signature age.
- Maximum delegation depth.
- Required identity bindings.
- Revocation freshness.
- Required timestamp evidence.

Conflicting constraints MUST resolve toward the more restrictive
requirement unless an authenticated policy explicitly defines another
precedence rule.

An unsupported mandatory constraint MUST cause rejection or an
indeterminate result, not silent omission.

## 13. Fail-closed rules

The evaluator MUST NOT return `trusted` when:

- Key fingerprint verification fails.
- Trust-store authentication fails.
- The key is effectively revoked.
- The key is compromised.
- A mandatory validity interval has expired.
- A required trust source cannot be authenticated.
- A mandatory revocation check cannot be completed.
- A required identity binding is missing.
- The delegation chain is invalid.
- The requested purpose is outside the authorized scope.
- A mandatory algorithm constraint is violated.
- The result depends on an unresolved security-critical conflict.

Malformed or contradictory authenticated evidence MUST be reported
explicitly.

## 14. Decision explanation

Each result SHOULD include:

- `decision`
- `request_id`
- `store_id`
- `store_revision`
- `key_id`
- `fingerprint`
- `policy_id`
- `evaluation_time`
- `matched_assertions`
- `selected_trust_path`
- `revocation_status`
- `freshness_status`
- `constraint_results`
- `reason_codes`
- `evidence_refs`

Reason codes SHOULD be stable machine-readable identifiers.

Suggested reason codes:

| Code | Meaning |
|---|---|
| `TRUSTED_ANCHOR_PATH` | Valid path to an authorized anchor |
| `NO_TRUST_ANCHOR` | No applicable anchor |
| `UNKNOWN_KEY` | Key cannot be resolved |
| `FINGERPRINT_MISMATCH` | Key fingerprint mismatch |
| `EXPLICITLY_UNTRUSTED` | Authenticated denial |
| `KEY_REVOKED` | Effective revocation |
| `KEY_COMPROMISED` | Key compromise |
| `KEY_EXPIRED` | Key validity ended |
| `ASSERTION_EXPIRED` | Trust assertion expired |
| `IDENTITY_UNBOUND` | Required identity binding absent |
| `INVALID_DELEGATION` | Delegation validation failed |
| `SCOPE_MISMATCH` | Requested scope is not authorized |
| `ALGORITHM_FORBIDDEN` | Algorithm prohibited by policy |
| `REVOCATION_DATA_STALE` | Required revocation information stale |
| `REVOCATION_DATA_UNAVAILABLE` | Required revocation information unavailable |
| `SOURCE_UNAUTHENTICATED` | Trust source authentication failed |
| `CONFLICTING_ASSERTIONS` | Conflicting applicable assertions |
| `RESOURCE_LIMIT` | Evaluation resource limit reached |

A report MUST distinguish a failed check from a check that could not be
completed.

## 15. Determinism and reproducibility

For identical authenticated inputs, trust-store revision, policy, and
evaluation time, the evaluator MUST produce the same decision.

Determinism requires:

- Stable identifier resolution.
- Stable assertion ordering.
- Explicit time semantics.
- Deterministic trust-path selection.
- Stable reason-code ordering.
- Explicit conflict-resolution rules.
- Versioned policy semantics.
- Canonical evidence serialization.

The evaluator MUST NOT depend on nondeterministic iteration order,
unrecorded network responses, or undocumented local configuration.

External trust-source responses MUST be captured or referenced by
authenticated content digest and revision.

## 16. Resource limits

Implementations MUST impose limits on:

- Maximum delegation depth.
- Maximum number of candidate paths.
- Maximum assertions evaluated.
- Maximum revocation records examined.
- Maximum trust-store size.
- Maximum evaluation duration.
- Maximum evidence references.
- Maximum identity-binding relationships.

Exceeding a mandatory limit MUST NOT produce a trusted result.

The result SHOULD use `indeterminate` with a `RESOURCE_LIMIT` reason.

## 17. Example evaluation result

The following example is illustrative:

```json
{
  "request_id": "evaluation-001",
  "decision": "trusted",
  "store_id": "trust-store-example-001",
  "store_revision": 4,
  "key_id": "research-signing-key-01",
  "fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "policy_id": "research-artifact-policy",
  "evaluation_time": "2026-12-16T12:00:00Z",
  "revocation_status": "clear",
  "freshness_status": "fresh",
  "matched_assertions": [
    "assertion-001"
  ],
  "selected_trust_path": [
    "anchor-research-01",
    "research-signing-key-01"
  ],
  "constraint_results": [
    {
      "constraint": "allowed_algorithms",
      "status": "passed"
    },
    {
      "constraint": "object_type",
      "status": "passed"
    },
    {
      "constraint": "purpose",
      "status": "passed"
    },
    {
      "constraint": "revocation_freshness",
      "status": "passed"
    }
  ],
  "reason_codes": [
    "TRUSTED_ANCHOR_PATH"
  ],
  "evidence_refs": [
    "source-admin-01"
  ]
}