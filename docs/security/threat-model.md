# VERITAS-RS Security Threat Model

**Document status:** Initial engineering threat model  
**Scope:** Archive integrity, authenticity, provenance, verification, auditability, and CLI security  
**Audience:** Maintainers, security reviewers, researchers, and contributors

---

## 1. Purpose

This document identifies security threats relevant to VERITAS-RS and records the assumptions, existing controls, known limitations, and mitigation priorities.

VERITAS-RS aims to support reliable verification and reproducibility of research artifacts. Its archive-related components must not silently accept manipulated metadata, misrepresent authenticity, or expose the host system to unsafe archive operations.

This document is an engineering threat model, not a security certification or an assertion that every described control is fully implemented.

Implementation status must be reassessed as the archive format, storage layer, cryptographic verification, and CLI execution paths evolve.

## 2. Scope

The current scope includes:

- Archive import and export manifest validation.
- Archive entry paths, sizes, identifiers, and digest metadata.
- Cryptographic digest verification.
- Signature envelopes and signer metadata.
- Trust policies and key status.
- Provenance and reproducibility metadata.
- Audit events and checkpoints.
- Execution attestations and verification policies.
- CLI security configuration and output paths.
- Fuzzing and property-based validation.

The threat model does not claim to cover every possible attack against the operating system, compiler, dependencies, or deployment infrastructure.

A complete archive extraction implementation and its filesystem interactions require a separate implementation-level review.

## 3. Security objectives

| Objective | Desired property |
|---|---|
| Integrity | Detect unauthorized changes to archive contents and metadata. |
| Authenticity | Verify that signatures originate from an accepted signing key. |
| Provenance | Bind artifacts to verifiable origin and execution evidence. |
| Reproducibility | Detect differences in inputs, configuration, and execution context. |
| Safe extraction | Prevent archive entries from writing outside an authorized destination. |
| Auditability | Detect modification, reordering, and missing audit events where evidence permits. |
| Availability | Bound resource consumption during parsing and verification. |
| Confidentiality | Avoid exposing secrets through manifests, reports, or environment snapshots. |
| Transparency | Report incomplete verification rather than implying successful verification. |

## 4. Assets to protect

1. Archive contents and associated manifests.
2. Expected cryptographic digests.
3. Private signing keys and signing credentials.
4. Trusted public keys and trust-store configuration.
5. Key revocation and expiration information.
6. Audit records and checkpoint data.
7. Provenance and execution-attestation records.
8. Reproducibility configurations and fingerprints.
9. Filesystem destinations used by import or extraction operations.
10. Verification reports and their integrity metadata.
11. Research datasets and potentially confidential metadata.
12. Local system resources consumed during archive processing.

## 5. Trust boundaries

### 5.1 External archive boundary

Archives and manifests received from users, remote services, or external tools are untrusted.

Their contents must be validated before use. A valid JSON document or structurally valid manifest is not proof that the archive is safe.

### 5.2 Filesystem boundary

Paths inside an archive are untrusted identifiers. They must never be treated as authorization to write arbitrary filesystem locations.

Lexical path validation alone is insufficient to defend against symlinks, hard links, filesystem aliases, or time-of-check/time-of-use races.

### 5.3 Cryptographic trust boundary

A digest supplied by an archive is only a claim until compared against bytes obtained from a trusted input stream.

A signature is meaningful only when:
- The signed message has an unambiguous canonical representation.
- The signature algorithm is supported and correctly verified.
- The public key is independently trusted.
- Key identity, status, and policy constraints are checked.
- The verifier rejects unsupported or ambiguous encodings.

### 5.4 Configuration boundary

Policies, key metadata, environment values, and CLI arguments can influence security decisions.

Configuration must be validated and its origin made explicit. Caller-supplied values must not automatically be treated as trustworthy.

### 5.5 Build and dependency boundary

The compiler, Rust toolchain, dependencies, build scripts, and release pipeline are part of the trusted computing base.

Compromised dependencies or build infrastructure can invalidate otherwise correct application-level guarantees.

## 6. Adversaries

| Adversary | Capability | Primary concern |
|---|---|---|
| Malicious archive producer | Supplies crafted manifests and archive entries | Path traversal, parser abuse, resource exhaustion |
| Content manipulator | Changes stored bytes or metadata | Integrity violations |
| Untrusted signer | Signs malicious or misleading artifacts | False provenance or unauthorized authenticity claims |
| Compromised key holder | Uses a valid but compromised signing key | Apparently valid malicious signatures |
| Local unprivileged user | Modifies files or paths accessible to them | Filesystem races and output substitution |
| Malicious dependency | Executes code during build or runtime | Compromise of the trusted computing base |
| Resource-exhaustion attacker | Supplies oversized or pathological inputs | Memory, CPU, and disk exhaustion |
| Insider or operator error | Alters trust policy or audit records | Loss of accountability |

The model assumes that attackers may know the implementation and may deliberately target validation boundaries.

## 7. Threat analysis

### 7.1 Path traversal and filesystem escape

**Threat:** An archive contains paths such as `../outside`, absolute paths, drive-qualified paths, or UNC paths.

**Impact:** Unauthorized file creation, overwrite, or disclosure if extraction is implemented unsafely.

**Current controls:** Import and export manifest validators include lexical path checks and unsafe-path rejection options.

**Limitations:** No complete extraction implementation is established by these validators. Lexical validation does not prevent symlink or hard-link escapes, filesystem aliasing, or race conditions.

**Required mitigation:**
- Normalize and validate paths under a documented cross-platform policy.
- Reject absolute, parent-relative, drive-qualified, and UNC paths.
- Resolve destination paths securely.
- Prevent symlink and hard-link traversal.
- Use safe file creation primitives and no-follow semantics where supported.
- Revalidate filesystem state at the point of use.

### 7.2 Symlink and hard-link attacks

**Threat:** An entry or destination path resolves through a link to a location outside the extraction root.

**Impact:** Arbitrary file overwrite or access outside the intended destination.

**Current controls:** Import policy includes a `reject_symlinks` setting.

**Limitations:** The current import entry model does not carry symlink metadata. Consequently, the policy flag cannot reliably enforce rejection of symlink entries. Hard-link handling is also not established.

**Required mitigation:** Extend the archive entry model to represent entry types and link targets. Reject links by default until secure handling is implemented and tested.

### 7.3 Duplicate and ambiguous entries

**Threat:** Multiple entries refer to the same logical path, including through case folding or platform-specific normalization.

**Impact:** Different extractors may select different content, causing overwrite or verification discrepancies.

**Current controls:** Manifest validation includes duplicate-path checks.

**Limitations:** Exact string equality may not detect every filesystem-level alias or case-insensitive collision.

**Required mitigation:** Define canonical path comparison rules and test them on supported platforms.

### 7.4 Archive and decompression bombs

**Threat:** Small input expands into very large output, or metadata declares misleading sizes.

**Impact:** Memory exhaustion, disk exhaustion, excessive CPU consumption, or service unavailability.

**Current controls:** Import and export policies include archive-size, entry-size, entry-count, and total-size constraints.

**Limitations:** Manifest-level size declarations do not constrain actual decompressed bytes unless the eventual reader enforces limits while streaming.

**Required mitigation:**
- Enforce actual byte limits during reading and decompression.
- Bound nesting, compression ratios, and processing time.
- Detect integer overflow before size arithmetic.
- Abort safely when limits are exceeded.

### 7.5 Manifest manipulation

**Threat:** An attacker changes entry paths, sizes, identifiers, metadata, or declared digests.

**Impact:** Misleading verification results or incorrect artifact interpretation.

**Current controls:** Manifest validators check structural properties, digest syntax, and declared-size consistency. Domain-separated manifest digest functions are present.

**Limitations:** A manifest digest does not authenticate itself. Its expected value must come from a trusted source, such as an independently verified signature or trusted checkpoint.

**Required mitigation:** Specify canonical serialization, bind the manifest digest into the signature protocol, and document exactly which fields are covered.

### 7.6 Content digest substitution

**Threat:** An attacker replaces both content and its untrusted expected digest.

**Impact:** Modified content may appear internally consistent.

**Current controls:** Integrity components support SHA-256 and BLAKE3 digest comparisons.

**Limitations:** Digest comparison only establishes equality with the supplied expected digest. It does not establish who supplied that digest or whether it is trusted.

**Required mitigation:** Authenticate the manifest or obtain expected digests from an independent trusted channel. Verify content bytes directly.

### 7.7 Signature and key substitution

**Threat:** An attacker supplies a replacement key, alters signer metadata, or exploits ambiguous signature encoding.

**Impact:** Forged or misleading authenticity claims.

**Current controls:** Signature-envelope models, Ed25519 verification, key metadata, and trust-policy components exist.

**Limitations:**
- Ed25519 verification is implemented in the current verifier path.
- ECDSA P-256 envelope representation does not imply that ECDSA verification is implemented.
- Signature encoding and canonical message representation require further specification.
- A metadata fingerprint must be recomputed against the actual loaded public key.
- Key IDs alone are not proof of key identity.

**Required mitigation:** Define canonical signed bytes, validate public-key fingerprints, reject unsupported algorithms, and add algorithm-specific verification tests.

### 7.8 Expired, revoked, or compromised keys

**Threat:** A key that should no longer be trusted is accepted.

**Impact:** Artifacts signed by compromised or disallowed keys may pass verification.

**Current controls:** Key metadata and trust-policy models represent key status, expiration, and revocation-related policy.

**Limitations:** Trust decisions depend on reliable key loading, status evaluation, and trustworthy revocation data. A status field supplied by an untrusted manifest must not establish trust.

**Required mitigation:** Define authoritative trust-store ownership, revocation update procedures, expiration semantics, and historical verification policy.

### 7.9 Trust-store tampering

**Threat:** An attacker modifies trusted key configuration or policy files.

**Impact:** Unauthorized keys become trusted or legitimate keys are rejected.

**Current controls:** Trust policies model allowed key IDs and algorithms.

**Limitations:** The security of the trust-store file, its update mechanism, and deployment permissions are not guaranteed by the policy model alone.

**Required mitigation:** Protect trust-store files, authenticate policy updates, audit changes, and support explicit trust-store versioning.

### 7.10 Audit-chain modification and truncation

**Threat:** Audit events are changed, reordered, removed, or replaced with an earlier valid chain.

**Impact:** Loss of accountability and misleading history.

**Current controls:** Audit event hashing, chain validation, and checkpoint models are present.

**Limitations:** A locally stored chain and checkpoint can both be replaced by an attacker with sufficient write access. A checkpoint does not independently prevent truncation without an external trusted anchor.

**Required mitigation:**
- Anchor checkpoints outside the mutable audit store.
- Protect checkpoint signing keys.
- Define sequence and event identity rules.
- Test truncation, reordering, duplication, and rollback attacks.

### 7.11 Replay and stale evidence

**Threat:** An attacker reuses a previously valid archive, signature, checkpoint, or attestation in a context where fresh evidence is required.

**Impact:** Stale artifacts may be mistaken for current evidence.

**Current controls:** Provenance, timestamps, checkpoints, and attestation models provide some relevant metadata.

**Limitations:** Freshness depends on trusted time, explicit context binding, and caller policy. A timestamp alone does not prevent replay.

**Required mitigation:** Include unique artifact identities, context identifiers, monotonic sequence rules, and explicit freshness policy where required.

### 7.12 Environment and metadata leakage

**Threat:** Environment snapshots or reports contain tokens, passwords, private paths, or confidential configuration.

**Impact:** Secret disclosure through archives, logs, or published research artifacts.

**Current controls:** Environment snapshot and reproducibility components support recording selected environment data.

**Limitations:** Caller-supplied environment values may contain secrets even when variable names appear harmless.

**Required mitigation:**
- Use explicit allowlists.
- Redact known secret patterns.
- Avoid collecting environment values by default.
- Provide reviewable export reports.
- Document that redaction cannot guarantee detection of every secret.

### 7.13 Parser and serialization ambiguity

**Threat:** Different implementations interpret the same input differently, or malformed data triggers unexpected behavior.

**Impact:** Verification discrepancies, crashes, or bypasses.

**Current controls:** Typed Rust models, validation functions, fuzzing scaffolding, and property-based tests exist.

**Limitations:** Current fuzz targets focus on structural data models and do not establish coverage of a complete production archive parser or extraction engine. Canonical serialization rules remain necessary.

**Required mitigation:** Specify a versioned canonical format and fuzz the actual parser, serializer, signature verifier, and import pipeline.

### 7.14 Filesystem output races

**Threat:** A destination path changes after validation but before file creation or replacement.

**Impact:** Output redirection, overwrite, or escape from the intended directory.

**Current controls:** CLI command validation includes lexical path comparisons.

**Limitations:** Lexical path equality does not defend against symlinks, hard links, canonical aliases, or time-of-check/time-of-use races.

**Required mitigation:** Use secure filesystem operations, exclusive creation, no-follow behavior, and destination-directory handles where available.

### 7.15 Resource exhaustion and algorithmic complexity

**Threat:** Crafted inputs cause excessive parsing, hashing, allocation, or report generation.

**Impact:** Denial of service.

**Current controls:** Several validation policies include size and count limits.

**Limitations:** These limits must also be enforced by actual processing loops and streaming readers.

**Required mitigation:** Bound allocation, processing time, nesting, and report size. Prefer streaming verification for large artifacts.

## 8. Current implementation status

The following table describes component-level capabilities, not end-to-end security guarantees.

| Area | Present capability | Important limitation |
|---|---|---|
| Import manifest | Structural and lexical validation | Does not inspect actual archive bytes or link metadata |
| Export manifest | Entry and size validation | Does not hash actual filesystem source files |
| Integrity | SHA-256 and BLAKE3 digest comparison | Expected digest must be trusted |
| Signature | Ed25519 verification path | ECDSA verification is not established |
| Key metadata | Key status and fingerprint fields | Fingerprint must be tied to loaded key |
| Audit | Event hashing and checkpoint models | External anchoring is needed against rollback |
| Provenance | Artifact and evidence binding models | Binding alone does not authenticate evidence |
| Reproducibility | Fingerprints and comparison reports | Canonicalization and environment completeness remain concerns |
| Deterministic seeds | Seed policy and derivation logic | Revalidation requires the relevant source seed |
| Policy bundle | Rule validation and bundle models | Policy execution and enforcement need end-to-end testing |
| Verification gate | Check aggregation and status reporting | A gate result is only as trustworthy as its inputs |
| CLI options | Security argument validation | Command modules do not establish a complete execution pipeline |
| Fuzzing | Structural fuzz targets | Production parser and cryptographic paths need direct fuzzing |
| Property testing | Manifest and round-trip model properties | Does not replace real archive integration tests |

## 9. Risk register

Ratings are preliminary engineering estimates, not measured probabilities.

| Threat | Likelihood | Impact | Residual risk |
|---|---|---|---|
| Path traversal during future extraction | High | Critical | High |
| Symlink or hard-link escape | Medium | Critical | High |
| Decompression/resource bomb | Medium | High | High |
| Untrusted digest substitution | High | High | High |
| Key substitution or trust-store tampering | Medium | Critical | High |
| Audit rollback or truncation | Medium | High | Medium–High |
| Secret leakage in metadata | Medium | High | Medium–High |
| Parser ambiguity | Medium | High | Medium–High |
| Filesystem output race | Medium | High | High |
| Duplicate-path ambiguity | Medium | Medium | Medium |
| Stale evidence replay | Medium | High | Medium–High |

Risk levels must be revisited after production archive reading, extraction, and signature workflows are available.

## 10. Security assumptions

The current design assumes:

1. The Rust compiler and build environment are not malicious.
2. Cryptographic primitives are provided by correctly maintained dependencies.
3. Trusted public keys are provisioned through an authenticated process.
4. Private signing keys remain outside untrusted archive inputs.
5. The caller chooses an appropriate verification policy.
6. Operating-system permissions provide the expected baseline isolation.
7. External checkpoint anchors, when used, are independently protected.
8. Security-sensitive failures are not silently converted into success.

If an assumption is not satisfied, the corresponding security guarantee may not hold.

## 11. Non-goals

The current project does not claim to provide:

- Protection against a fully compromised host operating system.
- Protection against malicious compiler or dependency supply chains.
- Confidentiality of archive contents through encryption.
- A complete secure extraction engine.
- Automatic recovery of compromised signing keys.
- A globally trusted timestamping authority.
- A tamper-proof audit log without external anchoring.
- Formal verification of all implementation code.
- Compliance certification or independent security certification.

## 12. Mitigation roadmap

### Priority 0 — Before enabling archive extraction

- Define a canonical archive path model.
- Represent regular files, directories, symlinks, and hard links explicitly.
- Reject unsupported entry types.
- Implement extraction-root containment using secure filesystem operations.
- Enforce actual decompressed byte and entry-count limits.
- Add traversal, link, collision, and race regression tests.

### Priority 1 — Before claiming authenticated archives

- Publish the canonical manifest serialization specification.
- Define domain-separated signature payloads.
- Recompute key fingerprints from loaded public keys.
- Complete supported algorithm verification or reject unsupported algorithms.
- Define trust-store integrity and revocation update procedures.
- Add negative cryptographic test vectors.

### Priority 2 — Audit and reproducibility hardening

- Define canonical audit-event encoding.
- Support externally anchored checkpoints.
- Specify freshness and replay policy.
- Define environment allowlisting and redaction.
- Validate timestamps before duration arithmetic.
- Test rollback, truncation, and stale evidence.

### Priority 3 — Continuous assurance

- Fuzz production parsers and verification paths.
- Add property-based tests for canonicalization and extraction.
- Run cross-platform filesystem tests.
- Audit dependency updates.
- Publish reproducible security test results.
- Obtain independent review before making strong security claims.

## 13. Required security test categories

The security test suite should eventually include:

- Absolute, parent-relative, drive-qualified, and UNC paths.
- Unicode normalization and case-folding collisions.
- Duplicate entries and conflicting entry types.
- Symlink and hard-link escape attempts.
- Integer overflow and size-limit boundaries.
- Truncated and malformed manifests.
- Digest changes and content substitution.
- Invalid signatures and unsupported algorithms.
- Wrong-key, expired-key, and revoked-key cases.
- Trust-store modification.
- Audit-chain reordering, truncation, and rollback.
- Replayed attestations and stale checkpoints.
- Secret-bearing environment values.
- Filesystem race and output collision scenarios.
- Parser fuzzing and serialization round-trip properties.

Tests must exercise production code paths, not merely duplicate simplified data structures.

## 14. Incident response and responsible disclosure

Security issues should be reported privately to the project maintainers before public disclosure when practical.

A report should include:

- A concise description of the vulnerability.
- Affected version or commit.
- Reproduction steps or a minimal test case.
- Expected and observed behavior.
- Potential impact and relevant environment details.

Maintainers should assess severity, identify affected releases, prepare a fix, add regression coverage, and publish an advisory when appropriate.

Do not include private keys, access tokens, or confidential research data in vulnerability reports.

## 15. Security claim policy

VERITAS-RS documentation and release notes must distinguish:

- Structural validation from cryptographic verification.
- Digest equality from authenticated integrity.
- Signature validity from signer trust.
- Provenance metadata from independently verified provenance.
- A local audit chain from externally anchored tamper evidence.
- Manifest size declarations from enforced runtime resource limits.
- CLI argument validation from secure filesystem execution.

A successful validation result must never be described as proof of a property that the implementation has not actually checked.

## 16. Review history

| Version | Status | Description |
|---|---|---|
| 0.1 | Initial | Establishes archive-security scope, threat register, known gaps, and mitigation roadmap |

This document should be updated whenever archive parsing, extraction, signature handling, trust management, or audit storage changes materially.
