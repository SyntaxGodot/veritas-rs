# VERITAS-RS Baseline Systems and Comparative Evaluation

**Document ID:** VERITAS-BASELINE-001  
**Version:** 0.1.0  
**Status:** Research planning document

---

## 1. Purpose

This document defines the baseline systems, standards, and reference implementations to consider when evaluating VERITAS-RS.

The purpose is to establish fair comparisons for:

- Artifact integrity.
- Digital signatures.
- Provenance.
- Reproducibility.
- Auditability.
- Archive security.
- Performance.
- Interoperability.

A baseline is a reference point, not necessarily a direct competitor. Different tools may solve different parts of the research problem.

## 2. Comparison principles

All comparisons must follow these principles:

1. Compare equivalent functionality.
2. Use documented versions.
3. Record configuration and execution environment.
4. Avoid comparing different security guarantees as if they were equivalent.
5. Use identical input artifacts where possible.
6. Separate functional comparison from performance comparison.
7. Include limitations and assumptions.
8. Publish benchmark procedures.
9. Avoid unsupported superiority claims.
10. Preserve raw measurements.

A tool must not be penalized for functionality outside its intended scope.

## 3. Baseline categories

### 3.1 Cryptographic integrity

Candidate baselines:

- SHA-256 command-line implementations.
- BLAKE3 reference implementations.
- OpenSSL digest utilities.
- Standard checksum utilities.

Comparison dimensions:

| Dimension | Measurement |
|---|---|
| Digest correctness | Known-answer test results |
| Throughput | Bytes per second |
| Memory usage | Peak resident memory |
| Streaming support | Large-file processing behavior |
| Error handling | Invalid input behavior |
| Interoperability | Digest format compatibility |

Important distinction:

A checksum utility generally verifies content against an expected digest. It does not automatically establish that the expected digest came from a trusted source.

### 3.2 Digital signatures

Candidate baselines:

- OpenSSL command-line signature operations.
- OpenSSH public-key signature infrastructure.
- Minisign.
- Sigstore tooling.
- Implementations of standardized signature algorithms.

Comparison dimensions:

- Supported algorithms.
- Signature correctness.
- Key identification.
- Trust configuration.
- Revocation handling.
- Key lifecycle.
- Verification latency.
- Interoperability.

Do not assume that two systems have equivalent trust models simply because both verify digital signatures.

### 3.3 Software supply-chain provenance

Candidate baselines:

- in-toto.
- SLSA provenance.
- Sigstore.
- SPDX.
- CycloneDX.

Comparison dimensions:

- Artifact identity.
- Provenance representation.
- Evidence authentication.
- Attestation verification.
- Dependency metadata.
- Policy enforcement.
- Interoperability.
- Verification complexity.

These systems have different purposes. For example, a software bill of materials is not equivalent to an authenticated execution attestation.

### 3.4 Scientific provenance and workflows

Candidate baselines:

- W3C PROV Data Model.
- Research Object approaches.
- Nextflow.
- Snakemake.
- Other documented scientific workflow systems.

Comparison dimensions:

- Input/output relationships.
- Activity representation.
- Agent identity.
- Dataset lineage.
- Execution metadata.
- Workflow reproducibility.
- Export formats.

The comparison should distinguish provenance representation from cryptographic authentication of provenance.

### 3.5 Reproducible environments

Candidate baselines:

- Nix.
- GNU Guix.
- Reproducible Builds.
- OCI image-based workflows.
- Dependency lockfile verification.

Comparison dimensions:

- Dependency pinning.
- Environment description.
- Deterministic builds.
- Configuration identity.
- Portability.
- Execution isolation.
- Reproduction procedure.

An environment fingerprint alone does not guarantee that an experiment can be reproduced.

### 3.6 Audit and transparency systems

Candidate baselines:

- Certificate Transparency implementations.
- Trillian.
- Rekor transparency log.
- Append-only hash-chain implementations.
- Conventional structured audit logging.

Comparison dimensions:

- Append-only guarantees.
- Hash-chain or Merkle-tree structure.
- Checkpoint authentication.
- Inclusion proofs.
- Consistency proofs.
- Truncation detection.
- Verification cost.

A local hash chain and a publicly witnessed transparency log provide different security guarantees.

### 3.7 Archive processing

Candidate baselines:

- libarchive.
- Rust archive-processing libraries.
- ZIP implementations.
- TAR implementations.
- Standard operating-system extraction tools.

Comparison dimensions:

- Format support.
- Path validation.
- Link handling.
- Duplicate-entry behavior.
- Size limits.
- Malformed input handling.
- Streaming behavior.
- Resource consumption.

Only compare extraction behavior when the baseline actually performs extraction. Manifest validation and filesystem extraction are different operations.

## 4. Initial candidate baseline register

The following register identifies candidates for investigation. It does not imply that all candidates have already been installed, tested, or evaluated.

| ID | Candidate | Research area |
|---|---|---|
| B01 | OpenSSL | Cryptographic operations |
| B02 | BLAKE3 reference implementation | Content hashing |
| B03 | Minisign | Digital signatures |
| B04 | Sigstore | Artifact signing and transparency |
| B05 | in-toto | Supply-chain provenance |
| B06 | SLSA | Build provenance framework |
| B07 | SPDX | Software component metadata |
| B08 | CycloneDX | Software bill of materials |
| B09 | W3C PROV | Provenance data model |
| B10 | Nix | Reproducible environments |
| B11 | GNU Guix | Reproducible environments |
| B12 | Trillian | Transparency log infrastructure |
| B13 | libarchive | Archive processing |
| B14 | Rust archive libraries | Archive processing |

Before experimentation, record the exact version and configuration of each selected candidate.

## 5. Functional comparison matrix

For each selected baseline, create a matrix using the following classifications:

- Supported.
- Partially supported.
- Not supported.
- Not applicable.
- Not evaluated.

Example:

| Capability | VERITAS-RS | Baseline |
|---|---|---|
| Content digest verification | To evaluate | To evaluate |
| Signature verification | To evaluate | To evaluate |
| Explicit signer trust policy | To evaluate | To evaluate |
| Provenance validation | To evaluate | To evaluate |
| Reproducibility comparison | To evaluate | To evaluate |
| Audit-chain verification | To evaluate | To evaluate |
| Resource limits | To evaluate | To evaluate |
| Archive extraction | To evaluate | To evaluate |

Do not populate cells based solely on project names or marketing descriptions. Verify capabilities against versioned documentation and tests.

## 6. Performance baseline protocol

Performance comparisons must use equivalent workloads.

### 6.1 Workload controls

Record:

- Input file sizes.
- Number of archive entries.
- Entry-size distribution.
- Data characteristics.
- Digest algorithm.
- Verification options.
- Number of repetitions.
- Warm-up procedure.
- Operating system.
- CPU model.
- Memory capacity.
- Storage medium.
- Software versions.

### 6.2 Measurements

Collect:

- Wall-clock time.
- CPU time.
- Throughput.
- Peak resident memory.
- Bytes read.
- Bytes written.
- Failed operations.
- Verification result.

### 6.3 Fairness requirements

- Use identical input data.
- Use equivalent security settings.
- Avoid comparing debug builds with optimized builds.
- Document parallelism settings.
- Avoid background workloads where practical.
- Report warm and cold cache conditions separately when relevant.
- Repeat measurements.
- Preserve raw output.

## 7. Correctness comparison

A common corpus should contain:

1. Valid artifacts.
2. Modified artifacts.
3. Invalid signatures.
4. Unauthorized signers.
5. Inconsistent provenance.
6. Invalid audit records.
7. Malformed archive metadata.
8. Boundary-size inputs.

For each system, distinguish:

- Correct acceptance.
- Correct rejection.
- False acceptance.
- False rejection.
- Unsupported input.
- Operational failure.

An unsupported feature must not automatically be counted as a security failure.

## 8. Security comparison

Security comparisons must describe each baseline's threat model.

Record:

- Protected assets.
- Attacker capabilities.
- Trust assumptions.
- Cryptographic assumptions.
- Input validation boundaries.
- Key management model.
- External dependencies.
- Known limitations.

Do not infer that one system is more secure merely because it implements more features.

Security conclusions require evidence from design analysis, testing, and, where appropriate, independent review.

## 9. Interoperability experiments

Potential interoperability experiments include:

- Verify standard digest outputs across implementations.
- Verify signatures produced by independent implementations.
- Parse documented provenance representations.
- Exchange archive manifests.
- Compare reproducibility metadata.
- Validate externally generated test fixtures.

For each experiment, record:

- Producer implementation.
- Consumer implementation.
- Format version.
- Required transformations.
- Compatibility outcome.
- Any lossy conversion.

A successful JSON round trip within VERITAS-RS does not demonstrate interoperability with another implementation.

## 10. Baseline selection criteria

Select a baseline when it:

- Addresses a relevant research question.
- Has accessible documentation.
- Has a version that can be identified.
- Can be configured reproducibly.
- Supports a meaningful comparison.
- Has a sufficiently clear operational model.

Avoid adding numerous baselines that measure essentially the same behavior without adding useful evidence.

## 11. Limitations of comparative evaluation

Potential limitations include:

- Different feature scopes.
- Different default configurations.
- Different programming languages.
- Different cryptographic libraries.
- Different storage interfaces.
- Different trust assumptions.
- Different levels of optimization.
- Version-specific behavior.

These limitations must be reported rather than hidden.

## 12. Results presentation

Each comparative report should contain:

1. Research question.
2. Selected baselines.
3. Exact versions.
4. Experimental configuration.
5. Workload description.
6. Correctness results.
7. Performance measurements.
8. Resource measurements.
9. Security assumptions.
10. Limitations.
11. Raw data location.
12. Reproduction instructions.

Results should be presented with uncertainty and sufficient context.

## 13. Relationship to research hypotheses

| Hypothesis | Baseline category |
|---|---|
| H1 | Cryptographic integrity |
| H2 | Digital signatures |
| H3 | Canonicalization and reproducibility |
| H4 | Provenance |
| H5 | Audit and transparency |
| H6 | Archive security |
| H7 | Performance and scalability |

## 14. Novelty and contribution assessment

The baseline study must determine whether VERITAS-RS contributes through:

- A new algorithm.
- A new formal model.
- A new integration architecture.
- A new verification policy model.
- Improved interoperability.
- Better measured resource efficiency.
- More reproducible evaluation.
- A useful open-source implementation.

The final research contribution may be a combination of established techniques. Such a contribution must be described accurately and compared with existing integrated systems.

## 15. Review status

This document defines candidate baselines and comparison procedures. It does not report completed comparative experiments or establish superiority over existing systems.

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Initial | Establishes baseline register and evaluation strategy |
