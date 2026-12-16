# VERITAS-RS Literature Review Framework

**Document ID:** VERITAS-LR-001  
**Version:** 0.1.0  
**Status:** Research planning document

---

## 1. Purpose

This document defines the literature-review strategy for VERITAS-RS.

The review will identify established methods, standards, systems, and research results related to the integrity, authenticity, provenance, reproducibility, and auditability of scientific research artifacts.

It is intended to:

- Establish the state of the art.
- Identify existing standards and implementation approaches.
- Define meaningful comparison criteria.
- Identify limitations and open research questions.
- Prevent unsupported novelty claims.
- Inform the system architecture and experimental design.

This document is a review framework, not a completed systematic literature review.

## 2. Review questions

The literature review should answer the following questions:

1. Which cryptographic methods are commonly used to establish artifact integrity?
2. How do existing systems establish artifact authenticity and signer trust?
3. Which provenance models represent relationships between experiments, datasets, software, and outputs?
4. How do reproducible research systems capture computational environments?
5. Which audit-log architectures provide tamper evidence?
6. How do archive formats and extraction tools address malicious input?
7. Which approaches provide scalable verification of large artifact collections?
8. What limitations remain when these capabilities are combined?

## 3. Research areas

### 3.1 Cryptographic integrity

Investigate:

- Cryptographic hash functions.
- Content-addressable storage.
- Merkle trees.
- Manifest-based integrity verification.
- Domain separation.
- Canonical serialization.
- Streaming verification.

Candidate references and standards to examine:

- NIST Secure Hash Standard, FIPS 180-4.
- NIST SHA-3 Standard, FIPS 202.
- RFC 6962, Certificate Transparency.
- RFC 9162, Certificate Transparency Version 2.

Questions for analysis:

- How are artifact identities represented?
- How are large collections verified efficiently?
- How are hash algorithm identifiers encoded?
- How is canonicalization specified?
- How are algorithm transitions handled?

### 3.2 Digital signatures and trust

Investigate:

- Public-key cryptography.
- Digital signature formats.
- Key identification and fingerprints.
- Trust anchors.
- Key expiration and revocation.
- Certificate-based trust.
- Signature algorithm agility.

Candidate references and standards to examine:

- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
- FIPS 186-5, Digital Signature Standard.
- RFC 5280, Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- RFC 9052, CBOR Object Signing and Encryption (COSE) Structures.

Questions for analysis:

- What exactly does a signature authenticate?
- How is signer identity established?
- How are revoked or expired keys treated?
- How are signature algorithms negotiated or restricted?
- How can a verifier distinguish cryptographic validity from organizational trust?

### 3.3 Software supply-chain provenance

Investigate:

- Software bills of materials.
- Build provenance.
- Signed attestations.
- Artifact identity.
- Dependency metadata.
- Supply-chain verification.

Candidate references and systems to examine:

- in-toto framework.
- SLSA framework.
- SPDX specification.
- CycloneDX specification.
- Sigstore ecosystem.

Questions for analysis:

- Which provenance fields are mandatory?
- How is evidence authenticated?
- How are relationships between inputs and outputs represented?
- How are attestations verified independently?
- Which assumptions depend on trusted build infrastructure?

### 3.4 Scientific workflow provenance

Investigate:

- Scientific workflow systems.
- Provenance graphs.
- Experiment metadata.
- Dataset lineage.
- Workflow execution records.
- Reproducible computational pipelines.

Candidate references and systems to examine:

- W3C PROV Data Model.
- Research Object specifications.
- Workflow systems such as Nextflow and Snakemake.
- Scientific workflow provenance literature.

Questions for analysis:

- How are activities, agents, and entities represented?
- How are transformations linked to their inputs?
- How is provenance preserved across workflow stages?
- How can provenance be independently validated?
- What evidence is needed to reproduce an experiment?

### 3.5 Computational reproducibility

Investigate:

- Reproducible builds.
- Environment capture.
- Dependency pinning.
- Containerization.
- Deterministic execution.
- Randomness management.
- Numerical reproducibility.

Candidate references and systems to examine:

- Reproducible Builds project.
- Nix and functional package management.
- Guix.
- OCI image specifications.
- Research on deterministic and reproducible scientific computing.

Questions for analysis:

- What does reproducibility mean for different experiment classes?
- Which environmental variables affect results?
- How should nondeterministic computation be represented?
- Can exact reproducibility be distinguished from statistical reproducibility?
- Which dependencies cannot be captured by a lockfile?

### 3.6 Audit logs and tamper evidence

Investigate:

- Append-only logs.
- Hash chains.
- Merkle trees.
- Signed checkpoints.
- External timestamping.
- Transparency services.
- Log consistency proofs.

Candidate references and standards to examine:

- RFC 6962.
- RFC 9162.
- W3C PROV.
- Research on tamper-evident logging and transparency systems.

Questions for analysis:

- Which attacks can a hash chain detect?
- Can truncation be detected without an external checkpoint?
- How are checkpoints authenticated?
- How are concurrent events ordered?
- What evidence is required for independent audit?

### 3.7 Archive security

Investigate:

- Archive path validation.
- Path traversal.
- Symbolic and hard links.
- Duplicate entries.
- Decompression limits.
- Parser robustness.
- Resource exhaustion.
- Safe extraction.

Candidate systems and formats to examine:

- ZIP format specifications.
- TAR format specifications.
- Rust archive-processing libraries.
- Secure file extraction research.
- Parser fuzzing methodologies.

Questions for analysis:

- Which path representations are ambiguous?
- How are links and special file types handled?
- How are decompression bombs mitigated?
- Are declared sizes independently checked?
- How can parser behavior be tested against malformed inputs?

### 3.8 Performance and systems engineering

Investigate:

- Streaming I/O.
- Parallel hashing.
- Memory-bounded processing.
- Zero-copy parsing.
- Concurrent verification.
- Benchmark methodology.
- Resource accounting.

Questions for analysis:

- Which operations dominate verification time?
- How does performance change with entry count?
- How does memory usage scale with artifact size?
- When does parallel processing improve throughput?
- What is the cost of cryptographic verification?

## 4. Comparison framework

Each reviewed system or publication should be evaluated using consistent criteria.

| Dimension | Questions |
|---|---|
| Integrity | Can artifact modification be detected? |
| Authenticity | Can signer identity and trust be evaluated? |
| Provenance | Are artifact relationships represented? |
| Reproducibility | Are execution conditions captured? |
| Auditability | Is historical tampering detectable? |
| Security | Are adversarial inputs considered? |
| Scalability | Are large collections supported? |
| Interoperability | Are formats and protocols documented? |
| Usability | Can independent researchers operate the system? |
| Evidence | Are claims supported by reproducible experiments? |

Do not assign numerical scores without documented scoring rules and supporting evidence.

## 5. Search strategy

Use academic and standards sources, including:

- Google Scholar.
- Semantic Scholar.
- Crossref.
- OpenAlex.
- ACM Digital Library.
- IEEE Xplore.
- USENIX proceedings.
- arXiv.
- Official standards organizations.
- Official project documentation.

Suggested search phrases:

- "scientific artifact provenance verification"
- "reproducible computational research"
- "tamper evident audit logging"
- "cryptographic artifact manifests"
- "software supply chain attestations"
- "content addressed scientific data"
- "secure archive extraction"
- "reproducible machine learning experiments"
- "Merkle tree integrity verification"
- "deterministic scientific workflows"

Record the exact query, search date, source, and selection rationale.

## 6. Inclusion and exclusion criteria

### Include

- Peer-reviewed research relevant to the research questions.
- Official standards and specifications.
- Established open-source implementations.
- Studies with reproducible methods.
- Work that provides measurable security or performance evidence.
- Foundational publications needed to understand a method.

### Exclude or separately classify

- Unsupported marketing claims.
- Unverifiable technical descriptions.
- Duplicate publications.
- Sources unrelated to the research questions.
- Results without sufficient methodological detail.
- Outdated recommendations when superseded by authoritative standards.

Preprints may be included but must be clearly identified as preprints.

## 7. Evidence extraction template

For every selected source, record:

| Field | Description |
|---|---|
| Reference ID | Internal review identifier |
| Full citation | Authors, title, venue, year |
| DOI or URL | Persistent source location |
| Publication type | Standard, paper, preprint, implementation |
| Research problem | Problem addressed |
| Method | Proposed technical approach |
| Assumptions | Security and operational assumptions |
| Evaluation | Experimental or analytical method |
| Findings | Results reported by the source |
| Limitations | Limitations identified by authors or reviewers |
| Relevance | Related VERITAS-RS research question |
| Review status | Pending, reviewed, or excluded |

Maintain exact bibliographic metadata and verify publication details against the publisher or standards organization.

## 8. Relationship to VERITAS-RS

The literature review must inform, rather than predetermine, the architecture.

| Research area | VERITAS-RS component |
|---|---|
| Cryptographic integrity | Archive integrity and manifest verification |
| Digital signatures | Signature envelopes and trust policies |
| Provenance | Provenance binding and validation |
| Reproducibility | Environment and dependency fingerprints |
| Audit logging | Event chains and checkpoints |
| Archive security | Import/export validation |
| Performance | Verification benchmarks |

A component's existence does not establish that its implementation satisfies the relevant research requirements.

## 9. Gap analysis

For every identified limitation in existing work:

1. Identify the source and exact claim.
2. Explain the limitation in its original context.
3. Determine whether the limitation is still present in current versions.
4. Identify other systems that address the same issue.
5. State whether VERITAS-RS addresses it.
6. Define the experiment required to evaluate the proposed solution.

Do not describe an issue as an open research gap merely because it is absent from one implementation.

## 10. Novelty assessment

Potential novelty must be evaluated through comparison with:

- Existing standards.
- Existing research prototypes.
- Mature open-source implementations.
- Closely related scientific workflow systems.
- Software supply-chain verification frameworks.

A contribution may be valuable through integration, usability, performance, formalization, or evaluation even when its individual techniques are established.

The final manuscript must distinguish:

- Established techniques reused by the project.
- Engineering contributions.
- New system-level combinations.
- New algorithms or formal methods, if any.
- Empirical findings obtained from experiments.

## 11. Research integrity

The review must:

- Cite primary sources where possible.
- Distinguish reported findings from our interpretation.
- Avoid fabricated references and quotations.
- Preserve publication and version information.
- Record conflicting findings.
- Report negative results.
- Avoid claiming that a system is secure based solely on its documentation.
- Respect software licenses and publication restrictions.

## 12. Deliverables

The completed review should produce:

1. A verified bibliography.
2. A search and selection log.
3. A structured evidence-extraction table.
4. A comparison of related systems.
5. A research-gap analysis.
6. An updated set of research questions.
7. A documented novelty assessment.
8. A bibliography suitable for the scientific manuscript.

## 13. Review status

This document defines the review process. It does not claim that the literature has already been exhaustively searched or that the proposed research contributions are novel.

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Initial | Defines literature-review scope and methodology |
