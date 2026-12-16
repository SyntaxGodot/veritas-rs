# VERITAS-RS Experimental Protocol

**Document ID:** VERITAS-EXP-001  
**Version:** 0.1.0  
**Status:** Proposed research protocol

---

## 1. Purpose

This protocol defines how VERITAS-RS should be evaluated experimentally.

The goal is to produce reproducible evidence about correctness, integrity verification, authenticity, reproducibility, scalability, and performance.

Experiments must distinguish demonstrated results from expected outcomes and proposed capabilities.

## 2. Research questions

The initial evaluation addresses the following questions.

**RQ1 — Integrity:** Can VERITAS-RS reliably detect modifications to archived artifact content?

**RQ2 — Authenticity:** Can the system distinguish valid signatures from invalid signatures and untrusted signers?

**RQ3 — Reproducibility:** Can the system detect differences in artifact inputs, configurations, dependencies, and execution metadata?

**RQ4 — Scalability:** How does verification cost change with archive size and entry count?

**RQ5 — Security:** Can the validation pipeline reject malformed and adversarial archive metadata?

**RQ6 — Auditability:** Can modifications to recorded audit events be detected under the documented checkpoint and trust assumptions?

## 3. Hypotheses

The following hypotheses are proposed for experimental evaluation.

- H1: Content modification causes a digest mismatch with overwhelming probability.
- H2: Invalid signatures are rejected by the supported verification implementation.
- H3: Changes to fingerprinted configuration inputs produce different reproducibility fingerprints.
- H4: Verification resource consumption can be bounded through explicit input and processing limits.
- H5: Audit-chain validation detects modifications to events covered by the verified chain.
- H6: Verification throughput varies with payload size, entry count, algorithm, and storage behavior.

These hypotheses are not experimental findings. They require measured evidence.

## 4. Independent variables

Experiments may vary:

- Archive entry count.
- Total archive size.
- Individual file size.
- Content distribution.
- Digest algorithm.
- Signature algorithm where implemented.
- Manifest metadata size.
- Path depth.
- Invalid-entry proportion.
- Audit-chain length.
- Reproducibility configuration differences.
- Verification policy strictness.

## 5. Dependent variables

Record the following where applicable:

- Verification success or failure.
- Detection accuracy for controlled modifications.
- False acceptance count.
- False rejection count.
- Processing latency.
- Throughput.
- Peak memory usage.
- CPU utilization.
- Number of processed entries.
- Number and severity of findings.
- Report generation time.

Security experiments must prioritize correctness and safe rejection over throughput.

## 6. Controlled variables

Keep the following constant within each comparison:

- Hardware.
- Operating system.
- Rust toolchain.
- Dependency versions.
- Compiler optimization settings.
- Dataset generation procedure.
- Benchmark implementation revision.
- Verification configuration.
- Measurement procedure.

Any unavoidable differences must be recorded.

## 7. Dataset design

Use synthetic datasets initially.

Dataset categories:

| Dataset | Characteristics | Purpose |
|---|---|---|
| D1 | Small files and few entries | Fixed overhead |
| D2 | Medium files and moderate entries | Typical research workload |
| D3 | Large files | Hashing throughput |
| D4 | Many small files | Entry-processing overhead |
| D5 | Mixed file sizes | Representative workload |
| D6 | Malformed manifests | Validation behavior |
| D7 | Modified content | Integrity detection |
| D8 | Invalid signatures | Authenticity rejection |
| D9 | Long audit histories | Audit scalability |

Every generated dataset must record:
- Generator version.
- Random seed.
- Entry count.
- Total bytes.
- Content-generation method.
- Dataset identifier.

Do not include private research data without authorization.

## 8. Experimental procedure

For each experiment:

1. Identify the research question.
2. State the hypothesis.
3. Record the repository commit.
4. Prepare the dataset.
5. Validate dataset integrity.
6. Configure the system.
7. Execute a warm-up if applicable.
8. Run repeated measurements.
9. Preserve raw outputs.
10. Analyze results.
11. Record anomalies.
12. Document limitations.

Security experiments must also preserve the exact adversarial input that triggered a finding.

## 9. Baseline systems

Comparisons should use relevant independent implementations where possible.

Potential baselines include:
- Direct SHA-256 hashing.
- Direct BLAKE3 hashing.
- Standard JSON parsing.
- A minimal manifest-validation implementation.
- An established archive utility for container-processing comparisons.

Baselines must use equivalent input data and comparable security requirements.

A faster baseline that omits required verification steps is not an equivalent security comparison.

## 10. Statistical methodology

Use repeated independent measurements.

Report:
- Sample count.
- Mean.
- Median.
- Standard deviation.
- Relevant percentiles.
- Confidence intervals when assumptions permit.

Do not remove outliers without a documented reason.

For binary security outcomes, report the number of accepted and rejected cases separately.

A finite test campaign cannot prove the absence of all vulnerabilities.

## 11. Correctness evaluation

For every supported verification operation, include:

- Valid input cases.
- Invalid input cases.
- Boundary cases.
- Malformed input cases.
- Tampering cases.
- Unsupported-feature cases.

Expected results must be defined before execution.

Where possible, compare outputs against independent reference implementations and published cryptographic test vectors.

## 12. Reproducibility requirements

Each experiment must preserve:

- Git commit identifier.
- Rust and Cargo versions.
- Operating system.
- CPU model.
- Relevant hardware information.
- Dependency versions.
- Dataset identifiers.
- Random seeds.
- Exact execution commands.
- Raw measurements.
- Analysis scripts.

Results should be reproducible by another researcher using the documented procedure.

## 13. Threats to validity

Potential limitations include:

- Synthetic data not representing real research archives.
- Hardware-specific performance behavior.
- Compiler and dependency differences.
- Measurement noise.
- Incomplete production archive functionality.
- Limited adversarial test coverage.
- Incorrect baseline equivalence.
- Incomplete environment capture.

Every publication must discuss relevant limitations.

## 14. Result interpretation

Results must distinguish:

- Observed behavior.
- Statistical evidence.
- Engineering assumptions.
- Expected behavior.
- Untested functionality.

A passing test demonstrates behavior for its tested cases. It does not establish universal correctness.

A valid signature establishes cryptographic verification under the selected key and algorithm. It does not independently establish that the signer is trustworthy.

## 15. Publication artifacts

A research experiment should produce:

1. Protocol document.
2. Dataset description.
3. Dataset generator or acquisition procedure.
4. Raw results.
5. Analysis scripts.
6. Figures and tables.
7. Environment metadata.
8. Reproduction instructions.
9. Limitations and threats to validity.

Artifacts should be versioned and associated with a specific repository revision.

## 16. Review history

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Proposed | Initial experimental protocol |
