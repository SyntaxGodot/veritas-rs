# VERITAS-RS Research Hypotheses

**Document ID:** VERITAS-HYP-001
**Version:** 0.1.0
**Status:** Proposed hypotheses

---

## 1. Purpose

This document defines the hypotheses that guide the experimental evaluation of VERITAS-RS.

Each hypothesis must be:

- Explicitly stated.
- Falsifiable.
- Connected to measurable variables.
- Evaluated using a documented experimental procedure.
- Supported by reproducible evidence before being accepted.

No hypothesis in this document is considered proven.

## 2. Research context

VERITAS-RS investigates verification of research artifacts through:

1. Cryptographic integrity.
2. Signature authenticity and trust.
3. Provenance validation.
4. Reproducibility evidence.
5. Tamper-evident auditing.
6. Secure archive processing.
7. Performance and scalability.

The hypotheses below correspond to these research dimensions.

## 3. Hypothesis H1 — Artifact integrity

**Statement**

A cryptographic content-verification process detects modifications to artifacts when the expected digest is independently trusted.

**Null hypothesis (H0-1)**

The verification process does not reliably distinguish unmodified artifacts from artifacts whose contents have been modified.

**Alternative hypothesis (H1)**

The verification process detects all modifications represented in the defined test corpus, subject to the cryptographic assumptions and implementation correctness.

**Independent variables**
- Artifact modification type.
- Artifact size.
- Digest algorithm.
- Number of archive entries.

**Dependent variables**
- Detection outcome.
- Verification latency.
- Throughput.
- Memory consumption.

**Experimental method**
1. Generate a controlled artifact corpus.
2. Compute reference digests.
3. Verify unmodified artifacts.
4. Apply controlled modifications.
5. Verify modified artifacts.
6. Compare results against independently computed digests.

**Acceptance criteria**
- All valid reference artifacts pass.
- All controlled modifications in the test corpus are detected.
- No unexpected acceptance occurs in the defined regression suite.

This experiment does not prove collision resistance or eliminate the need to protect the expected digest.

## 4. Hypothesis H2 — Signature authenticity

**Statement**

A verification process combining cryptographic signature validation with explicit trust policy rejects signatures that are cryptographically invalid or whose signers are not trusted under the configured policy.

**Null hypothesis (H0-2)**

The trust-policy verification process cannot reliably distinguish accepted signers from invalid or unauthorized signers.

**Alternative hypothesis (H2)**

The process rejects every invalid or unauthorized signer case in the defined test corpus while accepting valid signatures from authorized signers.

**Independent variables**
- Signing key.
- Verification key.
- Signature validity.
- Key status.
- Trust-policy configuration.
- Algorithm identifier.

**Dependent variables**
- Acceptance or rejection.
- Rejection reason.
- Verification latency.

**Experimental method**
1. Generate test signing keys.
2. Sign controlled messages.
3. Verify using matching and nonmatching keys.
4. Test modified messages and signatures.
5. Test expired and revoked key states.
6. Test unsupported algorithms.
7. Evaluate policy decisions independently from cryptographic verification.

**Acceptance criteria**
- Valid signatures from authorized keys are accepted.
- Invalid signatures are rejected.
- Unauthorized keys are rejected.
- Revoked keys are rejected when the policy requires revocation enforcement.
- Unsupported algorithms are rejected.

Cryptographic validity alone must never be interpreted as proof of organizational trust.

## 5. Hypothesis H3 — Deterministic metadata fingerprints

**Statement**

A formally specified canonicalization process produces identical fingerprints for equivalent metadata representations.

**Null hypothesis (H0-3)**

Equivalent metadata representations produce inconsistent fingerprints.

**Alternative hypothesis (H3)**

Equivalent metadata representations produce identical fingerprints under the specified canonicalization rules, while meaningful changes produce different fingerprints in the test corpus.

**Independent variables**
- Key ordering.
- Whitespace.
- Numeric representation.
- Optional fields.
- Unicode representation.
- Metadata values.

**Dependent variables**
- Fingerprint equality.
- Canonical serialization output.
- Processing time.

**Experimental method**
1. Construct semantically equivalent metadata objects.
2. Serialize them using the proposed canonicalization rules.
3. Calculate fingerprints.
4. Construct semantically different objects.
5. Compare canonical representations and fingerprints.

**Acceptance criteria**
- Equivalent representations produce identical canonical bytes.
- Equivalent representations produce identical fingerprints.
- Defined meaningful changes produce different fingerprints in the regression corpus.
- Unsupported or ambiguous representations are rejected or explicitly normalized.

Hash equality is not a mathematical proof that two arbitrary inputs are identical.

## 6. Hypothesis H4 — Provenance consistency

**Statement**

Provenance validation detects inconsistent relationships between artifacts, experiment configurations, and execution evidence.

**Null hypothesis (H0-4)**

The validation process cannot reliably detect inconsistent provenance records.

**Alternative hypothesis (H4)**

The validation process rejects all deliberately inconsistent provenance cases in the defined test corpus.

**Independent variables**
- Artifact identity.
- Dataset fingerprint.
- Configuration fingerprint.
- Execution metadata.
- Provenance relationship.
- Evidence completeness.

**Dependent variables**
- Validation status.
- Number of detected inconsistencies.
- False acceptance count.
- Validation latency.

**Experimental method**
1. Construct valid provenance records.
2. Validate their internal relationships.
3. Modify individual relationships.
4. Remove required evidence.
5. Introduce mismatched artifact identifiers.
6. Compare detected inconsistencies with known injected faults.

**Acceptance criteria**
- Valid records satisfy all required consistency checks.
- Deliberately inconsistent records are rejected.
- Missing mandatory evidence is reported.
- Findings identify the relevant failed validation rule.

Structural consistency does not independently authenticate the source of provenance evidence.

## 7. Hypothesis H5 — Tamper-evident audit records

**Statement**

A hash-linked audit structure detects modifications to covered events when the verifier possesses a trusted reference or authenticated checkpoint.

**Null hypothesis (H0-5)**

The audit verification process cannot reliably detect modifications to covered records.

**Alternative hypothesis (H5)**

The process detects all defined event modifications, reordering, and checkpoint inconsistencies in the test corpus.

**Independent variables**
- Event count.
- Modification type.
- Event order.
- Checkpoint position.
- Checkpoint authenticity.

**Dependent variables**
- Chain-validation result.
- Detection rate.
- Verification latency.
- Memory usage.

**Experimental method**
1. Generate valid audit sequences.
2. Calculate event links.
3. Establish trusted checkpoints.
4. Modify event contents.
5. Reorder or remove events.
6. Validate the resulting sequences.
7. Compare results against the original reference sequence.

**Acceptance criteria**
- Untampered sequences validate.
- Modified covered events are detected.
- Invalid checkpoint references are rejected.
- Sequence inconsistencies are reported.

A hash chain without an independently trusted checkpoint cannot guarantee detection of every form of history truncation.

## 8. Hypothesis H6 — Bounded archive processing

**Statement**

Explicit archive-processing limits prevent inputs exceeding configured structural and resource bounds from being accepted for processing.

**Null hypothesis (H0-6)**

Configured limits do not reliably constrain archive processing.

**Alternative hypothesis (H6)**

All defined inputs exceeding configured limits are rejected before the protected processing stage.

**Independent variables**
- Declared archive size.
- Entry count.
- Individual entry size.
- Path structure.
- Duplicate entry count.
- Metadata size.
- Malformed input characteristics.

**Dependent variables**
- Acceptance or rejection.
- Peak memory consumption.
- Processing time.
- Error classification.

**Experimental method**
1. Construct valid archives within policy limits.
2. Construct inputs just below each limit.
3. Construct inputs at the limit.
4. Construct inputs exceeding each limit.
5. Introduce malformed and adversarial structures.
6. Measure resource usage and outcomes.

**Acceptance criteria**
- Valid inputs within limits are handled according to policy.
- Inputs exceeding mandatory limits are rejected.
- No tested input causes an uncontrolled resource allocation.
- Error reporting is deterministic for equivalent invalid inputs.

Manifest-level checks alone do not establish safe extraction. Actual decompression and filesystem operations require separate security validation.

## 9. Hypothesis H7 — Verification performance

**Statement**

The performance cost of VERITAS-RS verification can be characterized across artifact sizes and entry distributions, and implementation optimizations can improve measured throughput without changing required verification outcomes.

**Null hypothesis (H0-7)**

The evaluated optimization does not produce a measurable performance improvement under the specified benchmark conditions.

**Alternative hypothesis (H7)**

The evaluated optimization produces a statistically supported improvement in at least one predefined performance metric without reducing verification correctness.

**Independent variables**
- Artifact size.
- Entry count.
- Entry-size distribution.
- Hash algorithm.
- Execution configuration.
- Optimization strategy.

**Dependent variables**
- Throughput.
- End-to-end latency.
- CPU utilization.
- Peak memory usage.

**Experimental method**
1. Define a stable benchmark corpus.
2. Measure an unoptimized baseline.
3. Apply one optimization at a time.
4. Repeat measurements under controlled conditions.
5. Record hardware and software environment.
6. Compare distributions and confidence intervals.

**Acceptance criteria**
- Benchmark runs are reproducible.
- Performance differences are reported with uncertainty.
- Correctness tests pass for all evaluated implementations.
- Any performance improvement is demonstrated rather than assumed.

A performance improvement on one machine does not establish universal superiority.

## 10. Cross-hypothesis controls

The following controls should be applied wherever relevant:

- Use fixed and documented datasets.
- Preserve exact software versions.
- Record hardware and operating-system information.
- Separate development and evaluation datasets.
- Use deterministic test inputs where possible.
- Keep test seeds and generation procedures.
- Repeat performance experiments.
- Record failed runs and exclusions.
- Avoid changing multiple experimental variables simultaneously.
- Preserve raw results.

## 11. Statistical analysis

For quantitative experiments:

1. Define the primary metric before data collection.
2. Report sample size.
3. Report mean and standard deviation where appropriate.
4. Report median and interquartile range for skewed distributions.
5. Use confidence intervals for estimated effects.
6. Select statistical tests based on the data and experimental design.
7. Report effect sizes where meaningful.
8. Avoid interpreting statistical significance as practical significance.

Correctness and security acceptance tests should not be replaced by aggregate statistical scores.

## 12. Falsification and negative results

A hypothesis must be rejected, revised, or left inconclusive when:

- A counterexample violates its acceptance criteria.
- An implementation fails a required test.
- The experiment cannot isolate the relevant variable.
- The dataset does not represent the stated evaluation domain.
- Measurement uncertainty prevents a supported conclusion.

Negative findings must remain in the experimental record.

## 13. Traceability

| Hypothesis | Research question | Primary evidence |
|---|---|---|
| H1 | RQ1 | Integrity regression tests |
| H2 | RQ2 | Signature and trust-policy tests |
| H3 | RQ4 | Canonicalization experiments |
| H4 | RQ3 | Provenance validation tests |
| H5 | RQ5 | Audit tampering experiments |
| H6 | RQ6 | Resource-boundary and adversarial tests |
| H7 | RQ7 | Reproducible benchmark results |

## 14. Review status

These hypotheses are proposed research statements. They must be refined after implementation review, literature analysis, and pilot experiments.

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Initial | Defines falsifiable research hypotheses and evaluation criteria |
