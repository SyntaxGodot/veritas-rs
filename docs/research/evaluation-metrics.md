# VERITAS-RS Evaluation Metrics

**Document ID:** VERITAS-METRICS-001  
**Version:** 0.1.0  
**Status:** Research planning document

---

## 1. Purpose

This document defines the metrics used to evaluate VERITAS-RS.

The evaluation covers:

- Functional correctness.
- Integrity verification.
- Signature authenticity.
- Provenance consistency.
- Reproducibility.
- Audit-chain verification.
- Archive security.
- Performance.
- Resource consumption.
- Operational usability.

Metrics must be defined before final evaluation runs. Results must include enough context for independent interpretation and reproduction.

## 2. Metric categories

Metrics are divided into five categories.

| Category | Purpose |
|---|---|
| Correctness | Determine whether verification decisions are correct |
| Security | Evaluate resistance to defined adversarial cases |
| Performance | Measure time and throughput |
| Resource usage | Measure CPU, memory, and storage requirements |
| Reproducibility | Measure consistency across repeated runs and environments |

Correctness and security requirements are not interchangeable with performance objectives.

## 3. Integrity metrics

### 3.1 Modification detection rate

Measures the proportion of deliberately modified artifacts correctly rejected.

\[
MDR = \frac{TP}{TP + FN}
\]

Where:

- TP = modified artifacts correctly detected.
- FN = modified artifacts incorrectly accepted.

Report the test corpus size and modification categories.

### 3.2 False rejection rate

Measures the proportion of valid artifacts incorrectly rejected.

\[
FRR = \frac{FP}{FP + TN}
\]

For this metric:

- FP = valid artifacts incorrectly rejected.
- TN = valid artifacts correctly accepted.

The terminology must remain consistent with the classification convention used in each experiment.

### 3.3 Digest throughput

\[
Throughput = \frac{B}{T}
\]

Where:

- B = total bytes processed.
- T = elapsed processing time in seconds.

Report units explicitly, such as MiB/s or GiB/s.

### 3.4 Digest correctness

Count mismatches between implementation output and independently verified known-answer test vectors.

Required result for the defined test vectors: zero mismatches.

## 4. Signature and trust metrics

### 4.1 Invalid-signature rejection rate

\[
ISR = \frac{\text{Invalid signatures rejected}}
{\text{Invalid signatures tested}}
\]

### 4.2 Unauthorized-signer rejection rate

\[
USR = \frac{\text{Unauthorized signers rejected}}
{\text{Unauthorized signers tested}}
\]

### 4.3 Valid-signature acceptance rate

\[
VSA = \frac{\text{Valid authorized signatures accepted}}
{\text{Valid authorized signatures tested}}
\]

Report separate results for:

- Invalid signatures.
- Wrong public keys.
- Revoked keys.
- Expired keys.
- Unsupported algorithms.
- Policy violations.

A single aggregate score can hide an important failure category and must not replace category-level reporting.

## 5. Provenance metrics

### 5.1 Inconsistency detection rate

\[
IDR = \frac{\text{Injected inconsistencies detected}}
{\text{Injected inconsistencies}}
\]

### 5.2 Evidence completeness

\[
EC = \frac{\text{Required evidence fields present}}
{\text{Required evidence fields}}
\]

This metric measures structural completeness only. It does not prove authenticity or truthfulness.

### 5.3 Provenance validation latency

Measure elapsed time from the beginning of provenance validation until the result is produced.

Report:
- Median.
- Mean.
- Standard deviation.
- 95th percentile.
- Sample count.

## 6. Reproducibility metrics

### 6.1 Fingerprint determinism

Measure whether equivalent canonical metadata produces identical fingerprints.

\[
FD = \frac{\text{Equivalent cases with equal fingerprints}}
{\text{Equivalent cases tested}}
\]

### 6.2 Change detection

Measure the proportion of deliberately modified configurations whose differences are correctly reported.

\[
CD = \frac{\text{Meaningful changes detected}}
{\text{Meaningful changes tested}}
\]

### 6.3 Cross-environment consistency

Run the same defined experiment under documented environments and compare:

- Configuration fingerprints.
- Dependency identities.
- Environment snapshots.
- Execution outputs.
- Reported differences.

Exact output equality should only be expected when the experiment's numerical and execution semantics support it.

## 7. Audit metrics

### 7.1 Tampering detection rate

\[
TDR = \frac{\text{Tampered audit cases detected}}
{\text{Tampered audit cases tested}}
\]

### 7.2 Valid-chain acceptance rate

\[
VCAR = \frac{\text{Valid chains accepted}}
{\text{Valid chains tested}}
\]

### 7.3 Checkpoint validation correctness

Count:
- Valid checkpoints accepted.
- Invalid checkpoints rejected.
- Missing required checkpoints reported.
- Inconsistent sequence references detected.

Report truncation tests separately, including whether an independently trusted checkpoint exists.

## 8. Archive security metrics

### 8.1 Adversarial rejection rate

\[
ARR = \frac{\text{Invalid adversarial cases rejected}}
{\text{Invalid adversarial cases tested}}
\]

### 8.2 Valid-input acceptance rate

\[
VAR = \frac{\text{Valid cases accepted}}
{\text{Valid cases tested}}
\]

### 8.3 Resource-limit enforcement

For every configured limit, record:

- Limit value.
- Test input value.
- Expected decision.
- Actual decision.
- Peak memory.
- Elapsed time.

Test values below, at, and above each boundary.

### 8.4 Robustness outcomes

Record:
- Crashes.
- Panics.
- Timeouts.
- Memory exhaustion.
- Parser errors.
- Unexpected acceptance.
- Incorrect error classification.

A crash-free test campaign is evidence about the tested corpus, not proof of complete parser safety.

## 9. Performance metrics

### 9.1 End-to-end latency

Elapsed time from the start of a complete verification operation until the final report is available.

### 9.2 Throughput

\[
Throughput = \frac{\text{Total bytes verified}}
{\text{Elapsed seconds}}
\]

### 9.3 Scaling ratio

For workload sizes \(N_1\) and \(N_2\):

\[
ScalingRatio = \frac{T(N_2)}{T(N_1)}
\]

The interpretation depends on how workload size changes. Report the actual sizes and workload distributions.

### 9.4 Per-entry cost

\[
EntryCost = \frac{\text{Total verification time}}
{\text{Number of entries}}
\]

This is a descriptive metric and should not be interpreted as a constant cost for all archive structures.

### 9.5 Benchmark stability

Measure variation across repeated runs using standard deviation and coefficient of variation:

\[
CV = \frac{\sigma}{\mu}
\]

Do not use CV when the mean is zero or when its interpretation is unsuitable for the measurement distribution.

## 10. Resource metrics

Record:

| Metric | Unit |
|---|---|
| Peak resident memory | MiB |
| CPU time | seconds |
| Wall-clock time | seconds |
| Bytes read | bytes |
| Bytes written | bytes |
| Temporary storage | bytes |
| File descriptor count | count |
| Entry count | count |

Record the measurement tool and its limitations.

## 11. Usability and interoperability metrics

Where a human evaluation is conducted, define the protocol before collecting responses.

Possible measures:

- Task completion rate.
- Time to complete a defined task.
- Number of user errors.
- Number of manual recovery steps.
- Successful import of documented test fixtures.
- Interoperability with independently implemented readers or verifiers.

Do not infer usability from developer opinion alone.

## 12. Statistical reporting

For quantitative measurements, report:

- Number of observations.
- Mean and standard deviation where appropriate.
- Median and interquartile range.
- Confidence intervals.
- Effect size where meaningful.
- Hardware and software environment.
- Measurement methodology.

Choose statistical methods based on the experimental design and distribution.

For small samples, clearly state the uncertainty and limitations.

## 13. Aggregation rules

Do not combine security and performance metrics into one unqualified score.

If an aggregate metric is required:

1. Define its purpose.
2. Publish the formula.
3. Explain normalization.
4. Explain weighting.
5. Publish individual component values.
6. Conduct sensitivity analysis.
7. State what the aggregate hides.

Security-critical failures must remain visible even if other metrics are strong.

## 14. Experimental acceptance rules

The following are correctness gates, not universal performance targets:

- No mismatch on required cryptographic known-answer vectors.
- No acceptance of invalid signatures in the defined negative test corpus.
- No acceptance of unauthorized signers under a policy requiring trusted signers.
- No undetected injected inconsistency in the defined provenance regression corpus.
- No undetected covered audit-event modification in the defined tampering corpus.
- No acceptance of inputs exceeding mandatory configured limits.
- No unexpected crashes or panics in the required regression corpus.

A failure must be documented and investigated. Passing these checks does not establish security against all possible attacks.

Performance targets should be established after baseline measurements.

## 15. Results traceability

Every reported metric must identify:

- Research question.
- Hypothesis.
- Dataset version.
- Software revision.
- Experiment identifier.
- Measurement procedure.
- Raw result location.
- Analysis script version.
- Relevant limitations.

## 16. Relationship to research documents

| Document | Role |
|---|---|
| validation-plan.md | Overall validation strategy |
| benchmark-methodology.md | Performance measurement procedure |
| experimental-protocol.md | Experimental controls |
| research-questions.md | Research questions |
| hypotheses.md | Testable hypotheses |
| dataset-design.md | Dataset generation and ground truth |

## 17. Review status

This document defines the metric framework. It does not report measured results or claim that the implementation has met the proposed acceptance criteria.

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Initial | Defines research evaluation metrics |
