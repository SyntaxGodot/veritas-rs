# VERITAS-RS Archive Resource Limits Specification

**Document ID:** VERITAS-SPEC-ARCHIVE-LIMITS-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines resource-control requirements for processing untrusted archives.

Archive processing can consume substantial resources through:

- Excessive entry counts.
- Oversized files.
- Extreme compression ratios.
- Deeply nested metadata.
- Long paths.
- Malformed container structures.
- Repeated decompression.
- Expensive cryptographic operations.
- Excessive verification findings.

VERITAS-RS MUST enforce explicit resource limits throughout the processing lifecycle.

## 2. Security objectives

A conforming implementation MUST:

1. Bound memory consumption.
2. Bound disk consumption.
3. Bound parser work.
4. Bound decompression work.
5. Bound path and metadata complexity.
6. Detect arithmetic overflow.
7. Support cancellation where practical.
8. Fail safely when a limit is exceeded.
9. Report the specific limit that was exceeded.

A limit must be enforced before the operation can consume unbounded resources.

## 3. Resource categories

The resource model covers:

| Category | Examples |
|---|---|
| Input | Archive and manifest byte sizes |
| Structure | Entry count and nesting depth |
| Paths | Total path bytes and component length |
| Content | Individual and aggregate expanded sizes |
| Compression | Expansion ratio and decompression work |
| Memory | Parser buffers and verification buffers |
| Disk | Staging and extracted content |
| CPU | Parsing, hashing, and decompression |
| Cryptography | Signature and key operations |
| Reporting | Findings and report size |
| Time | Operation deadlines and cancellation |

## 4. Limit profiles

Implementations SHOULD provide named profiles.

| Profile | Purpose |
|---|---|
| Standard | General-purpose archive processing |
| Strict | Reduced limits for untrusted inputs |
| Paranoid | Highly constrained processing |

The exact values MUST be configurable and documented.

A profile name alone is insufficient to establish security. The effective numeric limits must be available in the verification report.

## 5. Proposed initial defaults

The following values are proposed starting points, not universal safe limits.

| Limit | Standard | Strict | Paranoid |
|---|---:|---:|---:|
| Manifest size | 16 MiB | 4 MiB | 1 MiB |
| Archive size | 4 GiB | 1 GiB | 256 MiB |
| Entry count | 50,000 | 10,000 | 2,000 |
| Individual file size | 1 GiB | 256 MiB | 64 MiB |
| Total expanded size | 8 GiB | 2 GiB | 512 MiB |
| Path length | 4,096 bytes | 2,048 bytes | 1,024 bytes |
| Component length | 255 bytes | 255 bytes | 128 bytes |
| Metadata depth | 32 | 16 | 8 |
| Metadata bytes | 4 MiB | 1 MiB | 256 KiB |
| Maximum findings | 10,000 | 2,000 | 500 |

These values require empirical validation against supported workloads and target platforms.

An implementation MUST NOT imply that a profile guarantees protection against every resource-exhaustion attack.

## 6. Input-size limits

The implementation MUST enforce a maximum archive input size.

It MUST also enforce a separate manifest input-size limit.

The size of an input must be checked before unrestricted buffering or parsing.

When reading streams, the implementation should count bytes incrementally and stop once the limit is reached.

A declared size from untrusted metadata MUST NOT replace measurement of actual input bytes.

## 7. Entry-count limits

The validator MUST enforce a maximum number of entries.

The count must include every entry type encountered in the archive, including entries that will subsequently be rejected.

A parser MUST NOT allocate an unbounded collection based on an untrusted entry count.

Duplicate entries still consume parsing resources and must count toward the limit.

## 8. File-size limits

Each regular file MUST have an individual maximum size.

The implementation MUST measure actual uncompressed bytes.

Declared sizes are hints or claims, not proof.

An entry exceeding its limit MUST be rejected before unrestricted extraction.

## 9. Aggregate expanded-size limits

The implementation MUST enforce a maximum aggregate expanded size.

The total should be computed with checked arithmetic.

Conceptually:

\[
S_{\mathrm{total}} = \sum_{i=1}^{n} S_i
\]

If addition overflows, validation MUST fail.

Directory entries contribute zero under the initial entry profile.

The implementation must distinguish:

- Compressed archive size.
- Uncompressed file size.
- Aggregate expanded size.
- Staging disk usage.

## 10. Compression-ratio limits

The implementation SHOULD enforce a maximum compression ratio.

For an entry with compressed size \(C\) and expanded size \(U\):

\[
R = \frac{U}{C}
\]

The policy must define behavior when \(C=0\).

A ratio threshold is only one defense. Small compressed inputs can still consume excessive resources through metadata or parser complexity.

Actual expanded byte counts MUST be measured while decompressing.

## 11. Decompression work limits

Decompression MUST stop when:

- The individual expanded-size limit is exceeded.
- The aggregate expanded-size limit is exceeded.
- The compression-ratio policy is exceeded.
- A deadline is exceeded.
- Cancellation is requested.
- The underlying decoder reports invalid content.

The implementation SHOULD process decompressed data incrementally.

It MUST NOT trust declared uncompressed sizes without measuring actual output.

## 12. Path and hierarchy limits

Path processing MUST enforce:

- Maximum path bytes.
- Maximum component bytes.
- Maximum component count.
- Maximum hierarchy depth.
- Maximum total path bytes.

Limits must be applied before expensive path processing.

Path validation must follow `archive-path-security.md`.

## 13. Metadata complexity limits

Structured metadata MUST have limits for:

- Total bytes.
- Nesting depth.
- Object member count.
- Array element count.
- String length.
- Numeric representation complexity.

Duplicate keys MUST be detected.

The parser must avoid recursive stack exhaustion. Implementations SHOULD use bounded recursion or an iterative parser strategy.

## 14. Memory limits

Memory usage SHOULD be bounded independently from archive size.

Implementations SHOULD:

- Stream file content.
- Hash data incrementally.
- Avoid retaining unnecessary decompressed content.
- Bound parser buffers.
- Bound report collection.
- Reuse buffers where safe.
- Avoid unbounded task queues.

A large archive should not require an equally large in-memory representation of all file contents.

## 15. Disk and staging limits

Extraction MUST enforce a maximum staging-space budget.

The budget must account for:

- Expanded file content.
- Temporary files.
- Metadata.
- Verification artifacts.
- Existing destination constraints.

The implementation SHOULD use a staging directory and publish completed output only after validation succeeds.

Cleanup failures must be reported.

## 16. CPU and time limits

Implementations SHOULD support:

- Operation deadlines.
- Cancellation.
- Maximum verification duration.
- Bounded concurrent tasks.
- Maximum decompression work.
- Maximum signature-verification operations.

Timeouts must produce explicit incomplete or rejected outcomes according to policy.

A timeout must never be reported as successful verification.

## 17. Cryptographic operation limits

The verifier SHOULD enforce limits for:

- Number of signatures.
- Number of public keys.
- Number of trust records.
- Number of certificate or key-chain elements where applicable.
- Number of digest computations.
- Number of verification attempts.

Unsupported algorithms MUST be rejected before expensive processing.

## 18. Findings and report limits

An adversarial input may generate a large number of validation findings.

The implementation MUST bound:

- Total findings.
- Maximum finding message length.
- Maximum embedded path length.
- Total report bytes.

When findings are truncated, the report MUST explicitly indicate truncation and provide the number of omitted findings when known.

A truncated report must not imply that all findings were collected.

## 19. Effective policy reporting

Every verification report SHOULD record:

- Selected resource profile.
- Effective numeric limits.
- Overrides.
- Limits actually reached.
- Truncation state.
- Cancellation state.
- Operation duration.
- Whether resource enforcement was complete.

The report must distinguish configured limits from observed resource consumption.

## 20. Failure behavior

Resource-limit violations MUST produce explicit errors or findings.

Examples:

| Code | Meaning |
|---|---|
| `INPUT_SIZE_LIMIT_EXCEEDED` | Input exceeds byte limit |
| `MANIFEST_SIZE_LIMIT_EXCEEDED` | Manifest is too large |
| `ENTRY_COUNT_LIMIT_EXCEEDED` | Too many entries |
| `ENTRY_SIZE_LIMIT_EXCEEDED` | File exceeds individual limit |
| `TOTAL_SIZE_LIMIT_EXCEEDED` | Aggregate expanded size exceeded |
| `COMPRESSION_RATIO_EXCEEDED` | Compression ratio violates policy |
| `PATH_LIMIT_EXCEEDED` | Path limit exceeded |
| `METADATA_DEPTH_EXCEEDED` | Metadata is too deeply nested |
| `MEMORY_BUDGET_EXCEEDED` | Memory budget exceeded |
| `DISK_BUDGET_EXCEEDED` | Staging disk budget exceeded |
| `TIME_LIMIT_EXCEEDED` | Deadline exceeded |
| `FINDING_LIMIT_EXCEEDED` | Report collection was truncated |

The implementation should preserve enough diagnostic information to explain the failure without retaining attacker-controlled unbounded content.

## 21. Configuration validation

Resource policy configuration MUST itself be validated.

Requirements:

- Limits MUST be non-negative.
- Zero-limit semantics MUST be explicit.
- Integer conversions MUST be checked.
- Contradictory limits MUST be rejected.
- Overrides MUST be visible in reports.
- Untrusted archives MUST NOT be allowed to increase their own limits.

A manifest cannot authorize itself to bypass local policy.

## 22. Testing requirements

The test suite should cover:

### Boundary tests

For every configured limit, test:

- One unit below the limit.
- Exactly at the limit.
- One unit above the limit.

### Overflow tests

Test:

- Individual size overflow.
- Aggregate size overflow.
- Entry-count overflow.
- Path-byte accounting overflow.
- Invalid numeric conversions.

### Compression tests

Test:

- High compression ratios.
- Empty compressed inputs.
- Truncated streams.
- Invalid streams.
- Unexpected expanded size.
- Cancellation during decompression.

### Complexity tests

Test:

- Deeply nested JSON.
- Large arrays.
- Large objects.
- Long strings.
- Excessive findings.
- Excessive entry counts.

### Resource tests

Measure:

- Peak memory.
- Peak disk usage.
- CPU time.
- Wall-clock duration.
- Cancellation latency.

Performance and resource tests should be reproducible and should record hardware and software versions.

## 23. Security considerations

Resource limits reduce denial-of-service risk but do not eliminate it.

Risks include:

- Decompression bombs.
- Memory exhaustion.
- Disk exhaustion.
- CPU exhaustion.
- Integer overflow.
- Parser stack exhaustion.
- Excessive cryptographic verification.
- Unbounded error reporting.
- Concurrent resource amplification.

Limits must apply across the complete processing pipeline, not only at the initial parser.

## 24. Acceptance criteria

An implementation is eligible for conformance evaluation when:

- Every processing stage has documented limits.
- Actual bytes are measured.
- Arithmetic is checked.
- Decompression is bounded.
- Memory and disk use are controlled.
- Cancellation and timeout states are explicit.
- Reports disclose effective policy.
- Resource-limit violations are deterministic.
- Boundary and adversarial tests pass.

## 25. Relationship to other specifications

| Specification | Relationship |
|---|---|
| archive-format.md | Defines archive processing concepts |
| archive-manifest-schema.md | Defines entry and metadata structures |
| archive-entry-types.md | Defines type-specific size semantics |
| archive-path-security.md | Defines path complexity and safety |
| threat-model.md | Defines denial-of-service threats |
| benchmark-methodology.md | Defines performance measurement |

## 26. Review status

This document defines proposed resource-control requirements and initial configurable defaults.

The numerical values require validation through benchmarking and adversarial testing.

No claim is made that every limit is currently enforced by the VERITAS-RS implementation.

| Version | Status | Description |
|---|---|---|
| 0.1.0 | Initial | Defines archive processing resource limits |
