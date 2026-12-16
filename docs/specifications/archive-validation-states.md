
# VERITAS-RS Archive Validation States

**Document ID:** VERITAS-SPEC-ARCHIVE-STATES-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines the lifecycle states, transitions, and outcome semantics used during archive validation and verification.

The objective is to ensure that VERITAS-RS reports verification outcomes accurately, consistently, and without confusing structural validity, integrity, authenticity, and extraction readiness.

## 2. Core principles

A validation result MUST:

1. Identify the stage that was evaluated.
2. Distinguish failure from missing evidence.
3. Distinguish integrity from authenticity.
4. Preserve the reason for rejection.
5. Avoid reporting success when required checks were skipped.
6. Record applicable policy and profile versions.
7. Represent cancellation and resource-limit failures explicitly.

A structurally valid archive is not necessarily authentic or safe to extract.

## 3. Validation lifecycle

The proposed lifecycle consists of:

1. Input acquisition.
2. Container inspection.
3. Manifest parsing.
4. Schema validation.
5. Path and entry validation.
6. Resource-policy validation.
7. Content integrity verification.
8. Signature verification.
9. Trust-policy evaluation.
10. Provenance validation.
11. Final decision.
12. Report generation.

Not every operation requires every stage. A stage that is not applicable must be explicitly identified as such.

## 4. State categories

The initial state model defines:

| State | Meaning |
|---|---|
| `Pending` | Evaluation has not started |
| `Running` | Evaluation is in progress |
| `Passed` | Evaluation completed successfully |
| `Failed` | Evaluation completed and a required condition failed |
| `Skipped` | Evaluation was intentionally not performed |
| `NotApplicable` | Evaluation does not apply to this operation |
| `Cancelled` | Evaluation was cancelled |
| `TimedOut` | Evaluation exceeded its deadline |
| `Incomplete` | Required evidence or processing is unavailable |

These are logical states. Implementations may use different internal representations if their external behavior is equivalent.

## 5. State transitions

The permitted normal transitions are:

```text
Pending -> Running
Running -> Passed
Running -> Failed
Running -> Skipped
Running -> NotApplicable
Running -> Cancelled
Running -> TimedOut
Running -> Incomplete