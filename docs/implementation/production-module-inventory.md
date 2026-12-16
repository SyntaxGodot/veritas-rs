# VERITAS-RS Production Module Inventory

**File:** 253
**Phase:** 7 — Production Integration
**Status:** Inventory framework

---

## 1. Purpose

This document establishes a traceable inventory of VERITAS-RS production modules.

Its purpose is to distinguish:

- Production implementation.
- Reference implementation.
- Test-only code.
- Experimental code.
- Specification-only functionality.
- Independently verified functionality.

No module is considered production-ready merely because its source file exists.

## 2. Module classification

| Classification | Definition |
|---|---|
| Production | Intended for use by the actual application |
| Reference | Demonstrates a proposed algorithm or behavior |
| Test-only | Exists exclusively to exercise behavior |
| Experimental | Under active research and subject to change |
| Specification | Documents intended behavior |
| Verified | Has evidence supporting its stated properties |

A module may have multiple attributes, but its evidence status must remain explicit.

## 3. Inventory schema

Every production module must have an inventory entry containing:

- Module name.
- Crate.
- Source path.
- Public API.
- Dependencies.
- Security responsibilities.
- Input and output types.
- Error behavior.
- Unit tests.
- Integration tests.
- Known limitations.
- Verification evidence.
- Maturity status.

## 4. Core subsystems

### 4.1 Cryptography

Expected responsibilities:

- Public-key parsing.
- Key validation.
- Fingerprint calculation.
- Signature verification.
- Algorithm identification.
- Signing-message construction.

Required evidence:

- Cryptographic test vectors.
- Invalid signature tests.
- Malformed key tests.
- Unsupported algorithm tests.
- Cross-platform verification.

### 4.2 Canonicalization

Expected responsibilities:

- Deterministic serialization.
- Duplicate-key rejection.
- Unicode handling.
- Number normalization.
- Stable byte representation.

Required evidence:

- Canonicalization test vectors.
- Cross-implementation comparison.
- Malformed JSON tests.
- Digest reproducibility.

### 4.3 Trust engine

Expected responsibilities:

- Trust-anchor management.
- Identity resolution.
- Delegation validation.
- Revocation evaluation.
- Policy evaluation.
- Historical trust decisions.

Required evidence:

- Authenticated trust paths.
- Delegation security tests.
- Revocation tests.
- Deterministic evaluation tests.
- Fail-closed behavior.

### 4.4 Trust store

Expected responsibilities:

- Store parsing.
- Record validation.
- Authorized updates.
- Version management.
- Atomic persistence.
- Recovery.

Required evidence:

- Rollback tests.
- Update authorization tests.
- Conflict tests.
- Interrupted-write tests.
- Persistence integrity tests.

### 4.5 Archive engine

Expected responsibilities:

- Archive parsing.
- Entry inspection.
- Path validation.
- Resource enforcement.
- Content verification.
- Safe extraction.

Required evidence:

- Malformed archive tests.
- Path traversal tests.
- Symlink tests.
- Resource exhaustion tests.
- Content tampering tests.

### 4.6 Provenance

Expected responsibilities:

- Input identification.
- Output identification.
- Execution metadata.
- Dependency evidence.
- Environment evidence.
- Attestation validation.

Required evidence:

- Content binding.
- Authenticity verification.
- Reproducibility experiments.
- Missing-evidence tests.

### 4.7 Audit

Expected responsibilities:

- Event construction.
- Event serialization.
- Chain verification.
- Checkpoint validation.
- History reconstruction.

Required evidence:

- Tampering tests.
- Missing-event tests.
- Rollback tests.
- Checkpoint authentication tests.

### 4.8 CLI

Expected responsibilities:

- Argument parsing.
- Configuration validation.
- Command dispatch.
- Error reporting.
- Exit-code semantics.
- Structured output.

Required evidence:

- Command integration tests.
- Invalid argument tests.
- Error propagation tests.
- Output compatibility tests.

## 5. Production inventory table

Populate this table only after inspecting the repository.

| Crate or subsystem | Source path | Classification | Test evidence | Status |
|---|---|---|---|---|
| Cryptography | To inspect | Unverified | To inspect | Pending |
| Canonicalization | To inspect | Unverified | To inspect | Pending |
| Trust engine | To inspect | Unverified | To inspect | Pending |
| Trust store | To inspect | Unverified | To inspect | Pending |
| Archive engine | To inspect | Unverified | To inspect | Pending |
| Provenance | To inspect | Unverified | To inspect | Pending |
| Audit | To inspect | Unverified | To inspect | Pending |
| CLI | To inspect | Unverified | To inspect | Pending |

The inventory deliberately does not assume that previously delivered reference tests are production modules.

## 6. Maturity levels

| Level | Meaning |
|---|---|
| L0 | Not implemented |
| L1 | Experimental implementation |
| L2 | Production API exists |
| L3 | Production tests pass |
| L4 | Security review completed |
| L5 | Independent verification evidence exists |

A subsystem cannot skip levels without documented evidence.

## 7. Dependency mapping

For each module, record:

1. Direct crate dependencies.
2. Indirect security dependencies.
3. Public API consumers.
4. Serialization formats.
5. Persistent data formats.
6. External system interfaces.

Dependency cycles and duplicated responsibilities must be reviewed.

## 8. API review

Production APIs should:

- Use explicit types.
- Avoid ambiguous boolean parameters.
- Return structured errors.
- Validate untrusted inputs.
- Avoid exposing secret material unnecessarily.
- Document compatibility guarantees.
- Define resource consumption.
- Avoid panics under expected failure conditions.

## 9. Evidence requirements

A completed inventory entry must link to:

- Source implementation.
- Relevant tests.
- Build result.
- Security review.
- Known limitations.
- Relevant specification.

A test name alone is not evidence that the underlying property is implemented correctly.

## 10. Immediate inventory procedure

1. Enumerate all crate manifests.
2. Enumerate production source files.
3. Identify test-only files.
4. Inspect public module declarations.
5. Map dependencies.
6. Identify duplicate reference models.
7. Map tests to production APIs.
8. Record compilation failures.
9. Assign maturity levels.
10. Prioritize missing security properties.

## 11. Exit criteria

The inventory is complete when every production module has:

- An identified source location.
- A documented responsibility.
- A known dependency set.
- A mapped test suite.
- A maturity level.
- Known limitations.
- Reviewable evidence.

Unknown implementation status must remain explicitly unknown.
