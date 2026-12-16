# VERITAS-RS Digest Format Specification

**Document ID:** VERITAS-SPEC-DIGEST-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines the representation and processing requirements for cryptographic digests in VERITAS-RS.

Digests are used to identify and verify:

- Archive contents.
- Canonical metadata.
- Provenance records.
- Audit events.
- Reproducibility fingerprints.
- Verification reports.
- Research artifacts.

A digest provides a compact representation of input bytes. It does not, by itself, establish authenticity, authorship, or trust.

## 2. Terminology

| Term | Meaning |
|---|---|
| Hash function | Function mapping arbitrary input bytes to a fixed-size digest |
| Digest | Output bytes produced by a hash function |
| Digest identifier | Structured representation identifying algorithm and digest |
| Fingerprint | Digest used as an identifier for an object |
| Domain separation | Mechanism distinguishing logically different hash operations |
| Preimage | Input bytes corresponding to a digest |
| Collision | Two different inputs producing the same digest |

## 3. Supported algorithms

The initial profile recognizes:

| Algorithm | Output size | Status |
|---|---:|---|
| SHA-256 | 32 bytes | Supported profile candidate |
| BLAKE3 | 32 bytes | Supported profile candidate |

Algorithm support in this document is a specification target. Each implementation must demonstrate actual support before claiming conformance.

New algorithms require explicit registration and versioned policy review.

Deprecated algorithms MUST NOT be silently substituted.

## 4. Digest representation

The preferred textual representation is:

`algorithm:hexadecimal-value`

Examples:

```text
sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef