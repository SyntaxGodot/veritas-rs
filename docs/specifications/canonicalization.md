
# VERITAS-RS Canonicalization Specification

**Document ID:** VERITAS-SPEC-CANON-001
**Version:** 0.1.0
**Status:** Proposed specification

---

## 1. Purpose

This specification defines deterministic representations for structured
metadata used throughout VERITAS-RS.

Canonicalization supports:

- Cryptographic fingerprints.
- Digital signature payloads.
- Archive manifest identities.
- Provenance records.
- Audit event hashes.
- Reproducibility metadata.
- Verification reports.

Ordinary JSON serialization is not necessarily deterministic across
implementations. VERITAS-RS therefore requires explicit canonicalization rules.

## 2. Design principles

A canonical representation MUST provide:

1. Deterministic output.
2. Explicit character encoding.
3. Stable object member ordering.
4. Defined numeric representation.
5. Consistent string escaping.
6. Rejection of ambiguous input.
7. Versioned canonicalization rules.
8. Cross-implementation test vectors.

Canonicalization MUST NOT silently change semantic meaning.

## 3. Canonicalization profile

The proposed profile is named:

`VERITAS-CJSON-1`

It is designed to align with JSON Canonicalization Scheme (JCS),
specified in RFC 8785, with additional restrictions for security-sensitive
VERITAS-RS metadata.

Full RFC 8785 conformance MUST NOT be claimed until independent conformance
tests have passed.

## 4. Character encoding

- Canonical output MUST use UTF-8.
- A byte-order mark MUST NOT be emitted.
- Invalid UTF-8 MUST be rejected.
- Invalid Unicode representations MUST be rejected.
- Implementations MUST NOT perform implicit Unicode normalization.

## 5. JSON data model

Supported values:

- Objects.
- Arrays.
- Strings.
- Booleans.
- Null.
- Numbers within the defined numeric profile.

Unsupported values MUST be rejected.

## 6. Object member ordering

Object members MUST follow the selected canonicalization profile.

For JCS compatibility, property names are ordered by UTF-16 code units.

Implementations MUST NOT substitute locale-dependent ordering or ordinary
UTF-8 byte sorting.

## 7. Duplicate object keys

Duplicate object member names MUST be rejected before parsing into a data
structure that discards duplicate information.

The following is invalid:

```json
{
  "algorithm": "sha256",
  "algorithm": "blake3"
}