
# VERITAS-RS Archive Manifest Schema

**Document ID:** VERITAS-SPEC-ARCHIVE-MANIFEST-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines the logical data model and validation requirements for VERITAS-RS archive manifests.

An archive manifest describes the entries belonging to an archive and provides the metadata needed to verify their declared properties.

It supports:

- Archive inventory.
- File integrity verification.
- Path validation.
- Archive import and export.
- Reproducibility.
- Provenance references.
- Audit and verification reporting.

This document defines a logical schema. It does not claim that a complete archive reader, writer, or extractor already implements every requirement.

## 2. Design principles

A manifest MUST be:

1. Explicitly versioned.
2. Deterministic when canonicalized.
3. Unambiguous about entry types.
4. Safe to parse under resource limits.
5. Independently verifiable.
6. Extensible without silently changing existing field meanings.

A manifest is metadata, not proof of authenticity.

## 3. Logical structure

A manifest consists of:

- A schema identifier.
- A schema version.
- An archive identifier.
- Creation metadata.
- An ordered collection of entries.
- Optional archive metadata.
- Optional digest declarations.

Illustrative structure:

```json
{
  "schema": "veritas.archive-manifest",
  "schema_version": "1.0",
  "archive_id": "example-archive-001",
  "created_at": "2026-01-01T00:00:00Z",
  "entries": [],
  "metadata": {}
}