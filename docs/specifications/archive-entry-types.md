# VERITAS-RS Archive Entry Types

**Document ID:** VERITAS-SPEC-ARCHIVE-ENTRY-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines the logical archive entry types recognized by VERITAS-RS.

It specifies the expected behavior of each entry type during:

- Manifest validation.
- Archive inspection.
- Content verification.
- Import and export.
- Extraction planning.
- Provenance recording.
- Security auditing.

The entry model is deliberately restrictive. An archive entry must have a well-defined meaning before it can be accepted or extracted.

## 2. Design principles

Every entry MUST:

1. Have a validated relative path.
2. Have an explicit entry type.
3. Follow type-specific size rules.
4. Follow type-specific digest rules.
5. Be subject to resource limits.
6. Have deterministic manifest representation.
7. Be checked against the actual archive content.

Unknown entry types MUST NOT be silently interpreted as regular files.

## 3. Entry type registry

The initial profile defines:

| Entry type | Identifier | Initial policy |
|---|---|---|
| Regular file | `file` | Supported |
| Directory | `directory` | Supported |
| Symbolic link | `symlink` | Rejected by default |
| Hard link | `hardlink` | Rejected |
| Device | `device` | Rejected |
| FIFO | `fifo` | Rejected |
| Socket | `socket` | Rejected |
| Unknown | Other identifier | Rejected |

A future profile may introduce additional types through explicit specification and implementation review.

## 4. Common entry structure

Every manifest entry has a common logical structure:

```json
{
  "path": "data/example.bin",
  "entry_type": "file",
  "size_bytes": 1024,
  "digests": [],
  "metadata": {}
}