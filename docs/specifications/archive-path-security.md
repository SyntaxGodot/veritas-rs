# VERITAS-RS Archive Path Security Specification

**Document ID:** VERITAS-SPEC-PATH-SECURITY-001  
**Version:** 0.1.0  
**Status:** Proposed specification

---

## 1. Purpose

This document defines security requirements for interpreting, validating, comparing, and extracting archive paths.

Archive paths are untrusted input. A path that appears harmless as a string may resolve outside an extraction directory or collide with another path on the target filesystem.

The specification addresses:

- Path traversal.
- Absolute paths.
- Cross-platform path ambiguity.
- Unicode ambiguity.
- Case collisions.
- Reserved filenames.
- File-directory conflicts.
- Symbolic link traversal.
- Extraction containment.
- Filesystem race conditions.

## 2. Security objectives

A conforming implementation MUST:

1. Reject paths that escape the archive namespace.
2. Apply one documented logical path model.
3. Detect duplicate and conflicting paths.
4. Avoid platform-dependent reinterpretation.
5. Enforce extraction containment.
6. Reject unsupported link and special-entry types.
7. Apply path and resource limits.
8. Report validation failures deterministically.

String validation alone is insufficient to guarantee safe filesystem extraction.

## 3. Logical path model

The initial profile uses archive-relative paths with `/` as the only logical separator.

Example:

`datasets/experiment/results.json`

A path MUST NOT represent a host filesystem path.

The archive namespace is independent of the operating system used to create or extract the archive.

## 4. Rejected path forms

The following path forms MUST be rejected:

### 4.1 Absolute paths

Examples:

```text
/etc/passwd
/root/secret.txt
C:/Windows/system.ini
C:\Windows\system.ini
\\server\share\file.txt