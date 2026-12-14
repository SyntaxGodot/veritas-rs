# VERITAS-RS Generation Archive CLI Specification

## 1. Purpose

This specification defines the proposed command-line interface for
generation archive inspection and policy evaluation.

The command is named:

    veritas archive audit

The CLI is intended to expose the existing generation archive audit,
policy, and evaluation engine.

## 2. Command syntax

    veritas archive audit [OPTIONS] <ARCHIVE_DIRECTORY>

## 3. Arguments

### Required argument

`ARCHIVE_DIRECTORY`

Path to the directory containing immutable generation records.

### Optional arguments

| Option | Description | Default |
|---|---|---|
| `--strict-gaps` | Reject missing generation numbers | false |
| `--first-generation <N>` | Require a specific first generation | unset |
| `--format <FORMAT>` | Output format: text or json | text |
| `--fail-on-warning` | Return failure when warnings exist | false |
| `--help` | Display command help | - |
| `--version` | Display application version | - |

## 4. Example commands

Audit an archive:

    veritas archive audit ./generation-archive

Reject generation gaps:

    veritas archive audit ./generation-archive --strict-gaps

Require generation one:

    veritas archive audit ./generation-archive --first-generation 1

Produce JSON output:

    veritas archive audit ./generation-archive --format json

Reject warnings:

    veritas archive audit ./generation-archive --fail-on-warning

## 5. Policy mapping

| CLI option | Policy configuration |
|---|---|
| `--strict-gaps` | `reject_generation_gaps = true` |
| `--first-generation N` | `required_first_generation = Some(N)` |
| No option | `GenerationArchivePolicy::default()` |

`--fail-on-warning` is a CLI-level acceptance rule. It does not
change the underlying archive audit findings.

## 6. Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Archive accepted |
| 1 | Archive rejected by policy |
| 2 | Invalid command-line arguments |
| 3 | Archive I/O or parsing error |

When `--fail-on-warning` is enabled, an otherwise accepted archive
with warnings returns exit code 1.

## 7. Text output

Example:

    VERITAS-RS Generation Archive Audit
    ===================================
    Records discovered: 3
    Records valid:      3
    Records invalid:    0
    Latest generation:  3
    Stream consistent:  true
    Policy accepted:    true

    Policy findings:
      No findings.

## 8. JSON output

The JSON representation should include:

- Archive audit information.
- Policy acceptance decision.
- Finding codes.
- Finding severity.
- Human-readable finding messages.

JSON output must be deterministic for identical evaluation results.
Object field ordering should not be treated as a security guarantee.

## 9. Validation requirements

The CLI implementation must:

1. Reject a missing archive directory.
2. Reject malformed numeric arguments.
3. Reject unsupported output formats.
4. Preserve all audit findings.
5. Distinguish policy rejection from I/O failure.
6. Return the documented exit codes.
7. Avoid reporting an archive as authentic solely because its checksum
   is valid.

## 10. Security limitations

The CLI is an interface to the current archive evaluation engine.

It does not independently provide:

- Authenticated storage.
- Rollback-resistant persistence.
- Distributed consensus.
- Secure hardware counters.
- Proof of scientific validity.

These capabilities require separate mechanisms.

## 11. Implementation status

This file is a command specification.

It does not implement the `veritas` executable or argument parser.
The CLI adapter in `generation_archive_cli.rs` provides the current
evaluation and text-report functionality.

Future implementation should use a dedicated binary crate and
integrate argument parsing without introducing CLI dependencies
into `veritas-core`.
