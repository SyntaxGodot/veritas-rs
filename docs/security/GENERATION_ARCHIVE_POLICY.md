# Generation Archive Audit Policy

## 1. Purpose

The VERITAS-RS generation archive policy evaluates the consistency of
persisted snapshot generation records.

It separates archive inspection from policy decisions:

- `GenerationArchiveAudit` describes observed archive conditions.
- `GenerationArchivePolicy` defines acceptance requirements.
- `ArchivePolicyReport` records the evaluation outcome.

This separation allows different deployments to apply different
acceptance criteria to the same audit results.

## 2. Policy dimensions

The current policy evaluates five conditions.

| Condition | Policy field | Default |
|---|---|---|
| Invalid records | `reject_invalid_records` | `true` |
| Multiple streams | `reject_multiple_streams` | `true` |
| Generation gaps | `reject_generation_gaps` | `false` |
| Empty archive | `require_non_empty_archive` | `true` |
| Unexpected first generation | `required_first_generation` | `None` |

A required first generation is checked only when a value is configured.

## 3. Severity model

The policy uses three severity levels.

### Info

An informational finding does not reject the archive.

### Warning

A warning indicates an unexpected condition that the configured policy
allows.

### Failure

A failure violates an explicit policy requirement and causes
`ArchivePolicyReport.accepted` to be `false`.

The report is accepted when no finding has `Failure` severity.

## 4. Default policy

The default policy rejects:

- Invalid generation records.
- Records belonging to multiple streams.
- Empty archives.

Generation gaps produce warnings by default.

This is a configurable engineering default, not a universal rule.
Some applications may legitimately skip generation numbers.

## 5. Evaluation example

```rust
use veritas_core::{
    audit_generation_archive,
    GenerationArchivePolicy,
};

fn evaluate_archive(
    directory: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let audit = audit_generation_archive(directory)?;

    let policy = GenerationArchivePolicy::default();
    let report = policy.evaluate(&audit);

    for finding in &report.findings {
        println!(
            "[{:?}] {}: {}",
            finding.severity,
            finding.code,
            finding.message
        );
    }

    Ok(report.accepted)
}
```

## 6. Strict policy example

A deployment that requires contiguous generations can enable strict
gap rejection.

```rust
use veritas_core::GenerationArchivePolicy;

let strict_policy = GenerationArchivePolicy {
    reject_generation_gaps: true,
    required_first_generation: Some(1),
    ..GenerationArchivePolicy::default()
};
```

The policy should be selected according to the application's
generation lifecycle and retention requirements.

## 7. Stable finding codes

| Code | Meaning |
|---|---|
| `ARCHIVE_EMPTY` | No generation records were discovered. |
| `INVALID_RECORDS` | One or more records failed validation. |
| `MULTIPLE_STREAMS` | Records belong to different streams. |
| `GENERATION_GAP` | Generation numbers contain gaps. |
| `UNEXPECTED_FIRST_GENERATION` | The first generation differs from the configured value. |

These codes are intended for programmatic reporting and monitoring.
Applications should avoid relying on human-readable messages as
machine-readable identifiers.

## 8. Security limitations

An accepted policy report does not prove that an archive is authentic
or protected against rollback.

In particular:

1. A BLAKE3 checksum detects accidental modification but is not an
   authentication mechanism.
2. An attacker who can rewrite a record can recompute its checksum.
3. An attacker who can delete newer records may cause an older valid
   generation to become the latest available record.
4. A generation gap is an observation, not proof of malicious activity.
5. Archive consistency does not establish the scientific validity of
   the experiment represented by a snapshot.

Rollback resistance requires an independently protected trust anchor,
such as a secure monotonic counter or externally maintained signed
checkpoint.

## 9. Operational recommendations

- Preserve archive records according to a documented retention policy.
- Audit archives before accepting restored state.
- Store trusted checkpoint information independently of the archive.
- Record policy configuration alongside verification results.
- Treat warnings and failures as separate categories in monitoring.
- Test recovery behavior after corruption and interrupted writes.

## 10. Scope

This document describes the current generation archive audit policy.
It does not claim to provide distributed consensus, tamper-proof
storage, secure hardware integration, or complete rollback protection.
