# Generation Archive Policy Evaluation Engine

## 1. Overview

The Generation Archive Policy Evaluation Engine provides a unified
entry point for inspecting generation archives and evaluating their
compliance with configured policies.

It combines three components:

1. `GenerationArchiveAudit`
2. `GenerationArchivePolicy`
3. `GenerationArchiveEvaluation`

The engine separates observed archive conditions from acceptance
decisions.

## 2. Architecture

```text
Generation Archive Directory
             |
             v
    Archive Audit Function
             |
             v
 GenerationArchiveAudit
             |
             v
 GenerationArchivePolicy
             |
             v
     ArchivePolicyReport
             |
             v
 GenerationArchiveEvaluation
```

The audit describes what was observed.

The policy determines which observations are acceptable.

The evaluation combines both results into one structured response.

## 3. Public API

### GenerationArchivePolicyEngine

Main entry point for archive policy evaluation.

Methods:

- `new(policy)` creates an engine with a custom policy.
- `with_default_policy()` creates an engine using default rules.
- `policy()` returns the configured policy.
- `evaluate_audit(audit)` evaluates an existing audit.
- `evaluate_directory(path)` audits a directory and evaluates it.

### GenerationArchiveEvaluation

Contains:

- The archive audit.
- The policy report.
- The final acceptance decision.

Additional methods:

- `validate()`
- `finding_count()`
- `has_failures()`
- `has_warnings()`

## 4. Usage example

```rust
use veritas_core::GenerationArchivePolicyEngine;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = GenerationArchivePolicyEngine::default();

    let evaluation =
        engine.evaluate_directory("./generation-archive")?;

    println!("Accepted: {}", evaluation.accepted);
    println!("Findings: {}", evaluation.finding_count());
    println!("Failures: {}", evaluation.has_failures());
    println!("Warnings: {}", evaluation.has_warnings());

    for finding in &evaluation.policy_report.findings {
        println!(
            "[{:?}] {}: {}",
            finding.severity,
            finding.code,
            finding.message
        );
    }

    Ok(())
}
```

## 5. Custom policy

A deployment can reject generation gaps and require a particular
starting generation.

```rust
use veritas_core::{
    GenerationArchivePolicy,
    GenerationArchivePolicyEngine,
};

let policy = GenerationArchivePolicy {
    reject_generation_gaps: true,
    required_first_generation: Some(1),
    ..GenerationArchivePolicy::default()
};

let engine = GenerationArchivePolicyEngine::new(policy);
```

Policy settings should reflect the application's generation lifecycle.

## 6. Acceptance semantics

The engine accepts an archive when the policy report contains no
finding with `Failure` severity.

Warnings do not automatically reject an archive.

The default policy:

- Rejects invalid records.
- Rejects mixed-stream archives.
- Rejects empty archives.
- Warns about generation gaps.
- Does not require a particular first generation.

## 7. Error handling

`evaluate_directory` returns an I/O error if the archive directory
cannot be read.

Policy violations are not returned as I/O errors. They are represented
inside `GenerationArchiveEvaluation`.

Applications should distinguish operational errors from policy
rejections.

## 8. Security considerations

An accepted evaluation is not proof of authenticity.

The current archive implementation uses checksums to detect accidental
corruption. Checksums do not authenticate records against an attacker
who can rewrite the archive.

The engine also cannot independently establish that a newer generation
was not deleted.

Production rollback resistance requires an external trust anchor,
such as independently protected monotonic state or a secure hardware
counter.

## 9. Testing

Run the focused integration tests:

```bash
cargo test -p veritas-core \
  --test generation_archive_policy_engine_integration
```

Run all core tests:

```bash
cargo test -p veritas-core
```

Format the workspace:

```bash
cargo fmt --all -- --check
```

## 10. Research limitations

The engine is an architectural component of VERITAS-RS. Its policy
defaults are engineering choices and should be evaluated empirically.

It does not claim to provide distributed consensus, authenticated
storage, secure hardware integration, or complete rollback protection.

Future research should evaluate policy behavior under corruption,
concurrent publication, interrupted writes, and adversarial rollback.
