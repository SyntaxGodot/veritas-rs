\# veritas-core



\*\*Core types, configuration, and error handling for VERITAS-RS.\*\*



`veritas-core` provides the foundational contracts shared by the VERITAS-RS workspace. It defines reliability dimensions, verification results, findings, reports, configuration, and common error types.



\## Responsibilities



\- Define standardized machine learning reliability dimensions.

\- Represent verification outcomes and supporting evidence.

\- Aggregate verification results into reliability reports.

\- Validate verification configuration.

\- Provide consistent error handling across workspace crates.

\- Support JSON serialization and deserialization.



\## Reliability dimensions



VERITAS-RS currently defines six verification dimensions:



| Dimension | Purpose |

|---|---|

| `GradientIntegrity` | Validate gradient integrity and numerical finiteness. |

| `DataIntegrity` | Detect invalid, inconsistent, or corrupted data. |

| `NumericalReliability` | Evaluate numerical stability and precision-related errors. |

| `Reproducibility` | Assess consistency across repeated executions. |

| `BehavioralMonitoring` | Monitor changes in model behavior. |

| `ArtifactIntegrity` | Verify the integrity of model artifacts and related files. |



These dimensions form the proposed foundation of the Unified Machine Learning Reliability Verification (UMRV) methodology. Their practical effectiveness requires empirical validation.



\## Public API



\### Configuration



`VerificationConfig` controls which dimensions are enabled and defines numerical and execution parameters.



```rust

use veritas\_core::VerificationConfig;



let config = VerificationConfig::default();



assert!(config.validate().is\_ok());

```



The configuration includes:



\- `NumericalConfig`: absolute tolerance, relative tolerance, and epsilon.

\- `ExecutionConfig`: timeout, concurrency, and maximum findings.

\- `enabled\_dimensions`: selected verification dimensions.

\- `collect\_evidence`: whether verification evidence should be collected.

\- `fail\_fast`: whether execution should stop after a critical failure.



\### Verification results



A `VerificationResult` represents the outcome of checks for one reliability dimension.



```rust

use veritas\_core::{

&#x20;   ReliabilityDimension,

&#x20;   VerificationResult,

&#x20;   VerificationStatus,

};



let mut result =

&#x20;   VerificationResult::new(ReliabilityDimension::DataIntegrity);



result.status = VerificationStatus::Passed;

result.checks\_performed = 10;

result.checks\_passed = 10;



assert\_eq!(result.pass\_rate(), Some(1.0));

```



\### Reliability reports



A `ReliabilityReport` aggregates results from multiple dimensions.



```rust

use veritas\_core::{

&#x20;   ReliabilityDimension,

&#x20;   ReliabilityReport,

&#x20;   VerificationResult,

&#x20;   VerificationStatus,

};



let mut report = ReliabilityReport::new("experiment-001");



let mut result =

&#x20;   VerificationResult::new(ReliabilityDimension::DataIntegrity);



result.status = VerificationStatus::Passed;

result.checks\_performed = 5;

result.checks\_passed = 5;



report.add\_result(result);

report.recalculate\_status();



assert\_eq!(report.status, VerificationStatus::Passed);

```



\### Findings



`VerificationFinding` records an individual verification observation, including:



\- A stable finding code.

\- Its reliability dimension.

\- Severity.

\- A human-readable explanation.

\- Structured evidence.

\- An optional recommendation.



Findings should provide traceable evidence rather than unsupported claims about model correctness.



\## Error handling



The crate exposes:



```rust

use veritas\_core::{VeritasError, VeritasResult};

```



`VeritasResult<T>` is the common result type used by VERITAS-RS components.



The `VeritasError` enum distinguishes configuration, input, numerical, data-integrity, artifact-integrity, timeout, I/O, serialization, and internal errors.



\## Serialization



Core configuration and report types support Serde serialization.



```rust

use veritas\_core::VerificationConfig;



let config = VerificationConfig::default();



let json = serde\_json::to\_string\_pretty(\&config)?;

let restored: VerificationConfig = serde\_json::from\_str(\&json)?;



assert\_eq!(config, restored);

\# Ok::<(), serde\_json::Error>(())

```



\## Design principles



1\. \*\*Explicit contracts:\*\* public types should have clear, stable meanings.

2\. \*\*Traceable evidence:\*\* findings should retain useful structured evidence.

3\. \*\*Separation of concerns:\*\* core abstractions should not depend on specific ML frameworks.

4\. \*\*Reproducibility:\*\* reports should be serializable and suitable for experiment records.

5\. \*\*Safe Rust:\*\* unsafe code is forbidden.

6\. \*\*Extensibility:\*\* additional verification dimensions should be introduced without coupling the core to a particular model implementation.



\## Testing



Run the crate's tests from the workspace root:



```bash

cargo test -p veritas-core

```



Run formatting and lint checks:



```bash

cargo fmt --all --check

cargo clippy -p veritas-core --all-targets

```



\## Scope and limitations



`veritas-core` defines foundational data structures and contracts. It does not independently prove that a machine learning model is correct, safe, unbiased, or reliable.



Actual verification algorithms, empirical evaluations, and calibrated thresholds belong in dedicated workspace components.



\## License



Licensed under the Apache License, Version 2.0. See the repository's `LICENSE` file.

