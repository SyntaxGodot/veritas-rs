
# Contributing to VERITAS-RS

Thank you for your interest in contributing to VERITAS-RS.

VERITAS-RS is an open-source research and engineering project focused
on machine learning verification, reliability, and reproducibility.

We welcome contributions in software engineering, numerical methods,
machine learning verification, testing, benchmarking, and scientific research.

---

## 1. Guiding Principles

All contributions should prioritize:

- Scientific rigor.
- Mathematical clarity.
- Reproducibility.
- Correctness and reliability.
- Performance and efficiency.
- Security and maintainability.
- Clear documentation.

Research claims must be supported by evidence.

Do not present an experimental hypothesis as an established result.

---

## 2. Before Contributing

Before starting substantial work:

1. Check existing GitHub issues.
2. Search for related discussions.
3. Identify the affected crate or research module.
4. Open an issue for significant architectural changes.
5. Discuss major API changes before implementation.

Small documentation improvements and isolated bug fixes can be
submitted directly.

---

## 3. Development Environment

Required tools:

- Stable Rust toolchain.
- Cargo.
- rustfmt.
- Clippy.
- Git.

Verify your installation:

```bash
rustc --version
cargo --version
rustfmt --version
cargo clippy --version
```

---

## 4. Repository Architecture

The project uses a modular Cargo workspace.

General responsibilities:

| Component | Responsibility |
|---|---|
| veritas-core | Shared types, contracts, and errors |
| veritas-engine | Verification orchestration |
| veritas-gradient | Gradient integrity |
| veritas-data | Dataset integrity |
| veritas-numerical | Numerical reliability |
| veritas-metamorphic | Metamorphic verification |
| veritas-reproducibility | Reproducibility analysis |
| veritas-drift | Behavioral monitoring |
| veritas-artifact | Artifact integrity |
| veritas-statistics | Statistical methods |
| veritas-diagnostics | Failure localization |
| veritas-storage | Evidence persistence |
| veritas-runtime | Runtime integration |
| veritas-api | HTTP interface |
| veritas-cli | Command-line interface |
| veritas-report | Verification reports |

Avoid introducing circular dependencies.

Keep algorithms independent of CLI and API implementation details.

---

## 5. Rust Coding Standards

Follow standard Rust conventions.

Requirements:

- Use idiomatic Rust.
- Prefer explicit types for public interfaces.
- Document public APIs.
- Handle errors explicitly.
- Avoid unnecessary allocations.
- Avoid unnecessary cloning.
- Keep functions focused.
- Use meaningful names.
- Avoid global mutable state.
- Keep unsafe Rust forbidden unless a formally reviewed exception is approved.

The default workspace policy is safe Rust.

---

## 6. Testing Requirements

Every functional contribution should include appropriate tests.

Run:

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Depending on the contribution, also provide:

- Unit tests.
- Integration tests.
- Property-based tests.
- Regression tests.
- Numerical tolerance tests.
- Performance benchmarks.

Tests must be deterministic where possible.

Randomized tests must use documented seeds when reproducibility
is required.

---

## 7. Scientific Contributions

Scientific contributions should clearly identify:

1. Research problem.
2. Hypothesis.
3. Mathematical formulation.
4. Assumptions.
5. Experimental methodology.
6. Baselines.
7. Evaluation metrics.
8. Results.
9. Limitations.
10. Reproducibility instructions.

Do not claim universal correctness from finite experimental evidence.

Thresholds must be justified, calibrated, or explicitly described
as provisional.

---

## 8. Benchmark Contributions

Benchmark submissions should include:

- Dataset provenance.
- Dataset licensing information.
- Hardware and software configuration.
- Execution parameters.
- Baseline implementations.
- Repeated measurements where appropriate.
- Statistical uncertainty.
- Runtime and memory overhead.

Avoid comparing systems under materially different conditions
without clearly documenting the differences.

---

## 9. Commit Message Convention

Use Conventional Commits.

Format:

```text
<type>(<scope>): <description>
```

Examples:

```text
feat(core): introduce verification result model

feat(gradient): detect non-finite gradient values

fix(numerical): correct relative error calculation

test(metamorphic): add batch permutation tests

docs(research): document numerical verification methodology

perf(engine): reduce verification allocation overhead

build(workspace): update shared dependencies
```

Keep commits focused and descriptive.

---

## 10. Pull Request Process

A pull request should contain:

- Clear description of the change.
- Motivation and relevant issue.
- Implementation summary.
- Tests performed.
- Performance impact, if relevant.
- Documentation updates.
- Known limitations.

For research contributions, include experimental evidence.

All automated checks must pass before merging.

---

## 11. Security

Never commit:

- API keys.
- Passwords.
- Private certificates.
- Personal credentials.
- Confidential datasets.

Report security vulnerabilities according to SECURITY.md.

---

## 12. Licensing

By contributing, you agree that your contributions are submitted
under the project's Apache License 2.0, subject to applicable
contribution agreements and repository policies.

Do not submit code or datasets without the right to distribute them.

Preserve third-party copyright and license notices.

---

## 13. Community Standards

Be respectful, constructive, and evidence-driven.

Criticism of methods, results, and implementations is welcome.

Harassment, discrimination, personal attacks, and deliberate
misrepresentation are not acceptable.

---

## 14. Questions

For questions about architecture, research direction, or implementation,
open a GitHub issue or discussion.

Thank you for helping build reliable and reproducible machine learning
verification infrastructure.
