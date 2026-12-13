
# Security Policy

## 1. Overview

Security is a core engineering requirement of VERITAS-RS.

VERITAS-RS aims to provide reliable machine learning verification
infrastructure with a strong emphasis on:

- Memory safety.
- Dependency integrity.
- Artifact integrity.
- Secure configuration.
- Reproducible builds.
- Responsible vulnerability disclosure.

We appreciate responsible security research and vulnerability reports.

---

## 2. Supported Versions

During early development, security fixes are primarily applied
to the latest development version.

| Version | Security Support |
|---|---|
| Development branch | Active |
| Latest stable release | Planned |
| Older releases | Not guaranteed |

Supported release policies will be updated as the project matures.

---

## 3. Reporting a Vulnerability

Do not disclose exploitable vulnerabilities through public GitHub issues.

Please use GitHub's private vulnerability reporting feature when
it is enabled for the repository.

Repository:

https://github.com/YOUR_USERNAME/veritas-rs

If private reporting is unavailable, contact the maintainers through
a verified private channel before publishing technical details.

A useful report should include:

- Vulnerability description.
- Affected component.
- Affected version or commit.
- Reproduction steps.
- Expected behavior.
- Actual behavior.
- Potential security impact.
- Suggested mitigation, if available.

Do not include real credentials, private keys, or confidential
user data in vulnerability reports.

---

## 4. Response Process

The intended response process is:

1. Acknowledge receipt of the report.
2. Assess severity and reproducibility.
3. Identify affected components.
4. Develop and validate a fix.
5. Coordinate responsible disclosure.
6. Publish a security advisory when appropriate.
7. Release patched versions.

Response targets will be established when maintainers and
operational capacity are formally assigned.

---

## 5. Dependency Security

Contributors should:

- Prefer maintained dependencies.
- Review dependency licenses.
- Avoid unnecessary dependencies.
- Monitor security advisories.
- Update vulnerable dependencies.
- Review changes to transitive dependencies.

Useful commands:

```bash
cargo audit
cargo tree
cargo deny check
```

These commands require their respective tools to be installed.

---

## 6. Rust Safety Policy

The project defaults to safe Rust.

The workspace should forbid unsafe code unless a specific,
documented exception is reviewed and approved.

Any future unsafe implementation must include:

- A clear justification.
- Documented safety invariants.
- Focused tests.
- Code review.
- Evidence that a safe alternative is insufficient.

---

## 7. Secrets and Configuration

Never commit:

- API keys.
- Access tokens.
- Passwords.
- Private certificates.
- Signing keys.
- Production credentials.
- Sensitive datasets.

Use environment variables or appropriate secret-management systems.

Example:

```bash
export VERITAS_LOG_LEVEL=info
```

Never log secret values.

---

## 8. Data and Artifact Integrity

Verification evidence and model artifacts must be handled carefully.

The project intends to support:

- Cryptographic artifact fingerprints.
- Input and output validation.
- Versioned evidence schemas.
- Integrity checks.
- Traceable verification reports.

A cryptographic hash can establish byte-level integrity,
but does not establish that an artifact is correct or trustworthy.

---

## 9. Scope and Limitations

VERITAS-RS is not a complete security certification system.

A successful verification report does not guarantee:

- Model security.
- Absence of vulnerabilities.
- Absence of adversarial behavior.
- Universal model correctness.
- Safety in every deployment environment.

Security findings should be interpreted within their documented
scope and assumptions.

---

## 10. Responsible Disclosure

Please allow maintainers reasonable time to investigate and fix
a vulnerability before publicly disclosing exploitable details.

We value responsible security research and coordinated disclosure.
