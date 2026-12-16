# Trust Incident Response

**Specification ID:** VERITAS-TRUST-INCIDENT-001
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Detection, classification, containment, investigation, recovery, and closure of trust-related security incidents.

## 1. Purpose

This specification defines a structured incident-response model for VERITAS-RS trust infrastructure.

Trust incidents may affect the authenticity, integrity, availability, or reliability of trust decisions.

The objectives are to:

- Detect security-relevant trust failures.
- Classify incidents consistently.
- Contain affected trust components.
- Preserve forensic and cryptographic evidence.
- Coordinate investigation and recovery.
- Protect unaffected trust domains.
- Record decisions and authorization.
- Produce reproducible incident reports.
- Improve controls following incident closure.

This is a proposed operational specification. It does not claim that automated incident response is currently implemented.

## 2. Scope

The specification covers incidents involving:

- Trust-store corruption.
- Unauthorized trust updates.
- Signing-key compromise.
- Revocation failures.
- Delegation abuse.
- Checkpoint rollback.
- Forks and split views.
- Cryptographic equivocation.
- Replica synchronization.
- Policy tampering.
- Evidence corruption.
- Audit-chain failures.
- Resource exhaustion affecting trust services.

It does not define a complete organizational security operations center, legal process, or external notification framework.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Incident response principles

### 4.1 Protect trust decisions

Security-sensitive operations MUST NOT continue as if trust state were valid when required validation has failed.

### 4.2 Preserve evidence

Incident handling MUST preserve relevant original evidence.

### 4.3 Limit impact

Containment SHOULD minimize unnecessary disruption to unaffected trust domains.

### 4.4 Require authorization

High-impact actions MUST be authorized according to the incident-response policy.

### 4.5 Maintain accountability

Every significant response action SHOULD be attributable to an authenticated operator or automated process.

### 4.6 Separate facts from hypotheses

Incident reports MUST distinguish verified observations, inferred explanations, and unconfirmed hypotheses.

## 5. Incident definition

A trust incident is an event or condition that compromises, or may compromise:

- Trust-state integrity.
- Signature authenticity.
- Key confidentiality.
- Key authorization.
- Revocation correctness.
- Policy integrity.
- Checkpoint continuity.
- Evidence availability.
- Audit reliability.
- Trust-service availability.

An incident MAY be confirmed, suspected, or unresolved.

## 6. Incident categories

A proposed taxonomy is:

| Category | Description |
|---|---|
| KEY_COMPROMISE | Unauthorized access to or use of trust-relevant key material |
| TRUST_STORE_TAMPERING | Unauthorized or unexplained trust-state modification |
| CHECKPOINT_ROLLBACK | Previously accepted checkpoint replaced by older state |
| HISTORY_FORK | Divergent authenticated trust histories |
| EQUIVOCATION | Incompatible statements authenticated by the same signing identity |
| REVOCATION_FAILURE | Revocation state missing, invalid, stale, or inconsistent |
| POLICY_TAMPERING | Unauthorized modification of trust policy |
| DELEGATION_ABUSE | Unauthorized or invalid delegation |
| REPLICA_COMPROMISE | Replica identity or integrity compromised |
| EVIDENCE_CORRUPTION | Required verification evidence altered or unavailable |
| AUDIT_FAILURE | Audit integrity or continuity cannot be established |
| RESOURCE_ATTACK | Resource exhaustion affecting trust operations |
| UNKNOWN | Insufficient information to classify the event |

An incident MAY have multiple categories.

## 7. Severity levels

A proposed severity model is:

### SEV-1 — Critical

A confirmed or strongly suspected incident threatens fundamental trust anchors, widespread trust decisions, or critical integrity guarantees.

### SEV-2 — High

An incident affects a significant trust domain, important signing identity, revocation process, or security-sensitive policy.

### SEV-3 — Moderate

An incident affects a limited trust component with no established broad compromise.

### SEV-4 — Low

An anomaly or policy violation has limited demonstrated impact and does not currently threaten core trust guarantees.

Severity MUST be based on documented impact and uncertainty.

## 8. Incident lifecycle

The proposed lifecycle is:

1. DETECTED
2. TRIAGED
3. CLASSIFIED
4. CONTAINMENT
5. INVESTIGATION
6. ERADICATION
7. RECOVERY
8. VALIDATION
9. MONITORING
10. CLOSED

Every transition SHOULD be recorded.

An incident MUST NOT be marked closed while mandatory recovery validation remains incomplete.

## 9. Detection sources

Incidents MAY be detected through:

- Signature verification failures.
- Trust evaluation findings.
- Checkpoint verification.
- Fork detection.
- Equivocation evidence.
- Revocation updates.
- Policy validation.
- Replica synchronization.
- Audit-chain verification.
- Storage integrity checks.
- Administrative reports.
- External security monitoring.

Detection sources SHOULD be identified in the incident record.

## 10. Incident record

Every incident MUST have a unique identifier.

The record SHOULD include:

- Incident identifier.
- Trust-domain identifier.
- Detection source.
- Detection time.
- Initial classification.
- Severity.
- Affected components.
- Reporting replica.
- Responsible response authority.
- Evidence references.
- Current lifecycle state.
- Response policy version.
- Related incident identifiers.

Sensitive information MUST be protected according to policy.

## 11. Initial triage

Triage SHOULD determine:

1. Whether the event is security-relevant.
2. Which trust domains are affected.
3. Which keys or authorities are involved.
4. Whether trust decisions may be affected.
5. Whether the event is ongoing.
6. Whether evidence is at risk.
7. Whether immediate containment is required.
8. Whether escalation is necessary.

Triage MUST distinguish a cryptographic validation failure from confirmed malicious activity.

## 12. Containment

Containment SHOULD be selected according to incident scope and severity.

Possible actions include:

- Suspend affected synchronization sessions.
- Restrict trust-store writes.
- Suspend affected signing identities.
- Mark affected keys as suspect.
- Require fresh revocation information.
- Disable affected delegation paths.
- Isolate compromised replicas.
- Freeze affected policy updates.
- Restrict evidence access.
- Block affected security-sensitive operations.

Containment actions MUST be auditable.

Containment MUST NOT silently delete trust records or erase conflicting histories.

## 13. Key-compromise response

When a signing key is suspected or confirmed compromised, the response SHOULD:

1. Identify the key fingerprint.
2. Record the source and confidence of the compromise finding.
3. Preserve related signature evidence.
4. Determine affected trust domains.
5. Suspend unauthorized operations where possible.
6. Evaluate issued delegations.
7. Evaluate affected checkpoints and updates.
8. Publish an authorized revocation record.
9. Establish replacement key material through an independent authorization path.
10. Reassess dependent trust decisions.
11. Record all resulting actions.

A replacement key MUST have a new cryptographic fingerprint.

The system MUST NOT assume that all signatures made by a compromised key were unauthorized.

## 14. Trust-store compromise response

For suspected trust-store tampering, responders SHOULD:

- Preserve the current bytes.
- Verify the last accepted checkpoint.
- Compare local and independent replica histories.
- Validate update authorization.
- Identify unexplained state changes.
- Restrict further updates if necessary.
- Initiate the recovery protocol when required.

An unverified replica MUST NOT be used as the sole recovery authority.

## 15. Fork and equivocation response

When a fork or equivocation is suspected:

1. Preserve each known branch.
2. Validate checkpoint signatures.
3. Compare sequence and history digests.
4. Identify common ancestry where possible.
5. Preserve the original signed statements.
6. Distinguish suspicion from confirmed equivocation.
7. Identify affected trust evaluations.
8. Suspend unsafe automatic conflict resolution.
9. Escalate according to policy.
10. Initiate authorized resolution when sufficient evidence exists.

A fork MUST NOT be resolved solely by selecting the branch with the highest sequence number.

## 16. Revocation incident response

A revocation incident may arise from:

- Missing revocation data.
- Invalid revocation signatures.
- Stale snapshots.
- Conflicting revocation records.
- Unauthorized revocation changes.
- Failure to distribute an accepted revocation.

Responders SHOULD:

- Identify affected keys.
- Verify revocation evidence.
- Evaluate freshness.
- Preserve prior snapshots.
- Restrict affected trust decisions.
- Re-establish an authenticated revocation state.
- Record dependent artifacts requiring reevaluation.

Missing revocation data MUST NOT be interpreted as proof that a key is not revoked.

## 17. Policy incident response

For suspected policy tampering:

- Preserve the affected policy.
- Verify its canonical digest.
- Validate its signer and authorization.
- Identify the previous accepted policy.
- Determine which decisions used the affected policy.
- Suspend unauthorized policy changes.
- Restore only from verified policy history.
- Record the resulting policy transition.

A policy rollback MUST be explicitly authorized and auditable.

## 18. Evidence preservation

Incident evidence SHOULD include:

- Original signed statements.
- Signature envelopes.
- Public-key fingerprints.
- Trust-store snapshots.
- Checkpoints.
- Update histories.
- Revocation records.
- Delegation records.
- Policy versions.
- Audit records.
- Replica advertisements.
- Synchronization reports.
- Relevant software version metadata.

Original evidence MUST remain distinguishable from derived reports.

Evidence SHOULD be content-addressed and integrity-protected.

## 19. Chain of custody

Where forensic accountability is required, the evidence record SHOULD include:

- Evidence identifier.
- Original content digest.
- Acquisition method.
- Acquisition time.
- Acquiring identity.
- Storage reference.
- Access history.
- Transfer history.
- Verification results.
- Retention classification.

Every evidence transformation SHOULD create a new derived record.

Access to evidence SHOULD be logged.

## 20. Investigation

An investigation SHOULD evaluate:

- What happened.
- When it was observed.
- Which trust components were affected.
- Which identities and keys were involved.
- Which trust decisions may be invalid.
- Which evidence is verified.
- Which hypotheses remain unresolved.
- Which controls failed.
- Which recovery actions are necessary.

Investigators MUST distinguish direct cryptographic evidence from inferred attribution.

## 21. Impact assessment

Impact assessment SHOULD identify:

- Affected trust domains.
- Affected signing keys.
- Affected trust anchors.
- Affected policies.
- Affected delegations.
- Affected checkpoints.
- Affected artifacts.
- Affected replicas.
- Time interval of potential impact.
- Required re-verification.

The assessment SHOULD identify uncertainty explicitly.

## 22. Eradication

Eradication MAY include:

- Removing unauthorized credentials.
- Revoking compromised keys.
- Replacing affected trust material.
- Removing unauthorized delegation paths.
- Disabling compromised replicas.
- Correcting invalid policy state.
- Patching vulnerable components.
- Removing malicious persistence mechanisms.

Eradication actions MUST be authorized and recorded.

The removal of malicious data MUST NOT destroy evidence required for investigation.

## 23. Recovery

Recovery MUST follow the applicable trust recovery protocol.

The recovery process SHOULD:

1. Select a verified recovery point.
2. Validate the full required history.
3. Confirm recovery authorization.
4. Reconstruct the trust state.
5. Recompute state and history digests.
6. Validate revocation and policy state.
7. Commit atomically.
8. Produce a recovery report.
9. Perform post-recovery verification.

An incomplete recovery MUST NOT be represented as successful.

## 24. Post-incident verification

Before closure, the response SHOULD verify:

- Trust-store integrity.
- Checkpoint ancestry.
- Signature validation.
- Key lifecycle status.
- Revocation freshness.
- Delegation integrity.
- Policy integrity.
- Audit-chain integrity.
- Replica consistency.
- Evidence availability.
- Recovery report integrity.

Unresolved high-impact findings MUST prevent ordinary incident closure unless an explicitly authorized exception exists.

## 25. Communication and escalation

Implementations SHOULD support policy-defined escalation for:

- Critical trust-anchor compromise.
- Widespread key compromise.
- Confirmed equivocation.
- Major trust-history forks.
- Revocation distribution failure.
- Unrecoverable audit corruption.

External notification requirements depend on the deployment, contracts, and applicable law.

This specification does not define legal notification deadlines.

Incident communications SHOULD avoid exposing private keys, credentials, or confidential evidence.

## 26. Incident report

A proposed final report SHOULD contain:

- Incident identifier.
- Executive summary.
- Detection source.
- Classification.
- Severity.
- Affected trust domains.
- Timeline.
- Verified observations.
- Unconfirmed hypotheses.
- Evidence references.
- Impact assessment.
- Containment actions.
- Eradication actions.
- Recovery actions.
- Validation results.
- Residual risks.
- Lessons learned.
- Closure authorization.

The report SHOULD be integrity-protected.

## 27. Illustrative incident record

The following JSON is illustrative and is not a finalized wire format.

    {
      "schema_version": "1.0",
      "incident_id": "incident-example-001",
      "trust_domain_id": "td-example-001",
      "category": [
        "KEY_COMPROMISE",
        "TRUST_STORE_TAMPERING"
      ],
      "severity": "SEV-2",
      "lifecycle_state": "INVESTIGATION",
      "detection": {
        "source": "signature_verification",
        "confidence": "suspected"
      },
      "affected_components": [
        "trust-store",
        "signing-key"
      ],
      "evidence": [
        "evidence-001",
        "checkpoint-42"
      ],
      "containment": {
        "status": "active"
      },
      "recovery": {
        "status": "not_started"
      }
    }

Production implementations MUST define canonical encoding, authorization, and report-integrity rules.

## 28. Incident metrics

An implementation MAY measure:

- Time to detection.
- Time to triage.
- Time to containment.
- Time to recovery.
- Number of affected trust domains.
- Number of affected keys.
- Number of affected checkpoints.
- Evidence completeness.
- Number of unresolved findings.
- Recovery validation success rate.

Metrics MUST NOT expose confidential information unnecessarily.

Metrics SHOULD distinguish measured values from estimates.

## 29. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Detection of invalid trust-store state.
2. Correct incident classification.
3. Severity assignment.
4. Containment of affected trust operations.
5. Preservation of original evidence.
6. Key-compromise handling.
7. Revocation failure handling.
8. Policy tampering response.
9. Fork and equivocation escalation.
10. Recovery authorization.
11. Atomic recovery.
12. Interrupted incident-response workflows.
13. Audit event completeness.
14. Evidence access control.
15. Incident report integrity.
16. Isolation of unaffected trust domains.
17. Reproducibility of incident classifications.
18. Closure rejection when mandatory validation remains incomplete.

## 30. Security limitations

This specification does not guarantee:

- Detection of every compromise.
- Correct attribution to a human operator.
- Availability of external incident responders.
- Complete forensic evidence.
- Automatic containment of every attack.
- Recovery when all trusted recovery material is compromised.
- Compliance with every jurisdiction's notification requirements.

Operational effectiveness depends on deployment architecture, monitoring, key management, evidence retention, and response governance.

## 31. Implementation status

This document defines a proposed trust incident-response model.

It does not claim that VERITAS-RS currently implements:

- Automated incident orchestration.
- Continuous security monitoring.
- Automated key suspension.
- External incident notifications.
- Complete forensic chain-of-custody tooling.
- Organizational incident management.

Each capability MUST be implemented and independently tested before being described as supported.

## 32. Related specifications

- `trust-recovery-protocol.md`
- `trust-fork-detection.md`
- `trust-equivocation-evidence.md`
- `trust-consistency-model.md`
- `trust-replica-synchronization.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-evaluation.md`
- `trust-store-update-protocol.md`
- `trust-policy-format.md`
- `trust-evidence-format.md`
- `revocation-format.md`
- `key-lifecycle.md`
- `delegation-format.md`
- `canonicalization.md`
- `digest-format.md`
