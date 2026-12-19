
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Core types and contracts for VERITAS-RS.
//!
//! This crate provides the foundational data structures used by
//! machine learning reliability verification components.

/// Shared configuration structures.
pub mod config;

/// Shared error types.
pub mod evidence;
pub mod thresholds;
pub mod error;
pub mod validation;
pub mod metrics;
pub mod fingerprint;
pub mod manifest;
pub mod experiment;
pub mod identifier;
pub mod provenance;
/// Shared verification types and result structures.

pub mod types;
pub mod serialization;
pub mod clock;
pub mod resource;

pub use provenance::Provenance;
pub use config::VerificationConfig;
pub use error::{VeritasError, VeritasResult};
pub use identifier::{IdentifierKind, VeritasId};
pub use types::{
    ReliabilityDimension,
    ReliabilityReport,
    VerificationFinding,
    VerificationResult,
    VerificationStatus,
};

pub use resource::{
    ResourceLimits,
    ResourceUsage,
    ResourceViolation,
};


pub use clock::{
    Clock,
    Stopwatch,
    SystemClock,
    duration_to_millis,
};
pub use experiment::{
    Experiment,
    ExperimentState,
};
pub use serialization::{
    DocumentEnvelope,
    SERIALIZATION_VERSION,
    from_json,
    from_versioned_json,
    to_json,
    to_versioned_json,
};
pub use fingerprint::{
    Fingerprint,
    fingerprint_bytes,
    fingerprint_reader,
    fingerprint_serializable,
};
pub use manifest::{
    ArtifactRecord,
    EnvironmentMetadata,
    ExperimentManifest,
    MANIFEST_SCHEMA_VERSION,
};
pub use config::{
    ExecutionConfig,
    NumericalConfig,
};
/// Current core crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Name of the VERITAS-RS project.
pub const PROJECT_NAME: &str = "VERITAS-RS";

pub mod pipeline;

pub mod pipeline_config;

pub use pipeline_config::{PipelineConfig, PipelineConfigError};

pub mod configured_pipeline;

pub use configured_pipeline::{ConfiguredPipelineError, ConfiguredVerificationPipeline};

pub mod pipeline_events;

pub use pipeline_events::{PipelineEvent, PipelineEventError, PipelineEventKind, PipelineEventLog, PIPELINE_EVENT_SCHEMA_VERSION};

pub mod event_chain;

pub use event_chain::{ChainedEvent, EventChain, EventChainError, EventHash};

pub mod event_checkpoint;

pub use event_checkpoint::{checkpoint_hash, EventCheckpoint, EventCheckpointError, EVENT_CHECKPOINT_SCHEMA_VERSION};

pub mod signed_checkpoint;

pub use signed_checkpoint::{SignedCheckpointError, SignedEventCheckpoint};

pub mod ed25519_provider;

pub use ed25519_provider::{Ed25519CheckpointSigner, Ed25519CheckpointVerifier};

pub mod trusted_keys;

pub use trusted_keys::{TrustedKeyError, TrustedKeyRecord, TrustedKeyRegistry, TrustedKeyStatus, TRUSTED_KEY_SCHEMA_VERSION};

pub mod registry_verifier;

pub use registry_verifier::{RegistryCheckpointVerifier, RegistryVerificationError};

pub mod checkpoint_verification;

pub use checkpoint_verification::{verify_signed_checkpoint, CheckpointVerificationError, CheckpointVerificationReport};

pub mod key_rotation;

pub use key_rotation::{KeyRotationError, KeyRotationLog, KeyRotationRecord, KEY_ROTATION_SCHEMA_VERSION};

pub mod key_management;

pub use key_management::{KeyManagementError, KeyManagementService};

pub mod key_management_storage;

pub use key_management_storage::{KeyManagementSnapshot, KeyManagementStorageError, KEY_MANAGEMENT_SCHEMA_VERSION};

pub mod key_management_integrity;

pub use key_management_integrity::{SnapshotIntegrity, SnapshotIntegrityError, SNAPSHOT_INTEGRITY_VERSION};

pub mod authenticated_snapshot;

pub use authenticated_snapshot::{AuthenticatedSnapshot, AuthenticatedSnapshotError, AUTHENTICATED_SNAPSHOT_VERSION};

pub mod snapshot_generation;

pub use snapshot_generation::{GenerationState, SnapshotGeneration, SnapshotGenerationError, SNAPSHOT_GENERATION_VERSION};

pub mod generation_state_storage;

pub use generation_state_storage::{GenerationStateDocument, GenerationStateStorageError, GENERATION_STATE_STORAGE_VERSION};

pub mod generation_state_archive;

pub use generation_state_archive::{GenerationStateArchive, GenerationStateArchiveError};

pub mod generation_archive_audit;

pub use generation_archive_audit::{audit_generation_archive, GenerationArchiveAudit};

pub mod generation_archive_policy;

pub use generation_archive_policy::{ArchivePolicyFinding, ArchivePolicyReport, ArchivePolicySeverity, GenerationArchivePolicy};

pub mod generation_archive_policy_engine;

pub use generation_archive_policy_engine::{GenerationArchiveEvaluation, GenerationArchivePolicyEngine};

pub mod generation_archive_cli;

pub use generation_archive_cli::{evaluate_from_cli, format_cli_report, GenerationArchiveCliError, GenerationArchiveCliOptions};

// Audit checkpoints and cryptographic anchoring.
pub mod audit_checkpoint;
pub mod signed_audit_checkpoint;
pub mod audit_anchor;
pub mod anchor_provider;
pub mod anchor_verification;

// Anchor policies and evaluation.
pub mod anchor_policy;
pub mod anchor_policy_registry;
pub mod anchor_policy_evaluator;

// Anchor policy audit trail.
pub mod anchor_policy_audit;
pub mod anchor_policy_audit_store;
pub mod anchor_policy_audit_export;
pub mod anchor_policy_audit_import;
pub mod anchor_policy_audit_archive;

// Anchor policy audit retention.
pub mod anchor_policy_audit_retention;
pub mod anchor_policy_audit_retention_registry;
pub mod anchor_policy_audit_retention_evaluator;
pub mod anchor_policy_audit_retention_report;
pub mod anchor_policy_audit_retention_report_store;
pub mod anchor_policy_audit_retention_report_export;
pub mod anchor_policy_audit_retention_report_import;
pub mod anchor_policy_audit_retention_report_archive;
pub mod anchor_policy_audit_retention_report_archive_store;
pub mod anchor_policy_audit_retention_report_archive_registry;
pub mod anchor_policy_audit_retention_report_archive_evaluator;

// Archive evaluation reports.
pub mod anchor_policy_audit_retention_report_archive_report;
pub mod anchor_policy_audit_retention_report_archive_report_store;
pub mod anchor_policy_audit_retention_report_archive_report_registry;
pub mod anchor_policy_audit_retention_report_archive_report_evaluator;
pub mod anchor_policy_audit_retention_report_archive_report_export;
pub mod anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_registry;

// Manifest audit batch subsystem.
pub mod manifest_audit_metrics;
pub mod manifest_audit_metrics_collector;
pub mod manifest_audit_batch;
pub mod manifest_audit_batch_validator;
pub mod manifest_audit_batch_serialization;
pub mod manifest_audit_batch_exporter;
pub mod manifest_audit_batch_importer;
pub mod manifest_audit_batch_integrity;
pub mod manifest_audit_batch_chain;
pub mod manifest_audit_chain_codec;
