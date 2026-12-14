//! Structured execution events for the verification pipeline.

use serde::{Deserialize, Serialize};

use crate::{ReliabilityDimension, VerificationStatus};

/// Version of the pipeline event schema.
pub const PIPELINE_EVENT_SCHEMA_VERSION: u32 = 1;

/// Categories of pipeline execution events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PipelineEventKind {
    /// A pipeline has been initialized.
    PipelineStarted,

    /// Verification of a reliability dimension has started.
    VerificationStarted {
        /// Dimension being verified.
        dimension: ReliabilityDimension,
    },

    /// Verification of a reliability dimension has completed.
    VerificationCompleted {
        /// Dimension that was verified.
        dimension: ReliabilityDimension,

        /// Resulting verification status.
        status: VerificationStatus,
    },

    /// A verification operation has failed.
    VerificationFailed {
        /// Dimension associated with the failure.
        dimension: ReliabilityDimension,

        /// Human-readable failure description.
        reason: String,
    },

    /// The complete pipeline has finished.
    PipelineCompleted {
        /// Final pipeline status.
        status: VerificationStatus,
    },

    /// Pipeline execution was cancelled.
    PipelineCancelled {
        /// Cancellation reason.
        reason: String,
    },
}

/// A timestamped pipeline execution event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineEvent {
    /// Event schema version.
    pub schema_version: u32,

    /// Experiment identifier.
    pub experiment_id: String,

    /// Event sequence number, starting at zero.
    pub sequence: u64,

    /// Timestamp in Unix milliseconds.
    pub timestamp_ms: u64,

    /// Event payload.
    pub kind: PipelineEventKind,
}

/// Errors produced during event validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineEventError {
    /// Experiment identifier is empty.
    EmptyExperimentId,

    /// Event schema version is unsupported.
    UnsupportedSchemaVersion(u32),

    /// Event sequence number is invalid.
    InvalidSequence,
}

impl PipelineEvent {
    /// Creates a pipeline event.
    #[must_use]
    pub fn new(
        experiment_id: impl Into<String>,
        sequence: u64,
        timestamp_ms: u64,
        kind: PipelineEventKind,
    ) -> Self {
        Self {
            schema_version: PIPELINE_EVENT_SCHEMA_VERSION,
            experiment_id: experiment_id.into(),
            sequence,
            timestamp_ms,
            kind,
        }
    }

    /// Validates an event.
    ///
    /// # Errors
    ///
    /// Returns an error if the experiment identifier is empty,
    /// the schema version is unsupported, or the sequence is invalid.
    pub fn validate(&self) -> Result<(), PipelineEventError> {
        if self.experiment_id.trim().is_empty() {
            return Err(PipelineEventError::EmptyExperimentId);
        }

        if self.schema_version != PIPELINE_EVENT_SCHEMA_VERSION {
            return Err(
                PipelineEventError::UnsupportedSchemaVersion(
                    self.schema_version,
                ),
            );
        }

        Ok(())
    }
}

/// In-memory event collector for a single experiment.
#[derive(Debug, Clone, Default)]
pub struct PipelineEventLog {
    events: Vec<PipelineEvent>,
}

impl PipelineEventLog {
    /// Creates an empty event log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an event while preserving sequence ordering.
    ///
    /// # Errors
    ///
    /// Returns an error if the event is invalid or its sequence
    /// does not immediately follow the previous event.
    pub fn append(
        &mut self,
        event: PipelineEvent,
    ) -> Result<(), PipelineEventError> {
        event.validate()?;

        let expected_sequence = match self.events.last() {
            Some(previous) => previous.sequence.checked_add(1)
                .ok_or(PipelineEventError::InvalidSequence)?,
            None => 0,
        };

        if event.sequence != expected_sequence {
            return Err(PipelineEventError::InvalidSequence);
        }

        if let Some(previous) = self.events.first() {
            if previous.experiment_id != event.experiment_id {
                return Err(PipelineEventError::EmptyExperimentId);
            }
        }

        self.events.push(event);
        Ok(())
    }

    /// Returns all collected events.
    #[must_use]
    pub fn events(&self) -> &[PipelineEvent] {
        &self.events
    }

    /// Returns the number of collected events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns whether the event log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_valid_event() {
        let event = PipelineEvent::new(
            "experiment-001",
            0,
            1_000,
            PipelineEventKind::PipelineStarted,
        );

        assert!(event.validate().is_ok());
    }

    #[test]
    fn rejects_empty_experiment_id() {
        let event = PipelineEvent::new(
            " ",
            0,
            1_000,
            PipelineEventKind::PipelineStarted,
        );

        assert_eq!(
            event.validate(),
            Err(PipelineEventError::EmptyExperimentId)
        );
    }

    #[test]
    fn appends_sequential_events() {
        let mut log = PipelineEventLog::new();

        for sequence in 0..3 {
            let event = PipelineEvent::new(
                "experiment-001",
                sequence,
                1_000 + sequence,
                PipelineEventKind::PipelineStarted,
            );

            assert!(log.append(event).is_ok());
        }

        assert_eq!(log.len(), 3);
    }

    #[test]
    fn rejects_non_sequential_events() {
        let mut log = PipelineEventLog::new();

        let event = PipelineEvent::new(
            "experiment-001",
            2,
            1_000,
            PipelineEventKind::PipelineStarted,
        );

        assert_eq!(
            log.append(event),
            Err(PipelineEventError::InvalidSequence)
        );
    }

    #[test]
    fn rejects_mixed_experiment_ids() {
        let mut log = PipelineEventLog::new();

        let first = PipelineEvent::new(
            "experiment-001",
            0,
            1_000,
            PipelineEventKind::PipelineStarted,
        );

        let second = PipelineEvent::new(
            "experiment-002",
            1,
            1_001,
            PipelineEventKind::PipelineCompleted {
                status: VerificationStatus::Passed,
            },
        );

        assert!(log.append(first).is_ok());
        assert!(log.append(second).is_err());
    }

    #[test]
    fn exposes_event_slice() {
        let mut log = PipelineEventLog::new();

        log.append(PipelineEvent::new(
            "experiment-001",
            0,
            1_000,
            PipelineEventKind::PipelineStarted,
        ))
        .expect("event should be accepted");

        assert_eq!(log.events().len(), 1);
    }
}
