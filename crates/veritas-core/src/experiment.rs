
use serde::{Deserialize, Serialize};

use crate::{VeritasError, VeritasResult};

/// Current state of a research experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExperimentState {
    /// Experiment has been created but not started.
    Created,
    /// Experiment is currently executing.
    Running,
    /// Experiment completed successfully.
    Completed,
    /// Experiment terminated because of an error.
    Failed,
    /// Experiment was cancelled.
    Cancelled,
}

/// Metadata and lifecycle information for an experiment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Experiment {
    /// Unique experiment identifier.
    pub id: String,

    /// Human-readable experiment name.
    pub name: String,

    /// Current execution state.
    pub state: ExperimentState,

    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,

    /// Execution start timestamp.
    pub started_at_unix_ms: Option<u64>,

    /// Execution completion timestamp.
    pub finished_at_unix_ms: Option<u64>,

    /// Optional failure description.
    pub failure_reason: Option<String>,

    /// Experiment random seed.
    pub random_seed: Option<u64>,
}

impl Experiment {
    /// Creates a new experiment.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        created_at_unix_ms: u64,
    ) -> VeritasResult<Self> {
        let id = id.into();
        let name = name.into();

        if id.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Experiment identifier cannot be empty.".to_owned(),
            ));
        }

        if name.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Experiment name cannot be empty.".to_owned(),
            ));
        }

        Ok(Self {
            id,
            name,
            state: ExperimentState::Created,
            created_at_unix_ms,
            started_at_unix_ms: None,
            finished_at_unix_ms: None,
            failure_reason: None,
            random_seed: None,
        })
    }

    /// Starts the experiment.
    pub fn start(&mut self, timestamp_ms: u64) -> VeritasResult<()> {
        if self.state != ExperimentState::Created {
            return Err(VeritasError::InvalidInput(
                "Only created experiments can be started.".to_owned(),
            ));
        }

        if timestamp_ms < self.created_at_unix_ms {
            return Err(VeritasError::InvalidInput(
                "Start timestamp cannot precede creation.".to_owned(),
            ));
        }

        self.started_at_unix_ms = Some(timestamp_ms);
        self.state = ExperimentState::Running;

        Ok(())
    }

    /// Marks the experiment as successfully completed.
    pub fn complete(&mut self, timestamp_ms: u64) -> VeritasResult<()> {
        self.ensure_running()?;
        self.validate_finish_timestamp(timestamp_ms)?;

        self.finished_at_unix_ms = Some(timestamp_ms);
        self.state = ExperimentState::Completed;

        Ok(())
    }

    /// Marks the experiment as failed.
    pub fn fail(
        &mut self,
        timestamp_ms: u64,
        reason: impl Into<String>,
    ) -> VeritasResult<()> {
        self.ensure_running()?;
        self.validate_finish_timestamp(timestamp_ms)?;

        let reason = reason.into();

        if reason.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Failure reason cannot be empty.".to_owned(),
            ));
        }

        self.failure_reason = Some(reason);
        self.finished_at_unix_ms = Some(timestamp_ms);
        self.state = ExperimentState::Failed;

        Ok(())
    }

    /// Cancels a created or running experiment.
    pub fn cancel(&mut self, timestamp_ms: u64) -> VeritasResult<()> {
        if !matches!(
            self.state,
            ExperimentState::Created | ExperimentState::Running
        ) {
            return Err(VeritasError::InvalidInput(
                "Only created or running experiments can be cancelled."
                    .to_owned(),
            ));
        }

        let earliest_valid_timestamp = self
            .started_at_unix_ms
            .unwrap_or(self.created_at_unix_ms);

        if timestamp_ms < earliest_valid_timestamp {
            return Err(VeritasError::InvalidInput(
                "Cancellation timestamp is invalid.".to_owned(),
            ));
        }

        self.finished_at_unix_ms = Some(timestamp_ms);
        self.state = ExperimentState::Cancelled;

        Ok(())
    }

    /// Sets the random seed before execution.
    pub fn set_random_seed(&mut self, seed: u64) -> VeritasResult<()> {
        if self.state != ExperimentState::Created {
            return Err(VeritasError::InvalidInput(
                "Random seed cannot change after execution starts."
                    .to_owned(),
            ));
        }

        self.random_seed = Some(seed);

        Ok(())
    }

    /// Returns elapsed execution time in milliseconds.
    #[must_use]
    pub fn execution_duration_ms(&self) -> Option<u64> {
        let started = self.started_at_unix_ms?;
        let finished = self.finished_at_unix_ms?;

        finished.checked_sub(started)
    }

    /// Checks whether the experiment is in a terminal state.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            ExperimentState::Completed
                | ExperimentState::Failed
                | ExperimentState::Cancelled
        )
    }

    fn ensure_running(&self) -> VeritasResult<()> {
        if self.state != ExperimentState::Running {
            return Err(VeritasError::InvalidInput(
                "Experiment must be running for this operation."
                    .to_owned(),
            ));
        }

        Ok(())
    }

    fn validate_finish_timestamp(
        &self,
        timestamp_ms: u64,
    ) -> VeritasResult<()> {
        let started = self.started_at_unix_ms.ok_or_else(|| {
            VeritasError::InvalidInput(
                "Experiment has no start timestamp.".to_owned(),
            )
        })?;

        if timestamp_ms < started {
            return Err(VeritasError::InvalidInput(
                "Finish timestamp cannot precede start.".to_owned(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_experiment() -> Experiment {
        Experiment::new("exp-001", "Gradient verification", 1000)
            .unwrap()
    }

    #[test]
    fn creates_experiment() {
        let experiment = sample_experiment();

        assert_eq!(experiment.state, ExperimentState::Created);
        assert_eq!(experiment.id, "exp-001");
        assert!(!experiment.is_terminal());
    }

    #[test]
    fn rejects_empty_identifier() {
        assert!(
            Experiment::new("", "Experiment", 1000).is_err()
        );
    }

    #[test]
    fn starts_experiment() {
        let mut experiment = sample_experiment();

        experiment.start(1100).unwrap();

        assert_eq!(experiment.state, ExperimentState::Running);
        assert_eq!(experiment.started_at_unix_ms, Some(1100));
    }

    #[test]
    fn completes_experiment() {
        let mut experiment = sample_experiment();

        experiment.start(1100).unwrap();
        experiment.complete(1500).unwrap();

        assert_eq!(experiment.state, ExperimentState::Completed);
        assert!(experiment.is_terminal());
        assert_eq!(experiment.execution_duration_ms(), Some(400));
    }

    #[test]
    fn fails_experiment() {
        let mut experiment = sample_experiment();

        experiment.start(1100).unwrap();
        experiment.fail(1300, "Numerical instability").unwrap();

        assert_eq!(experiment.state, ExperimentState::Failed);
        assert_eq!(
            experiment.failure_reason.as_deref(),
            Some("Numerical instability")
        );
    }

    #[test]
    fn cancels_running_experiment() {
        let mut experiment = sample_experiment();

        experiment.start(1100).unwrap();
        experiment.cancel(1200).unwrap();

        assert_eq!(experiment.state, ExperimentState::Cancelled);
        assert!(experiment.is_terminal());
    }

    #[test]
    fn rejects_invalid_state_transition() {
        let mut experiment = sample_experiment();

        assert!(experiment.complete(1200).is_err());
    }

    #[test]
    fn rejects_finish_before_start() {
        let mut experiment = sample_experiment();

        experiment.start(1100).unwrap();

        assert!(experiment.complete(1000).is_err());
    }

    #[test]
    fn prevents_seed_change_after_start() {
        let mut experiment = sample_experiment();

        experiment.set_random_seed(42).unwrap();
        experiment.start(1100).unwrap();

        assert!(experiment.set_random_seed(99).is_err());
    }

    #[test]
    fn computes_execution_duration() {
        let mut experiment = sample_experiment();

        experiment.start(2000).unwrap();
        experiment.complete(3500).unwrap();

        assert_eq!(experiment.execution_duration_ms(), Some(1500));
    }

    #[test]
    fn serializes_experiment() {
        let experiment = sample_experiment();

        let json = serde_json::to_string(&experiment).unwrap();

        let restored: Experiment =
            serde_json::from_str(&json).unwrap();

        assert_eq!(experiment, restored);
    }
}
