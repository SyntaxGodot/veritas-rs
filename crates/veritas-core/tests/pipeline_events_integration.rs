use veritas_core::{
    PipelineEvent,
    PipelineEventError,
    PipelineEventKind,
    PipelineEventLog,
    VerificationStatus,
    PIPELINE_EVENT_SCHEMA_VERSION,
};

fn started_event(sequence: u64) -> PipelineEvent {
    PipelineEvent::new(
        "experiment-001",
        sequence,
        1_000 + sequence,
        PipelineEventKind::PipelineStarted,
    )
}

#[test]
fn event_schema_version_is_supported() {
    let event = started_event(0);

    assert_eq!(
        event.schema_version,
        PIPELINE_EVENT_SCHEMA_VERSION
    );

    assert!(event.validate().is_ok());
}

#[test]
fn event_serializes_to_json() {
    let event = started_event(0);

    let json = serde_json::to_string(&event)
        .expect("event should serialize");

    let restored: PipelineEvent = serde_json::from_str(&json)
        .expect("event should deserialize");

    assert_eq!(event, restored);
}

#[test]
fn event_log_preserves_order() {
    let mut log = PipelineEventLog::new();

    for sequence in 0..5 {
        log.append(started_event(sequence))
            .expect("sequential event should be accepted");
    }

    assert_eq!(log.len(), 5);

    for (index, event) in log.events().iter().enumerate() {
        assert_eq!(event.sequence, index as u64);
    }
}

#[test]
fn event_log_rejects_sequence_gaps() {
    let mut log = PipelineEventLog::new();

    log.append(started_event(0))
        .expect("first event should be accepted");

    assert_eq!(
        log.append(started_event(2)),
        Err(PipelineEventError::InvalidSequence)
    );
}

#[test]
fn event_log_rejects_duplicate_sequence() {
    let mut log = PipelineEventLog::new();

    log.append(started_event(0))
        .expect("first event should be accepted");

    assert_eq!(
        log.append(started_event(0)),
        Err(PipelineEventError::InvalidSequence)
    );
}

#[test]
fn event_log_rejects_another_experiment() {
    let mut log = PipelineEventLog::new();

    log.append(started_event(0))
        .expect("first event should be accepted");

    let foreign_event = PipelineEvent::new(
        "experiment-foreign",
        1,
        1_001,
        PipelineEventKind::PipelineCompleted {
            status: VerificationStatus::Passed,
        },
    );

    assert!(log.append(foreign_event).is_err());
}

#[test]
fn event_log_accepts_completion_event() {
    let mut log = PipelineEventLog::new();

    log.append(started_event(0))
        .expect("start event should be accepted");

    let completed = PipelineEvent::new(
        "experiment-001",
        1,
        1_001,
        PipelineEventKind::PipelineCompleted {
            status: VerificationStatus::Passed,
        },
    );

    log.append(completed)
        .expect("completion event should be accepted");

    assert_eq!(log.len(), 2);
}

#[test]
fn empty_log_reports_empty_state() {
    let log = PipelineEventLog::new();

    assert!(log.is_empty());
    assert_eq!(log.len(), 0);
}
