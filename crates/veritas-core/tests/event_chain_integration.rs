use veritas_core::{
    EventChain,
    EventChainError,
    PipelineEvent,
    PipelineEventKind,
    VerificationStatus,
};

fn create_event(sequence: u64) -> PipelineEvent {
    PipelineEvent::new(
        "experiment-chain-integration",
        sequence,
        20_000 + sequence,
        if sequence == 0 {
            PipelineEventKind::PipelineStarted
        } else {
            PipelineEventKind::PipelineCompleted {
                status: VerificationStatus::Passed,
            }
        },
    )
}

fn create_chain() -> EventChain {
    let mut chain = EventChain::new();

    for sequence in 0..5 {
        chain
            .append(create_event(sequence))
            .expect("event should be appended");
    }

    chain
}

#[test]
fn complete_chain_verifies() {
    let chain = create_chain();

    assert_eq!(chain.len(), 5);
    assert!(chain.verify().is_ok());
}

#[test]
fn chain_serialization_roundtrip_preserves_integrity() {
    let chain = create_chain();

    let serialized = serde_json::to_string(&chain)
        .expect("chain should serialize");

    let restored: EventChain = serde_json::from_str(&serialized)
        .expect("chain should deserialize");

    assert_eq!(restored.len(), chain.len());
    assert!(restored.verify().is_ok());
}

#[test]
fn modified_event_is_detected() {
    let mut chain = create_chain();

    chain.events_mut_for_testing();

    // Tampering tests are performed through serialized data below.
    let mut value: serde_json::Value =
        serde_json::to_value(&chain).expect("serialization");

    value["events"][0]["event"]["timestamp_ms"] =
        serde_json::json!(999_999);

    let tampered: EventChain = serde_json::from_value(value)
        .expect("tampered structure should deserialize");

    assert_eq!(
        tampered.verify(),
        Err(EventChainError::HashMismatch)
    );
}

#[test]
fn rejects_sequence_gaps() {
    let mut chain = EventChain::new();

    chain
        .append(create_event(0))
        .expect("first event should be accepted");

    assert_eq!(
        chain.append(create_event(2)).unwrap_err(),
        EventChainError::InvalidSequence
    );
}

#[test]
fn rejects_events_from_another_experiment() {
    let mut chain = EventChain::new();

    chain
        .append(create_event(0))
        .expect("first event should be accepted");

    let foreign = PipelineEvent::new(
        "another-experiment",
        1,
        20_001,
        PipelineEventKind::PipelineCompleted {
            status: VerificationStatus::Passed,
        },
    );

    assert!(chain.append(foreign).is_err());
}

#[test]
fn empty_chain_is_valid() {
    let chain = EventChain::new();

    assert!(chain.is_empty());
    assert!(chain.verify().is_ok());
}
