use veritas_cli::archive_tamper_detection::{
    ArchiveTamperDetector,
    TamperDetectionError,
    TamperDetectionStatus,
    TamperDigestAlgorithm,
};

fn digest(
    algorithm: TamperDigestAlgorithm,
    archive: &[u8],
) -> Vec<u8> {
    ArchiveTamperDetector::calculate_digest(algorithm, archive)
}

#[test]
fn regression_detects_single_byte_modification() {
    let detector = ArchiveTamperDetector::default();

    let original = b"VERITAS-RS immutable archive";
    let mut modified = original.to_vec();
    modified[5] ^= 0x01;

    let expected = digest(TamperDigestAlgorithm::Sha256, original);

    let report = detector
        .detect(
            &modified,
            &[(TamperDigestAlgorithm::Sha256, expected)],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::TamperingDetected
    );
    assert_eq!(report.mismatch_count(), 1);
}

#[test]
fn regression_detects_truncated_archive() {
    let detector = ArchiveTamperDetector::default();

    let original = b"archive-content-with-multiple-sections";
    let truncated = &original[..original.len() - 5];

    let expected = digest(TamperDigestAlgorithm::Sha256, original);

    let report = detector
        .detect(
            truncated,
            &[(TamperDigestAlgorithm::Sha256, expected)],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::TamperingDetected
    );
}

#[test]
fn regression_rejects_corrupted_expected_digest() {
    let detector = ArchiveTamperDetector::default();
    let archive = b"trusted archive content";

    let mut expected = digest(TamperDigestAlgorithm::Sha256, archive);
    expected[0] ^= 0xff;

    let report = detector
        .detect(
            archive,
            &[(TamperDigestAlgorithm::Sha256, expected)],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::TamperingDetected
    );
}

#[test]
fn regression_requires_all_supplied_algorithms_to_match() {
    let detector = ArchiveTamperDetector::default();
    let archive = b"multi-algorithm archive";

    let sha256 = digest(TamperDigestAlgorithm::Sha256, archive);
    let mut blake3 = digest(TamperDigestAlgorithm::Blake3, archive);
    blake3[12] ^= 0x01;

    let report = detector
        .detect(
            archive,
            &[
                (TamperDigestAlgorithm::Sha256, sha256),
                (TamperDigestAlgorithm::Blake3, blake3),
            ],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::TamperingDetected
    );
    assert_eq!(report.mismatch_count(), 1);
}

#[test]
fn regression_accepts_verified_empty_archive() {
    let detector = ArchiveTamperDetector::default();
    let archive = b"";

    let expected = digest(TamperDigestAlgorithm::Sha256, archive);

    let report = detector
        .detect(
            archive,
            &[(TamperDigestAlgorithm::Sha256, expected)],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::NoTamperingDetected
    );
    assert!(report.is_clean());
    assert_eq!(report.archive_size_bytes, 0);
}

#[test]
fn regression_rejects_missing_expected_digests() {
    let detector = ArchiveTamperDetector::default();

    let result = detector.detect(b"archive", &[]);

    assert_eq!(
        result,
        Err(TamperDetectionError::NoExpectedDigests)
    );
}

#[test]
fn regression_rejects_duplicate_algorithms() {
    let detector = ArchiveTamperDetector::default();
    let archive = b"duplicate algorithm test";
    let expected = digest(TamperDigestAlgorithm::Sha256, archive);

    let result = detector.detect(
        archive,
        &[
            (TamperDigestAlgorithm::Sha256, expected.clone()),
            (TamperDigestAlgorithm::Sha256, expected),
        ],
    );

    assert!(matches!(
        result,
        Err(TamperDetectionError::DuplicateAlgorithm(_))
    ));
}

#[test]
fn regression_rejects_oversized_archive() {
    let detector = ArchiveTamperDetector::new(8).unwrap();
    let archive = b"nine-bytes";

    let expected = digest(TamperDigestAlgorithm::Sha256, archive);

    let result = detector.detect(
        archive,
        &[(TamperDigestAlgorithm::Sha256, expected)],
    );

    assert!(matches!(
        result,
        Err(TamperDetectionError::ArchiveTooLarge {
            actual: 10,
            maximum: 8
        })
    ));
}

#[test]
fn regression_accepts_matching_sha256_and_blake3() {
    let detector = ArchiveTamperDetector::default();
    let archive = b"VERITAS-RS dual digest regression";

    let sha256 = digest(TamperDigestAlgorithm::Sha256, archive);
    let blake3 = digest(TamperDigestAlgorithm::Blake3, archive);

    let report = detector
        .detect(
            archive,
            &[
                (TamperDigestAlgorithm::Sha256, sha256),
                (TamperDigestAlgorithm::Blake3, blake3),
            ],
        )
        .unwrap();

    assert_eq!(
        report.status,
        TamperDetectionStatus::NoTamperingDetected
    );
    assert!(report.is_clean());
    assert_eq!(report.results.len(), 2);
}
