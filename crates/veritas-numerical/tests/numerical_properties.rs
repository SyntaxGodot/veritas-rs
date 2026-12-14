
use proptest::prelude::*;

use veritas_numerical::{
    stable_l2_norm,
    stable_mean_absolute_error,
    stable_relative_l2_error,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn l2_norm_is_non_negative(
        values in prop::collection::vec(-1.0e100_f64..1.0e100, 1..100)
    ) {
        let norm = stable_l2_norm(&values).unwrap();

        prop_assert!(norm >= 0.0);
        prop_assert!(norm.is_finite());
    }

    #[test]
    fn l2_norm_is_sign_invariant(
        values in prop::collection::vec(-1.0e100_f64..1.0e100, 1..100)
    ) {
        let negated: Vec<f64> =
            values.iter().map(|value| -*value).collect();

        let original_norm = stable_l2_norm(&values).unwrap();
        let negated_norm = stable_l2_norm(&negated).unwrap();

        let tolerance = 1.0e-12 * original_norm.max(1.0);

        prop_assert!(
            (original_norm - negated_norm).abs() <= tolerance
        );
    }

    #[test]
    fn identical_vectors_have_zero_relative_error(
        values in prop::collection::vec(-1.0e100_f64..1.0e100, 1..100)
    ) {
        let error =
            stable_relative_l2_error(&values, &values).unwrap();

        prop_assert_eq!(error, 0.0);
    }

    #[test]
    fn relative_error_is_invariant_under_positive_scaling(
        left in prop::collection::vec(-1.0e50_f64..1.0e50, 1..100),
        right in prop::collection::vec(-1.0e50_f64..1.0e50, 1..100),
        scale in 1.0e-5_f64..1.0e5
    ) {
        let original =
            stable_relative_l2_error(&left, &right).unwrap();

        let scaled_left: Vec<f64> =
            left.iter().map(|value| value * scale).collect();

        let scaled_right: Vec<f64> =
            right.iter().map(|value| value * scale).collect();

        let scaled =
            stable_relative_l2_error(&scaled_left, &scaled_right).unwrap();

        let tolerance = 1.0e-10 * original.max(1.0);

        prop_assert!(
            (original - scaled).abs() <= tolerance
        );
    }

    #[test]
    fn mean_absolute_error_is_symmetric(
        left in prop::collection::vec(-1.0e100_f64..1.0e100, 1..100),
        right in prop::collection::vec(-1.0e100_f64..1.0e100, 1..100)
    ) {
        prop_assume!(left.len() == right.len());

        let forward =
            stable_mean_absolute_error(&left, &right).unwrap();

        let backward =
            stable_mean_absolute_error(&right, &left).unwrap();

        let tolerance = 1.0e-12 * forward.max(1.0);

        prop_assert!(
            (forward - backward).abs() <= tolerance
        );
    }

    #[test]
    fn zero_vector_has_zero_norm(
        length in 1usize..100
    ) {
        let values = vec![0.0_f64; length];

        let norm = stable_l2_norm(&values).unwrap();

        prop_assert_eq!(norm, 0.0);
    }
}
