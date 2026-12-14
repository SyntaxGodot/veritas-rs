
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{VeritasError, VeritasResult};

/// Abstraction over wall-clock and monotonic time.
pub trait Clock {
    /// Returns Unix time in milliseconds.
    fn unix_timestamp_ms(&self) -> VeritasResult<u64>;

    /// Returns a monotonic instant for measuring elapsed time.
    fn monotonic_now(&self) -> Instant;
}

/// Production clock backed by the operating system.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_timestamp_ms(&self) -> VeritasResult<u64> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| {
                VeritasError::Internal(format!(
                    "System clock is before the Unix epoch: {error}"
                ))
            })?;

        u64::try_from(elapsed.as_millis()).map_err(|_| {
            VeritasError::Internal(
                "Unix timestamp exceeds the supported range.".to_owned(),
            )
        })
    }

    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }
}

/// Measures elapsed time using a monotonic clock.
#[derive(Debug)]
pub struct Stopwatch {
    started_at: Instant,
}

impl Stopwatch {
    /// Starts a new stopwatch.
    #[must_use]
    pub fn start() -> Self {
        Self {
            started_at: Instant::now(),
        }
    }

    /// Starts a stopwatch using a supplied monotonic instant.
    #[must_use]
    pub fn from_instant(started_at: Instant) -> Self {
        Self { started_at }
    }

    /// Returns the elapsed duration.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Returns elapsed time in milliseconds.
    #[must_use]
    pub fn elapsed_ms(&self) -> u128 {
        self.elapsed().as_millis()
    }

    /// Returns elapsed time in nanoseconds.
    #[must_use]
    pub fn elapsed_ns(&self) -> u128 {
        self.elapsed().as_nanos()
    }
}

/// Converts a duration into a checked millisecond value.
pub fn duration_to_millis(duration: Duration) -> VeritasResult<u64> {
    u64::try_from(duration.as_millis()).map_err(|_| {
        VeritasError::InvalidInput(
            "Duration exceeds the supported millisecond range.".to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_returns_unix_timestamp() {
        let clock = SystemClock;

        let timestamp = clock.unix_timestamp_ms().unwrap();

        assert!(timestamp > 0);
    }

    #[test]
    fn monotonic_clock_returns_an_instant() {
        let clock = SystemClock;

        let first = clock.monotonic_now();
        let second = clock.monotonic_now();

        assert!(second >= first);
    }

    #[test]
    fn stopwatch_measures_elapsed_time() {
        let stopwatch = Stopwatch::start();

        std::thread::sleep(Duration::from_millis(5));

        assert!(stopwatch.elapsed() >= Duration::from_millis(5));
    }

    #[test]
    fn stopwatch_can_use_existing_instant() {
        let instant = Instant::now();
        let stopwatch = Stopwatch::from_instant(instant);

        assert!(stopwatch.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn converts_duration_to_milliseconds() {
        let duration = Duration::from_millis(250);

        assert_eq!(duration_to_millis(duration).unwrap(), 250);
    }

    #[test]
    fn converts_zero_duration() {
        assert_eq!(
            duration_to_millis(Duration::ZERO).unwrap(),
            0
        );
    }
}
