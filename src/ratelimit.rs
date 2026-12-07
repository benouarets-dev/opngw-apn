//! Token buckets in memory, keyed by installation, device or client address. Nothing is stored;
//! a restart forgets every bucket.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A rate: `burst` requests at once, refilled at `per_second`.
#[derive(Debug, Clone, Copy)]
pub struct Rate {
    /// Bucket size.
    pub burst: f64,
    /// Refill per second.
    pub per_second: f64,
}

/// The relay's limits.
pub mod limits {
    use super::Rate;

    /// Pushes per installation: bursts of 300, then 10 per second.
    pub const INSTALLATION: Rate = Rate {
        burst: 300.0,
        per_second: 10.0,
    };
    /// Pushes per device: bursts of 20, then one every 6 seconds.
    pub const DEVICE: Rate = Rate {
        burst: 20.0,
        per_second: 1.0 / 6.0,
    };
    /// Live Activity starts per push-to-start token: 5 in 10 minutes, the same as the sign-in
    /// request limit per account.
    pub const LIVE_START: Rate = Rate {
        burst: 5.0,
        per_second: 5.0 / 600.0,
    };
    /// Live Activity updates and ends per activity token: 10 in a minute.
    pub const LIVE_UPDATE: Rate = Rate {
        burst: 10.0,
        per_second: 10.0 / 60.0,
    };
    /// Installation registrations per client address: 10, then one every 6 minutes.
    pub const REGISTER: Rate = Rate {
        burst: 10.0,
        per_second: 1.0 / 360.0,
    };
    /// Device registrations per client address: 30, then one per minute.
    pub const DEVICES: Rate = Rate {
        burst: 30.0,
        per_second: 1.0 / 60.0,
    };
}

/// Buckets of one kind.
#[derive(Debug)]
pub struct Limiter<K> {
    rate: Rate,
    buckets: Mutex<HashMap<K, (f64, Instant)>>,
}

impl<K: Eq + Hash> Limiter<K> {
    /// Buckets with this rate.
    #[must_use]
    pub fn new(rate: Rate) -> Self {
        Self {
            rate,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token; `Err(retry_after)` when the bucket is empty.
    pub fn take(&self, key: K, now: Instant) -> Result<(), Duration> {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if buckets.len() > 100_000 {
            // Full buckets carry no information; drop them.
            let rate = self.rate;
            buckets.retain(|_, (tokens, at)| {
                *tokens + now.duration_since(*at).as_secs_f64() * rate.per_second < rate.burst
            });
        }
        let (tokens, at) = buckets.entry(key).or_insert((self.rate.burst, now));
        let refilled = (*tokens + now.duration_since(*at).as_secs_f64() * self.rate.per_second)
            .min(self.rate.burst);
        *at = now;
        if refilled >= 1.0 {
            *tokens = refilled - 1.0;
            Ok(())
        } else {
            *tokens = refilled;
            Err(Duration::from_secs_f64(
                (1.0 - refilled) / self.rate.per_second,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_drain_and_refill() {
        let limiter = Limiter::new(Rate {
            burst: 2.0,
            per_second: 1.0,
        });
        let t = Instant::now();
        assert!(limiter.take("a", t).is_ok());
        assert!(limiter.take("a", t).is_ok());
        let retry = limiter.take("a", t).err();
        assert_eq!(retry.map(|d| d.as_secs()), Some(1));
        assert!(limiter.take("b", t).is_ok(), "keys are independent");
        assert!(limiter.take("a", t + Duration::from_secs(1)).is_ok());
    }
}
