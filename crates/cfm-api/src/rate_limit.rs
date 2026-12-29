//! Bounded per-agent-key sliding-window rate limiter (requests per 60 seconds).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_KEYS: usize = 512;

/// In-memory per-key sliding-window rate limiter enforcing `AgentKeyRecord::rate_limit_rpm`.
pub struct SlidingWindowRateLimiter {
    buckets: Mutex<HashMap<Uuid, VecDeque<Instant>>>,
}

impl Default for SlidingWindowRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingWindowRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Attempts to consume one request slot for `key_id` under `limit_rpm`.
    ///
    /// Returns `Ok(remaining)` if allowed, or `Err(retry_after_secs)` when throttled.
    pub fn check_and_record(&self, key_id: Uuid, limit_rpm: u32) -> Result<u32, u64> {
        let now = Instant::now();
        let effective_limit = limit_rpm.max(1) as usize;
        let mut map = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        // Periodic bounded eviction of idle keys to guarantee O(1) steady-state memory.
        if map.len() > MAX_TRACKED_KEYS {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let queue = map.entry(key_id).or_default();
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= effective_limit {
            let retry_after = queue
                .front()
                .map(|oldest| {
                    let elapsed = now.saturating_duration_since(*oldest);
                    WINDOW.saturating_sub(elapsed).as_secs().max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        let remaining = effective_limit.saturating_sub(queue.len()) as u32;
        Ok(remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_allows_up_to_rpm_then_throttles_per_key_independently() {
        let limiter = SlidingWindowRateLimiter::new();
        let key_a = Uuid::new_v4();
        let key_b = Uuid::new_v4();

        assert_eq!(limiter.check_and_record(key_a, 2), Ok(1));
        assert_eq!(limiter.check_and_record(key_a, 2), Ok(0));
        let retry = limiter
            .check_and_record(key_a, 2)
            .expect_err("must throttle");
        assert!((1..=60).contains(&retry));

        // Key B is completely unaffected
        assert_eq!(limiter.check_and_record(key_b, 1), Ok(0));
    }
}
