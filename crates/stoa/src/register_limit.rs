//! Bounded in-memory rate limit for dynamic client registration (`/register`).
//!
//! A fixed one-hour window per source address. Memory is bounded: a source
//! holds at most `max_per_window` timestamps, and the map holds at most
//! `RATE_MAP_CAP` sources. When the map is full of live entries a new source is
//! refused rather than evicting one that is being counted, so spraying many
//! addresses cannot reset another source's counter.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(3600);
const RATE_MAP_CAP: usize = 4096;

pub struct RegisterLimiter {
    max_per_window: usize,
    window: Duration,
    capacity: usize,
    entries: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RegisterLimiter {
    pub fn new(max_per_hour: u32) -> Self {
        Self::with_limits(max_per_hour, WINDOW, RATE_MAP_CAP)
    }

    fn with_limits(max_per_window: u32, window: Duration, capacity: usize) -> Self {
        RegisterLimiter {
            max_per_window: max_per_window.max(1) as usize,
            window,
            capacity: capacity.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Reserve one registration attempt for `source`. On refusal returns the
    /// whole seconds until the source may try again (at least 1).
    pub fn reserve(&self, source: &str) -> Result<(), u64> {
        self.reserve_at(source, Instant::now())
    }

    fn reserve_at(&self, source: &str, now: Instant) -> Result<(), u64> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let window = self.window;
        entries.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= window)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
        if let Some(q) = entries.get(source) {
            if q.len() >= self.max_per_window {
                let oldest = q.front().copied().unwrap_or(now);
                let wait = window.saturating_sub(now.saturating_duration_since(oldest));
                return Err(retry_secs(wait));
            }
        } else if entries.len() >= self.capacity {
            return Err(retry_secs(window));
        }
        entries
            .entry(source.to_string())
            .or_default()
            .push_back(now);
        Ok(())
    }
}

fn retry_secs(wait: Duration) -> u64 {
    wait.as_millis().div_ceil(1000).max(1) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_source_limit_then_retry_after_counts_down() {
        let r = RegisterLimiter::with_limits(2, Duration::from_secs(100), 16);
        let t0 = Instant::now();
        assert!(r.reserve_at("a", t0).is_ok());
        assert!(r.reserve_at("a", t0 + Duration::from_secs(10)).is_ok());
        // Third attempt in the window: wait until the oldest one ages out.
        assert_eq!(r.reserve_at("a", t0 + Duration::from_secs(30)), Err(70));
        // Another source is unaffected.
        assert!(r.reserve_at("b", t0 + Duration::from_secs(30)).is_ok());
        // Once the oldest attempt is a full window old, a slot is free again.
        assert!(r.reserve_at("a", t0 + Duration::from_secs(100)).is_ok());
    }

    #[test]
    fn full_map_of_live_sources_fails_closed_without_eviction() {
        let r = RegisterLimiter::with_limits(5, Duration::from_secs(100), 2);
        let t0 = Instant::now();
        assert!(r.reserve_at("a", t0).is_ok());
        assert!(r.reserve_at("b", t0).is_ok());
        // A new source is refused while both live entries are kept...
        assert_eq!(r.reserve_at("c", t0), Err(100));
        // ...so the counted sources keep their history.
        assert_eq!(r.entries.lock().unwrap().get("a").map(|q| q.len()), Some(1));
        // A known source still counts.
        assert!(r.reserve_at("a", t0).is_ok());
    }

    #[test]
    fn memory_per_source_is_bounded_by_the_limit() {
        let r = RegisterLimiter::with_limits(3, Duration::from_secs(100), 16);
        let t0 = Instant::now();
        for _ in 0..10 {
            let _ = r.reserve_at("a", t0);
        }
        assert_eq!(r.entries.lock().unwrap().get("a").map(|q| q.len()), Some(3));
    }
}
