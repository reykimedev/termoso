//! When a dropped session tries again. One schedule for every client: the
//! desktop and Labterm Web keep a copy in `apps/desktop/src/terminal/reconnect.ts`
//! (its tests pin the same numbers); Android and iOS call [`delay_ms`].
//!
//! The first tries come quickly, for a blip; after that one try a minute,
//! until the host is back or the user closes the tab or stops the retries.

/// Waits before attempt 1, 2, 3, … in seconds; the last one repeats.
const DELAYS_S: [u64; 5] = [2, 5, 15, 30, 60];

/// Milliseconds to wait before automatic attempt number `attempt` (1-based;
/// 0 counts as 1). Never ends: from the fifth attempt on it is 60 s.
pub fn delay_ms(attempt: u32) -> u64 {
    let i = (attempt.max(1) as usize - 1).min(DELAYS_S.len() - 1);
    DELAYS_S[i] * 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_fast_and_settles_at_a_minute() {
        assert_eq!(delay_ms(0), 2_000);
        assert_eq!(delay_ms(1), 2_000);
        assert_eq!(delay_ms(2), 5_000);
        assert_eq!(delay_ms(3), 15_000);
        assert_eq!(delay_ms(4), 30_000);
        assert_eq!(delay_ms(5), 60_000);
        assert_eq!(delay_ms(500), 60_000);
        assert_eq!(delay_ms(u32::MAX), 60_000);
    }
}
