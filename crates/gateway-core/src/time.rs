//! Pure Unix timestamp value type ([`UnixSecs`]) with overflow-safe arithmetic,
//! expiry clamping, canonical decimal parsing, and RFC 3339 UTC formatting.
//!
//! `gateway-core` never reads wall-clock or monotonic clocks (`std::time::SystemTime`
//! and `std::time::Instant` are forbidden via `clippy.toml`); callers pass `UnixSecs`
//! explicitly.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Upper bound for token/grant expiry intervals: 10 years (`315_360_000` seconds).
pub const MAX_EXPIRY_SECS: u64 = 10 * 365 * 86_400;

/// Error returned when parsing a canonical decimal [`UnixSecs`] string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnixSecsError {
    #[error("invalid canonical decimal timestamp (expected '0' or [1-9][0-9]*)")]
    InvalidFormat,
    #[error("timestamp overflows u64")]
    Overflow,
}

/// Clamps an expiry duration to `[0, MAX_EXPIRY_SECS]`.
#[must_use]
pub const fn clamp_expiry_secs(raw: u64) -> u64 {
    if raw > MAX_EXPIRY_SECS {
        MAX_EXPIRY_SECS
    } else {
        raw
    }
}

/// Clamps a token lifetime duration to `[1, MAX_EXPIRY_SECS]`.
#[must_use]
pub const fn clamp_token_lifetime_secs(raw: u64) -> u64 {
    if raw < 1 {
        1
    } else if raw > MAX_EXPIRY_SECS {
        MAX_EXPIRY_SECS
    } else {
        raw
    }
}

/// Seconds elapsed since `1970-01-01T00:00:00Z` (pure value type, no clock access).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UnixSecs(pub u64);

impl UnixSecs {
    /// The Unix epoch (`1970-01-01T00:00:00Z`).
    pub const EPOCH: Self = Self(0);

    /// Wraps a raw `u64` Unix timestamp.
    #[must_use]
    pub const fn new(secs: u64) -> Self {
        Self(secs)
    }

    /// Returns the raw `u64` seconds value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Checked addition of `delta_secs`, returning `None` on `u64` overflow.
    #[must_use]
    pub const fn checked_add(self, delta_secs: u64) -> Option<Self> {
        match self.0.checked_add(delta_secs) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Saturating addition of `delta_secs`.
    #[must_use]
    pub const fn saturating_add(self, delta_secs: u64) -> Self {
        Self(self.0.saturating_add(delta_secs))
    }

    /// Checked subtraction of `delta_secs`, returning `None` on underflow.
    #[must_use]
    pub const fn checked_sub(self, delta_secs: u64) -> Option<Self> {
        match self.0.checked_sub(delta_secs) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Saturating subtraction of `delta_secs`.
    #[must_use]
    pub const fn saturating_sub(self, delta_secs: u64) -> Self {
        Self(self.0.saturating_sub(delta_secs))
    }

    /// Saturating difference `self - earlier` in seconds (`0` if `earlier > self`).
    #[must_use]
    pub const fn elapsed_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Adds `ttl_secs` clamped to [`MAX_EXPIRY_SECS`] using saturating arithmetic.
    #[must_use]
    pub const fn add_clamped_expiry(self, ttl_secs: u64) -> Self {
        Self(self.0.saturating_add(clamp_expiry_secs(ttl_secs)))
    }

    /// Parses a strictly canonical base-10 unsigned integer (`"0"` or `[1-9][0-9]*`).
    ///
    /// Rejects leading `+`, leading zeros (`"00"`, `"01"`), whitespace, underscores,
    /// signs, and values exceeding `u64::MAX`.
    pub fn parse_decimal(raw: &str) -> Result<Self, UnixSecsError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err(UnixSecsError::InvalidFormat);
        }
        if bytes.len() > 1 && bytes[0] == b'0' {
            return Err(UnixSecsError::InvalidFormat);
        }
        if !bytes.iter().all(u8::is_ascii_digit) {
            return Err(UnixSecsError::InvalidFormat);
        }
        let val = raw.parse::<u64>().map_err(|_| UnixSecsError::Overflow)?;
        Ok(Self(val))
    }

    /// Formats this timestamp as an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`)
    /// using Howard Hinnant's `civil_from_days` algorithm (overflow-safe for all `u64`).
    #[must_use]
    pub fn format_rfc3339(self) -> String {
        let secs = self.0;
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hour = rem / 3_600;
        let minute = (rem % 3_600) / 60;
        let second = rem % 60;

        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(month <= 2);

        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }
}

impl fmt::Display for UnixSecs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for UnixSecs {
    type Err = UnixSecsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_decimal(s)
    }
}

impl From<u64> for UnixSecs {
    fn from(secs: u64) -> Self {
        Self(secs)
    }
}

impl From<UnixSecs> for u64 {
    fn from(value: UnixSecs) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_and_clamping_are_overflow_safe() {
        let t = UnixSecs(1_700_000_000);
        assert_eq!(t.checked_add(60), Some(UnixSecs(1_700_000_060)));
        assert_eq!(UnixSecs(u64::MAX).checked_add(1), None);
        assert_eq!(UnixSecs(u64::MAX).saturating_add(10), UnixSecs(u64::MAX));

        assert_eq!(t.checked_sub(1_700_000_000), Some(UnixSecs::EPOCH));
        assert_eq!(UnixSecs(5).checked_sub(6), None);
        assert_eq!(UnixSecs(5).saturating_sub(10), UnixSecs::EPOCH);
        assert_eq!(UnixSecs(100).elapsed_since(UnixSecs(40)), 60);
        assert_eq!(UnixSecs(40).elapsed_since(UnixSecs(100)), 0);

        assert_eq!(clamp_expiry_secs(0), 0);
        assert_eq!(clamp_expiry_secs(3600), 3600);
        assert_eq!(clamp_expiry_secs(u64::MAX), MAX_EXPIRY_SECS);
        assert_eq!(clamp_token_lifetime_secs(0), 1);
        assert_eq!(clamp_token_lifetime_secs(u64::MAX), MAX_EXPIRY_SECS);
        assert_eq!(
            t.add_clamped_expiry(u64::MAX),
            UnixSecs(1_700_000_000 + MAX_EXPIRY_SECS)
        );
        assert_eq!(
            UnixSecs(u64::MAX).add_clamped_expiry(u64::MAX),
            UnixSecs(u64::MAX)
        );
    }

    #[test]
    fn canonical_decimal_parse_is_bijective_and_rejects_non_canonical() {
        for v in [0u64, 1, 42, 1_709_164_800, u64::MAX] {
            let t = UnixSecs(v);
            let s = t.to_string();
            assert_eq!(UnixSecs::parse_decimal(&s), Ok(t));
            assert_eq!(s.parse::<UnixSecs>(), Ok(t));
        }

        for bad in [
            "", "+0", "+1", "-1", "00", "01", "0123", " 1", "1 ", "1_000", "abc",
        ] {
            assert_eq!(
                UnixSecs::parse_decimal(bad),
                Err(UnixSecsError::InvalidFormat),
                "should reject {bad:?}"
            );
        }
        assert_eq!(
            UnixSecs::parse_decimal("18446744073709551616"),
            Err(UnixSecsError::Overflow)
        );
    }

    #[test]
    fn formats_known_rfc3339_timestamps_without_overflow() {
        assert_eq!(UnixSecs(0).format_rfc3339(), "1970-01-01T00:00:00Z");
        assert_eq!(
            UnixSecs(951_782_400).format_rfc3339(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            UnixSecs(1_709_164_800).format_rfc3339(),
            "2024-02-29T00:00:00Z"
        );
        assert_eq!(
            UnixSecs(2_147_483_647).format_rfc3339(),
            "2038-01-19T03:14:07Z"
        );
        assert_eq!(
            UnixSecs(4_107_542_400).format_rfc3339(),
            "2100-03-01T00:00:00Z"
        );

        // Overflow safety on u64::MAX
        let max_s = UnixSecs(u64::MAX).format_rfc3339();
        assert!(max_s.ends_with('Z'));
    }
}
