//! UTC-hour bucketing, deterministic idempotency keys, and bounded outage replay buffer
//! (`SPEC.md` §§8.3 `K3`, 9, 10.2; `W14`).
//!
//! Feature: WS8c
//!
//! All timestamps and bucket boundaries are strictly UTC calendar hours computed in checked
//! integer arithmetic (zero local timezone conversions, zero floating-point math, zero random
//! keys on retry).

use core::fmt;
use std::collections::BTreeMap;

use workspace_model::domain::StreamName;
use workspace_model::quantities::is_factory_name;

use crate::metering::MeteringError;
use crate::metering::StreamMeteringTarget;
use crate::metering::client::UsageAppendRequest;
use crate::metering::metrics::StreamHostMetrics;

/// Deterministic prefix for single-segment hourly host-usage idempotency keys (`SPEC.md` §§8.3, 9;
/// `nexus_v2#138` requires a single path segment without `/`, `{`, `}`, `@`, `%`).
pub const HOST_USAGE_KEY_PREFIX: &str = "host-usage.";

/// Exact number of seconds in one UTC calendar hour.
pub const SECONDS_PER_HOUR: i64 = 3_600;

/// Exact number of seconds in one UTC calendar day.
pub const SECONDS_PER_DAY: i64 = 86_400;

/// Earliest supported UTC year (Unix epoch start `1970-01-01T00Z`).
pub const MIN_BUCKET_YEAR: u16 = 1970;

/// Latest supported UTC year (`9999-12-31T23Z`, four-digit ISO-8601 year).
pub const MAX_BUCKET_YEAR: u16 = 9999;

/// Default maximum pending `(bucket, stream)` entries buffered during transient outages *(Vorschlag)*.
pub const DEFAULT_MAX_PENDING_BUCKETS: usize = 1024;

/// Maximum configurable pending-bucket buffer capacity *(Vorschlag)*.
pub const MAX_CONFIGURABLE_PENDING_BUCKETS: usize = 65_536;

/// Strictly validated UTC calendar hour (`YYYY-MM-DDTHHZ`, never local timezone).
///
/// Represents the half-open UTC interval `[start_unix_secs(), end_unix_secs())`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcHourBucket {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
}

impl UtcHourBucket {
    /// Constructs a validated UTC calendar hour bucket, checking leap years and month lengths.
    pub fn new(year: u16, month: u8, day: u8, hour: u8) -> Result<Self, MeteringError> {
        if !(MIN_BUCKET_YEAR..=MAX_BUCKET_YEAR).contains(&year) {
            return Err(MeteringError::InvalidUtcHour {
                reason: "year must be within 1970..=9999",
            });
        }
        if !(1..=12).contains(&month) {
            return Err(MeteringError::InvalidUtcHour {
                reason: "month must be within 1..=12",
            });
        }
        let max_day = days_in_month(year, month);
        if day == 0 || day > max_day {
            return Err(MeteringError::InvalidUtcHour {
                reason: "day is out of range for the given UTC year and month",
            });
        }
        if hour >= 24 {
            return Err(MeteringError::InvalidUtcHour {
                reason: "hour must be within 0..=23",
            });
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
        })
    }

    /// UTC year (`1970..=9999`).
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// UTC month (`1..=12`).
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// UTC day of month (`1..=31`).
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// UTC hour of day (`0..=23`).
    #[must_use]
    pub const fn hour(self) -> u8 {
        self.hour
    }

    /// Parses canonical UTC hour format `<YYYY-MM-DDTHH>Z` (exact 14 ASCII bytes, UTC only).
    ///
    /// Rejects local timezone offsets, lowercase separators, non-ASCII digits, and invalid
    /// calendar dates (such as February 29 in non-leap years).
    pub fn parse_utc_hour(raw: &str) -> Result<Self, MeteringError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 14 {
            return Err(MeteringError::InvalidUtcHour {
                reason: "must have exact canonical format YYYY-MM-DDTHHZ",
            });
        }
        if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' || bytes[13] != b'Z' {
            return Err(MeteringError::InvalidUtcHour {
                reason: "must use canonical separators '-'/'T' and UTC suffix 'Z'",
            });
        }
        let year = parse_fixed_u16(&bytes[0..4])?;
        let month = parse_fixed_u8(&bytes[5..7])?;
        let day = parse_fixed_u8(&bytes[8..10])?;
        let hour = parse_fixed_u8(&bytes[11..13])?;
        Self::new(year, month, day, hour)
    }

    /// Formats the bucket as canonical `<YYYY-MM-DDTHH>Z` (e.g. `2026-11-23T14Z`).
    #[must_use]
    pub fn format_utc_hour(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}Z",
            self.year, self.month, self.day, self.hour
        )
    }

    /// Computes the deterministic single-segment K3 idempotency key
    /// `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` (`SPEC.md` §§8.3, 9; `nexus_v2#138`).
    ///
    /// Callers passing untrusted or unvalidated `factory` strings MUST use
    /// [`Self::try_idempotency_key`]; both `factory` (RFC 1123 DNS label, 1..=30 chars) and
    /// `stream` (RFC 1035 DNS label, 1..=35 chars) forbid `.`, ensuring unambiguous parsing.
    #[must_use]
    pub fn idempotency_key(self, factory: &str, stream: &StreamName) -> String {
        format!(
            "{}{factory}.{}.{}",
            HOST_USAGE_KEY_PREFIX,
            stream.as_str(),
            self.format_utc_hour()
        )
    }

    /// Validated variant of [`Self::idempotency_key`] that explicitly refuses any `factory` or
    /// `stream` containing `.` or violating DNS-label rules so `host-usage.<factory>.<stream>.<hour>Z`
    /// can never collide or parse ambiguously across Factories and Streams.
    pub fn try_idempotency_key(
        self,
        factory: &str,
        stream: &StreamName,
    ) -> Result<String, MeteringError> {
        if factory.contains('.') || !is_factory_name(factory) {
            return Err(MeteringError::InvalidIdempotencyKey {
                reason: "factory must be a valid DNS label without `.`",
            });
        }
        if stream.as_str().contains('.') || StreamName::parse(stream.as_str()).is_err() {
            return Err(MeteringError::InvalidIdempotencyKey {
                reason: "stream must be a valid RFC 1035 DNS label without `.`",
            });
        }
        Ok(self.idempotency_key(factory, stream))
    }

    /// Converts a non-negative Unix epoch timestamp (UTC seconds) into the containing UTC hour.
    pub fn from_unix_secs(unix_secs: i64) -> Result<Self, MeteringError> {
        if unix_secs < 0 {
            return Err(MeteringError::InvalidUtcHour {
                reason: "timestamp precedes Unix epoch 1970-01-01T00Z",
            });
        }
        let total_hours = unix_secs / SECONDS_PER_HOUR;
        let days = total_hours / 24;
        let hour = u8::try_from(total_hours % 24).map_err(|_| MeteringError::InvalidUtcHour {
            reason: "hour conversion overflow",
        })?;
        let (year, month, day) = civil_from_days(days)?;
        Self::new(year, month, day, hour)
    }

    /// Inclusive UTC start timestamp of this hour in Unix epoch seconds (`YYYY-MM-DDTHH:00:00Z`).
    #[must_use]
    pub fn start_unix_secs(self) -> i64 {
        let days = days_from_civil(self.year, self.month, self.day);
        days * SECONDS_PER_DAY + i64::from(self.hour) * SECONDS_PER_HOUR
    }

    /// Exclusive UTC end timestamp of this hour in Unix epoch seconds (`start + 3600`).
    #[must_use]
    pub fn end_unix_secs(self) -> i64 {
        self.start_unix_secs() + SECONDS_PER_HOUR
    }

    /// Returns the immediately preceding UTC calendar hour.
    pub fn prev_hour(self) -> Result<Self, MeteringError> {
        let prev_start = self.start_unix_secs().checked_sub(SECONDS_PER_HOUR).ok_or(
            MeteringError::InvalidUtcHour {
                reason: "cannot step before 1970-01-01T00Z",
            },
        )?;
        Self::from_unix_secs(prev_start)
    }

    /// Returns the immediately following UTC calendar hour.
    pub fn next_hour(self) -> Result<Self, MeteringError> {
        let next_start = self.start_unix_secs().checked_add(SECONDS_PER_HOUR).ok_or(
            MeteringError::InvalidUtcHour {
                reason: "cannot step past 9999-12-31T23Z",
            },
        )?;
        Self::from_unix_secs(next_start)
    }

    /// Returns the most recently **completed** UTC hour as of `now_unix_secs`.
    ///
    /// For example, at `2026-11-23T15:00:00Z` or `2026-11-23T15:42:10Z`, returns `2026-11-23T14Z`
    /// covering `[14:00:00Z, 15:00:00Z)`. Never returns the currently in-progress hour.
    pub fn completed_hour_at(now_unix_secs: i64) -> Result<Self, MeteringError> {
        let current = Self::from_unix_secs(now_unix_secs)?;
        current.prev_hour()
    }

    /// Returns the most recently **settled** completed UTC hour as of `now_unix_secs`, waiting
    /// `settle_delay_secs` past the hour boundary so telemetry scrape / remote-write ingestion has
    /// finalized before freezing the idempotent hour record (`SPEC.md` §9).
    pub fn completed_hour_at_with_settle(
        now_unix_secs: i64,
        settle_delay_secs: u64,
    ) -> Result<Self, MeteringError> {
        let delay =
            i64::try_from(settle_delay_secs).map_err(|_| MeteringError::InvalidUtcHour {
                reason: "settle delay overflow",
            })?;
        let effective_now =
            now_unix_secs
                .checked_sub(delay)
                .ok_or(MeteringError::InvalidUtcHour {
                    reason: "timestamp minus settle delay precedes Unix epoch",
                })?;
        Self::completed_hour_at(effective_now)
    }

    /// Returns up to `window_hours` completed UTC hours ending at `completed_hour_at(now_unix_secs)`,
    /// ordered strictly oldest-to-newest (`SPEC.md` §9 startup backfill).
    pub fn backfill_buckets(
        now_unix_secs: i64,
        window_hours: u32,
    ) -> Result<Vec<Self>, MeteringError> {
        Self::backfill_buckets_with_settle(now_unix_secs, 0, window_hours)
    }

    /// Returns up to `window_hours` settled completed UTC hours ending at
    /// `completed_hour_at_with_settle(now_unix_secs, settle_delay_secs)`, ordered oldest-to-newest.
    pub fn backfill_buckets_with_settle(
        now_unix_secs: i64,
        settle_delay_secs: u64,
        window_hours: u32,
    ) -> Result<Vec<Self>, MeteringError> {
        if window_hours == 0 {
            return Ok(Vec::new());
        }
        let latest = Self::completed_hour_at_with_settle(now_unix_secs, settle_delay_secs)?;
        let count = usize::try_from(window_hours).unwrap_or(usize::MAX);
        let mut buckets = Vec::with_capacity(count.min(256));
        let mut cursor = latest;
        for step in 0..window_hours {
            buckets.push(cursor);
            if step + 1 < window_hours {
                match cursor.prev_hour() {
                    Ok(prev) => cursor = prev,
                    Err(_) => break,
                }
            }
        }
        buckets.reverse();
        Ok(buckets)
    }
}

impl fmt::Display for UtcHourBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}Z",
            self.year, self.month, self.day, self.hour
        )
    }
}

/// Parses and validates a deterministic single-segment host-usage idempotency key
/// (`host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`, free of `/`, `{`, `}`, `@`, `%` per
/// `nexus_v2#138` segment rules).
pub fn parse_idempotency_key(
    key: &str,
) -> Result<(String, StreamName, UtcHourBucket), MeteringError> {
    if key.contains(['/', '{', '}', '@', '%']) {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "must be a single kernel segment free of '/', '{', '}', '@', and '%'",
        });
    }
    let Some(rest) = key.strip_prefix(HOST_USAGE_KEY_PREFIX) else {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "must start with `host-usage.`",
        });
    };
    let Some((raw_factory, after_factory)) = rest.split_once('.') else {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "must have format `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`",
        });
    };
    let Some((raw_stream, raw_hour)) = after_factory.split_once('.') else {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "must have format `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z`",
        });
    };
    if raw_hour.contains('.') {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "must not contain extra segments after `<YYYY-MM-DDTHH>Z`",
        });
    }
    if raw_factory.contains('.') || !is_factory_name(raw_factory) {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "factory segment is not a valid Factory DNS label (`.` forbidden)",
        });
    }
    if raw_stream.contains('.') {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "stream segment must not contain `.`",
        });
    }
    let stream =
        StreamName::parse(raw_stream).map_err(|_| MeteringError::InvalidIdempotencyKey {
            reason: "stream segment is not a valid Stream name",
        })?;
    let bucket = UtcHourBucket::parse_utc_hour(raw_hour).map_err(|_| {
        MeteringError::InvalidIdempotencyKey {
            reason: "hour segment must have canonical UTC format `<YYYY-MM-DDTHH>Z`",
        }
    })?;
    if key != bucket.idempotency_key(raw_factory, &stream) {
        return Err(MeteringError::InvalidIdempotencyKey {
            reason: "idempotency key is not in canonical form",
        });
    }
    Ok((raw_factory.to_owned(), stream, bucket))
}

/// Deterministic composite key ordering buffered buckets chronologically by `(bucket, stream)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingBucketKey {
    pub bucket: UtcHourBucket,
    pub stream: StreamName,
}

impl PendingBucketKey {
    /// Creates a new composite key for `(bucket, stream)`.
    #[must_use]
    pub const fn new(bucket: UtcHourBucket, stream: StreamName) -> Self {
        Self { bucket, stream }
    }

    /// Returns the deterministic K3 idempotency key for this Factory, bucket, and Stream.
    #[must_use]
    pub fn idempotency_key(&self, factory: &str) -> String {
        self.bucket.idempotency_key(factory, &self.stream)
    }
}

/// Staged state of a buffered hourly metering item surviving transient outages (`SPEC.md` §10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingPayload {
    /// Telemetry / Kubernetes metrics have not yet been collected for this UTC hour.
    AwaitingMetrics { target: StreamMeteringTarget },
    /// Raw host metrics were captured for this UTC hour; awaiting K3 `stream-tasks` verification
    /// before excluding verified application-Task pods and building the final request.
    AwaitingStreamTasks {
        target: StreamMeteringTarget,
        metrics: StreamHostMetrics,
    },
    /// Deterministic `UsageAppendRequest` is finalized and ready to send/replay verbatim with its
    /// exact original `idempotency_key`.
    Ready(UsageAppendRequest),
}

impl PendingPayload {
    /// Monotonic progress stage (prevents downgrading a finalized `Ready` payload back to raw
    /// collection state across retries).
    #[must_use]
    const fn stage(&self) -> u8 {
        match self {
            Self::AwaitingMetrics { .. } => 0,
            Self::AwaitingStreamTasks { .. } => 1,
            Self::Ready(_) => 2,
        }
    }
}

/// Buffered entry tracking replay attempts and deterministic key preservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEntry {
    pub idempotency_key: String,
    pub payload: PendingPayload,
    pub attempts: u32,
}

/// Outcome of inserting or updating an item in [`PendingBucketBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferInsertOutcome {
    /// `true` when the key was newly added (rather than updating an existing buffered bucket).
    pub inserted_new: bool,
    /// Set when the buffer was at capacity and had to evict/drop an older bucket to stay bounded.
    pub evicted: Option<PendingBucketKey>,
}

/// Bounded in-memory replay buffer ordered deterministically by `(UtcHourBucket, StreamName)`.
///
/// Preserves exact original idempotency keys and captured payloads across transient kernel or
/// telemetry outages (`SPEC.md` §10.2), bounding memory strictly to `max_entries` without panicking.
#[derive(Debug, Clone)]
pub struct PendingBucketBuffer {
    max_entries: usize,
    entries: BTreeMap<PendingBucketKey, PendingEntry>,
    evicted_total: u64,
}

impl PendingBucketBuffer {
    /// Creates a bounded replay buffer holding at most `max_entries` `(bucket, stream)` items.
    pub fn new(max_entries: usize) -> Result<Self, MeteringError> {
        if max_entries == 0 || max_entries > MAX_CONFIGURABLE_PENDING_BUCKETS {
            return Err(MeteringError::InvalidConfig {
                field: "maxPendingBuckets",
                reason: "must be between 1 and 65536",
            });
        }
        Ok(Self {
            max_entries,
            entries: BTreeMap::new(),
            evicted_total: 0,
        })
    }

    /// Configured capacity cap.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Current number of pending `(bucket, stream)` items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero items are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Cumulative count of buckets dropped/evicted because capacity was exceeded.
    #[must_use]
    pub const fn evicted_total(&self) -> u64 {
        self.evicted_total
    }

    /// Borrows an existing buffered entry by key.
    #[must_use]
    pub fn get(&self, key: &PendingBucketKey) -> Option<&PendingEntry> {
        self.entries.get(key)
    }

    /// Returns all buffered keys in deterministic chronological `(bucket, stream)` order.
    #[must_use]
    pub fn keys_in_order(&self) -> Vec<PendingBucketKey> {
        self.entries.keys().cloned().collect()
    }

    /// Inserts or advances a pending bucket while strictly preserving its deterministic
    /// `idempotency_key` and never downgrading an already-finalized `Ready` payload.
    ///
    /// When the buffer is at capacity and a newer bucket arrives, the oldest buffered bucket is
    /// evicted deterministically and returned in [`BufferInsertOutcome::evicted`]. If an incoming
    /// bucket is older than every entry in a full buffer, the incoming bucket is dropped instead
    /// of evicting fresher measurements.
    pub fn upsert(
        &mut self,
        factory: &str,
        key: PendingBucketKey,
        payload: PendingPayload,
    ) -> BufferInsertOutcome {
        let idempotency_key = key.idempotency_key(factory);

        if let Some(existing) = self.entries.get_mut(&key) {
            if payload.stage() > existing.payload.stage() {
                existing.payload = payload;
            }
            return BufferInsertOutcome {
                inserted_new: false,
                evicted: None,
            };
        }

        let mut evicted = None;
        if self.entries.len() >= self.max_entries {
            let incoming_is_older_than_oldest = self
                .entries
                .first_key_value()
                .is_some_and(|(oldest, _)| key < *oldest);
            if incoming_is_older_than_oldest {
                self.evicted_total = self.evicted_total.saturating_add(1);
                return BufferInsertOutcome {
                    inserted_new: false,
                    evicted: Some(key),
                };
            }
            if let Some((oldest_key, _)) = self.entries.pop_first() {
                self.evicted_total = self.evicted_total.saturating_add(1);
                evicted = Some(oldest_key);
            }
        }

        self.entries.insert(
            key,
            PendingEntry {
                idempotency_key,
                payload,
                attempts: 0,
            },
        );
        BufferInsertOutcome {
            inserted_new: true,
            evicted,
        }
    }

    /// Updates a buffered entry after a transient replay failure, advancing its payload stage
    /// (if progressed) and incrementing its attempt counter without altering its idempotency key.
    pub fn record_deferred_attempt(
        &mut self,
        key: &PendingBucketKey,
        updated_payload: Option<PendingPayload>,
    ) {
        if let Some(entry) = self.entries.get_mut(key) {
            if let Some(payload) = updated_payload
                && payload.stage() >= entry.payload.stage()
            {
                entry.payload = payload;
            }
            entry.attempts = entry.attempts.saturating_add(1);
        }
    }

    /// Removes a converged or permanently rejected bucket from the buffer.
    pub fn remove(&mut self, key: &PendingBucketKey) -> Option<PendingEntry> {
        self.entries.remove(key)
    }
}

/// Returns `true` if `year` is a Gregorian leap year.
#[must_use]
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Returns the number of calendar days in `(year, month)` (`month` in `1..=12`).
#[must_use]
const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_fixed_u16(bytes: &[u8]) -> Result<u16, MeteringError> {
    let mut acc: u16 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(MeteringError::InvalidUtcHour {
                reason: "expected ASCII digits in UTC hour year",
            });
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u16::from(b - b'0')))
            .ok_or(MeteringError::InvalidUtcHour {
                reason: "year integer overflow",
            })?;
    }
    Ok(acc)
}

fn parse_fixed_u8(bytes: &[u8]) -> Result<u8, MeteringError> {
    let mut acc: u8 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(MeteringError::InvalidUtcHour {
                reason: "expected ASCII digits in UTC hour field",
            });
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(b - b'0'))
            .ok_or(MeteringError::InvalidUtcHour {
                reason: "date/hour component integer overflow",
            })?;
    }
    Ok(acc)
}

/// Converts days since `1970-01-01` (`>= 0`) into `(year, month, day)` in the Gregorian calendar
/// (Howard Hinnant's civil-from-days integer algorithm).
fn civil_from_days(days_since_epoch: i64) -> Result<(u16, u8, u8), MeteringError> {
    let z = days_since_epoch
        .checked_add(719_468)
        .ok_or(MeteringError::InvalidUtcHour {
            reason: "timestamp overflow",
        })?;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).map_err(|_| MeteringError::InvalidUtcHour {
        reason: "calendar conversion overflow",
    })?;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let yoe_i64 = i64::try_from(yoe).map_err(|_| MeteringError::InvalidUtcHour {
        reason: "calendar conversion overflow",
    })?;
    let y = yoe_i64
        .checked_add(era.checked_mul(400).ok_or(MeteringError::InvalidUtcHour {
            reason: "calendar year overflow",
        })?)
        .ok_or(MeteringError::InvalidUtcHour {
            reason: "calendar year overflow",
        })?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year_i64 = if m <= 2 { y + 1 } else { y };
    let year = u16::try_from(year_i64).map_err(|_| MeteringError::InvalidUtcHour {
        reason: "year out of supported 1970..=9999 range",
    })?;
    let month = u8::try_from(m).map_err(|_| MeteringError::InvalidUtcHour {
        reason: "month conversion overflow",
    })?;
    let day = u8::try_from(d).map_err(|_| MeteringError::InvalidUtcHour {
        reason: "day conversion overflow",
    })?;
    Ok((year, month, day))
}

/// Converts a validated Gregorian `(year, month, day)` (`year >= 1970`) to days since `1970-01-01`.
fn days_from_civil(year: u16, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use workspace_model::domain::{Lifecycle, PoolKind};

    fn sample_target(name: &str) -> StreamMeteringTarget {
        let stream = StreamName::parse(name).unwrap();
        StreamMeteringTarget {
            namespace: stream.namespace(),
            stream,
            lifecycle: Lifecycle::Active,
            pool: PoolKind::Shared,
            uses_kernel: true,
        }
    }

    #[test]
    fn utc_hour_bucket_formats_parses_and_validates_leap_years() {
        let b = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
        let stream = StreamName::parse("kern").unwrap();
        assert_eq!(b.format_utc_hour(), "2026-11-23T14Z");
        assert_eq!(
            b.idempotency_key("fac-a", &stream),
            "host-usage.fac-a.kern.2026-11-23T14Z"
        );
        assert_eq!(UtcHourBucket::parse_utc_hour("2026-11-23T14Z").unwrap(), b);

        // Leap year 2024 Feb 29 allowed; non-leap 2026 Feb 29 and 2100 Feb 29 rejected.
        let leap = UtcHourBucket::parse_utc_hour("2024-02-29T23Z").unwrap();
        assert_eq!(
            leap.next_hour().unwrap(),
            UtcHourBucket::new(2024, 3, 1, 0).unwrap()
        );
        assert!(UtcHourBucket::parse_utc_hour("2026-02-29T00Z").is_err());
        assert!(UtcHourBucket::parse_utc_hour("2100-02-29T00Z").is_err());
        assert!(UtcHourBucket::parse_utc_hour("2000-02-29T12Z").is_ok());

        // Local timezone offsets and malformed strings rejected.
        assert!(UtcHourBucket::parse_utc_hour("2026-11-23T14+01:00").is_err());
        assert!(UtcHourBucket::parse_utc_hour("2026-11-23T14:00Z").is_err());
        assert!(UtcHourBucket::parse_utc_hour("2026-11-23t14z").is_err());
        assert!(UtcHourBucket::parse_utc_hour("2026-11-23T24Z").is_err());
        assert!(UtcHourBucket::parse_utc_hour("1969-12-31T23Z").is_err());
    }

    #[test]
    fn unix_epoch_conversion_round_trips_and_matches_jiff_timestamps() {
        let samples = [
            "1970-01-01T00:00:00Z",
            "1999-12-31T23:00:00Z",
            "2000-02-29T00:00:00Z",
            "2000-03-01T00:00:00Z",
            "2024-02-28T23:00:00Z",
            "2024-02-29T23:00:00Z",
            "2026-11-23T14:00:00Z",
            "2038-01-19T03:00:00Z",
            "2100-02-28T23:00:00Z",
            "2100-03-01T00:00:00Z",
        ];
        for iso in samples {
            let ts: k8s_openapi::jiff::Timestamp = iso.parse().unwrap();
            let secs = ts.as_second();
            let bucket = UtcHourBucket::from_unix_secs(secs).unwrap();
            assert_eq!(bucket.start_unix_secs(), secs);
            assert_eq!(bucket.end_unix_secs(), secs + 3600);
            let expected_short = format!("{}Z", &iso[0..13]);
            assert_eq!(bucket.format_utc_hour(), expected_short);
        }
    }

    #[test]
    fn backfill_buckets_are_ordered_oldest_to_newest_and_exclude_in_progress_hour() {
        let ts: k8s_openapi::jiff::Timestamp = "2026-11-23T02:15:30Z".parse().unwrap();
        let buckets = UtcHourBucket::backfill_buckets(ts.as_second(), 4).unwrap();
        let formatted: Vec<String> = buckets.iter().map(|b| b.format_utc_hour()).collect();
        assert_eq!(
            formatted,
            vec![
                "2026-11-22T22Z",
                "2026-11-22T23Z",
                "2026-11-23T00Z",
                "2026-11-23T01Z",
            ]
        );
    }

    #[test]
    fn pending_buffer_preserves_order_bounds_memory_and_never_downgrades_ready() {
        let mut buf = PendingBucketBuffer::new(2).unwrap();
        let b1 = UtcHourBucket::new(2026, 11, 23, 12).unwrap();
        let b2 = UtcHourBucket::new(2026, 11, 23, 13).unwrap();
        let b3 = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
        let s = StreamName::parse("alpha").unwrap();

        let o1 = buf.upsert(
            "fac-a",
            PendingBucketKey::new(b2, s.clone()),
            PendingPayload::AwaitingMetrics {
                target: sample_target("alpha"),
            },
        );
        assert!(o1.inserted_new);
        assert!(o1.evicted.is_none());

        let o2 = buf.upsert(
            "fac-a",
            PendingBucketKey::new(b3, s.clone()),
            PendingPayload::AwaitingMetrics {
                target: sample_target("alpha"),
            },
        );
        assert!(o2.inserted_new);
        assert!(o2.evicted.is_none());

        // Inserting an older bucket into a full buffer drops the incoming older bucket.
        let o_old = buf.upsert(
            "fac-a",
            PendingBucketKey::new(b1, s.clone()),
            PendingPayload::AwaitingMetrics {
                target: sample_target("alpha"),
            },
        );
        assert!(!o_old.inserted_new);
        assert_eq!(o_old.evicted, Some(PendingBucketKey::new(b1, s.clone())));
        assert_eq!(buf.len(), 2);
        assert_eq!(buf.evicted_total(), 1);

        // Inserting a newer bucket evicts the oldest buffered entry (b2).
        let b4 = UtcHourBucket::new(2026, 11, 23, 15).unwrap();
        let o_new = buf.upsert(
            "fac-a",
            PendingBucketKey::new(b4, s.clone()),
            PendingPayload::AwaitingMetrics {
                target: sample_target("alpha"),
            },
        );
        assert!(o_new.inserted_new);
        assert_eq!(o_new.evicted, Some(PendingBucketKey::new(b2, s.clone())));
        assert_eq!(buf.keys_in_order().len(), 2);
        assert_eq!(buf.keys_in_order()[0].bucket, b3);
        assert_eq!(buf.keys_in_order()[1].bucket, b4);
    }

    #[test]
    fn parse_idempotency_key_rejects_random_uuids_slashes_and_extra_segments() {
        let (factory, stream, bucket) =
            parse_idempotency_key("host-usage.fac-a.kern.2026-11-23T14Z").unwrap();
        assert_eq!(factory, "fac-a");
        assert_eq!(stream.as_str(), "kern");
        assert_eq!(bucket.format_utc_hour(), "2026-11-23T14Z");

        // Legacy slash-separated keys are rejected because nexus_v2 requires a single segment.
        assert!(parse_idempotency_key("host-usage/fac-a/kern/2026-11-23T14Z").is_err());
        assert!(parse_idempotency_key("host-usage.kern.2026-11-23T14Z").is_err());
        assert!(
            parse_idempotency_key("host-usage.fac-a.kern.550e8400-e29b-41d4-a716-446655440000")
                .is_err()
        );
        assert!(parse_idempotency_key("host-usage.fac-a.kern.2026-11-23T14Z.extra").is_err());
        assert!(parse_idempotency_key("other.fac-a.kern.2026-11-23T14Z").is_err());
        assert!(parse_idempotency_key("host-usage.INVALID.kern.2026-11-23T14Z").is_err());
        assert!(parse_idempotency_key("host-usage.fac-a.INVALID.2026-11-23T14Z").is_err());

        // Dotted factory or stream names cannot construct or parse an ambiguous key
        // (e.g. `("a.b", "c")` vs `("a", "b.c")` both yielding `host-usage.a.b.c.<hour>Z`).
        assert!(parse_idempotency_key("host-usage.a.b.c.2026-11-23T14Z").is_err());
        assert!(parse_idempotency_key("host-usage.fac.a.kern.2026-11-23T14Z").is_err());
        let stream_c = StreamName::parse("c").unwrap();
        assert!(bucket.try_idempotency_key("a.b", &stream_c).is_err());
        assert!(bucket.try_idempotency_key("fac.a", &stream_c).is_err());
        assert_eq!(
            bucket.try_idempotency_key("fac-a", &stream_c).unwrap(),
            "host-usage.fac-a.c.2026-11-23T14Z"
        );
    }
}
