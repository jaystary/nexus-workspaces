//! Typed models, validators, and pure evaluation for monthly epic budgets (`SPEC.md` §§4.1–4.3, 4.6, 9.5 B10, 9.8; `#137`).
//!
//! Feature: WS-COST-6
//!
//! Pure domain logic with zero Kubernetes, network, or cloud-credential dependencies:
//! - Strict Draft 2020-12-equivalent validation for root `budgets.yaml` (`workspaces/v1`),
//!   treating `allocationKey` strictly as an opaque trimmed printable ASCII string (`W6`, `W7`).
//! - Strict parser/validator for the installation base's MTD spend ConfigMap payload
//!   (`workspace-epic-spend/v1`, key `mtd.json`).
//! - Exact `u128` threshold evaluation (handling epic caps, optional shared `allocationKey`
//!   ceilings, and automatic UTC calendar-month reset) and intra-month gateway token-cap
//!   projection.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::WORKSPACE_SCHEMA_VERSION;
use crate::declarations::{TreeSide, ValidationFinding};
use crate::enterprise::{contains_spiffe_scheme_ci, is_valid_calendar_date};
use crate::quantities::{MAX_BOARD_ITEM, is_board_repo};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};

/// Repository-relative path of the root monthly epic budgets declaration (`SPEC.md` §§4.1, 9.8).
pub const BUDGETS_REPO_PATH: &str = "budgets.yaml";

/// Default warning percentage threshold (`SPEC.md` §9.8, Q5).
pub const DEFAULT_WARN_PERCENT: u8 = 80;

/// Default suspension percentage threshold (`SPEC.md` §9.8, Q5).
pub const DEFAULT_SUSPEND_PERCENT: u8 = 100;

/// Default namespace of the installation base's MTD spend ConfigMap (`SPEC.md` §9.5 B10).
pub const DEFAULT_SPEND_CONFIGMAP_NAMESPACE: &str = "kosten";

/// Default name of the installation base's MTD spend ConfigMap (`SPEC.md` §9.5 B10).
pub const DEFAULT_SPEND_CONFIGMAP_NAME: &str = "workspace-epic-spend";

/// Data key inside the MTD spend ConfigMap (`SPEC.md` §9.5 B10).
pub const SPEND_CONFIGMAP_KEY: &str = "mtd.json";

/// Default maximum age in seconds for `mtd.json` (`checkedAt`/`asOf`) before the budget reconciler
/// treats spend data as stale and refuses to lift existing suspensions (48 h *(Vorschlag)*).
pub const DEFAULT_SPEND_MAX_AGE_SECS: u64 = 48 * 3600;

/// Small forward clock-skew tolerance in seconds when checking `mtd.json` freshness (5 min *(Vorschlag)*).
pub const SPEND_FUTURE_SKEW_SECS: i64 = 300;

/// Schema identifier required inside `mtd.json` (`SPEC.md` §9.5 B10).
pub const EPIC_SPEND_SCHEMA_VERSION: &str = "workspace-epic-spend/v1";

/// Maximum safe integer for `monthlyBudgetCents` (`2^53 - 1`, `budgets.schema.json`).
pub const MAX_MONTHLY_BUDGET_CENTS: u64 = 9_007_199_254_740_991;

/// Nano-currency units per cent (`1 USD/EUR = 100 cents = 10^9 nano-units => 1 cent = 10^7 nano`).
pub const NANO_UNITS_PER_CENT: u128 = 10_000_000;

/// Single writer of root `budgets.yaml` (`SPEC.md` §9.8, `W6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BudgetSingleWriter {
    Enterprise,
    Declarations,
}

impl BudgetSingleWriter {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enterprise => "enterprise",
            Self::Declarations => "declarations",
        }
    }
}

/// ISO 4217 currency code admitted by `budgets.yaml` and `workspace-epic-spend/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudgetCurrency {
    #[serde(rename = "USD")]
    Usd,
    #[serde(rename = "EUR")]
    Eur,
}

impl BudgetCurrency {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usd => "USD",
            Self::Eur => "EUR",
        }
    }

    /// Formats a non-negative cent amount deterministically as `<CODE> <whole>.<cents>`.
    #[must_use]
    pub fn format_cents(self, cents: u64) -> String {
        let whole = cents / 100;
        let frac = cents % 100;
        format!("{} {whole}.{frac:02}", self.as_str())
    }
}

impl fmt::Display for BudgetCurrency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Warning and suspension percentage thresholds (`SPEC.md` §9.8, Q5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetThresholds {
    pub warn_percent: u8,
    pub suspend_percent: u8,
}

impl Default for BudgetThresholds {
    fn default() -> Self {
        Self {
            warn_percent: DEFAULT_WARN_PERCENT,
            suspend_percent: DEFAULT_SUSPEND_PERCENT,
        }
    }
}

/// Four-eyes raise approval metadata (`SPEC.md` §9.8, `W61`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRaiseApproval {
    pub requested_by: String,
    pub approved_by: String,
    pub approved_at: String,
    pub reason: String,
}

/// One per-epic monthly budget entry inside `budgets.epics[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpicBudgetEntry {
    pub board_item: u64,
    pub board_repo: Option<String>,
    pub allocation_key: String,
    pub monthly_budget_cents: u64,
    pub currency: Option<BudgetCurrency>,
    pub raise_approval: Option<BudgetRaiseApproval>,
}

/// One shared `allocationKey` monthly ceiling entry inside `budgets.allocations[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationBudgetEntry {
    pub allocation_key: String,
    pub monthly_budget_cents: u64,
    pub currency: Option<BudgetCurrency>,
    pub raise_approval: Option<BudgetRaiseApproval>,
}

/// Validated `budgets` block inside root `budgets.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetsSpec {
    pub single_writer: BudgetSingleWriter,
    pub month_reset: String,
    pub carry_over: bool,
    pub currency: BudgetCurrency,
    pub thresholds: BudgetThresholds,
    pub source_digest: Option<String>,
    pub epics: Vec<EpicBudgetEntry>,
    pub allocations: Vec<AllocationBudgetEntry>,
}

/// Validated root `budgets.yaml` declaration (`SPEC.md` §§4.1, 9.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetsFile {
    pub budgets: BudgetsSpec,
}

/// Returns `true` if `raw` is a valid opaque trimmed printable ASCII allocation key (1..=128).
#[must_use]
pub fn is_allocation_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if bytes[0] <= b' ' || bytes[bytes.len() - 1] <= b' ' {
        return false;
    }
    bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

/// Returns `true` if `raw` matches `$defs/opaqueAccountId` (`^[A-Za-z0-9._:/-]+$`, 1..=128).
#[must_use]
pub fn is_opaque_account_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Returns `true` if `raw` is a valid trimmed printable ASCII raise reason (5..=512).
#[must_use]
pub fn is_raise_reason(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if !(5..=512).contains(&bytes.len()) {
        return false;
    }
    if bytes[0] <= b' ' || bytes[bytes.len() - 1] <= b' ' {
        return false;
    }
    bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
}

/// Returns `true` if `raw` matches `^sha256:[0-9a-f]{64}$`.
#[must_use]
pub fn is_sha256_digest(raw: &str) -> bool {
    raw.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Returns `true` if `raw` is a valid UTC calendar month `YYYY-MM` (`01..=12`).
#[must_use]
pub fn is_valid_utc_month(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 7 || b[4] != b'-' {
        return false;
    }
    if ![0, 1, 2, 3, 5, 6].iter().all(|&i| b[i].is_ascii_digit()) {
        return false;
    }
    raw[5..7]
        .parse::<u32>()
        .is_ok_and(|m| (1..=12).contains(&m))
}

/// Returns the immediately preceding UTC calendar month (`YYYY-MM`) for a valid `YYYY-MM` string
/// (e.g. `"2026-01"` -> `Some("2025-12")`).
#[must_use]
pub fn previous_utc_month(month: &str) -> Option<String> {
    if !is_valid_utc_month(month) {
        return None;
    }
    let year: i32 = month[0..4].parse().ok()?;
    let m: u32 = month[5..7].parse().ok()?;
    if m == 1 {
        if year <= 0 {
            return None;
        }
        Some(format!("{:04}-12", year - 1))
    } else {
        Some(format!("{year:04}-{:02}", m - 1))
    }
}

/// Formats a Unix UTC epoch timestamp (seconds) as `YYYY-MM` using exact civil calendar arithmetic.
#[must_use]
pub fn utc_month_from_epoch_secs(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let (year, month, _) = civil_from_days(days);
    format!("{year:04}-{month:02}")
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`) into Unix
/// epoch seconds without external date-crate dependencies.
#[must_use]
pub fn parse_rfc3339_utc_epoch_secs(raw: &str) -> Option<i64> {
    if !raw.is_ascii() {
        return None;
    }
    let b = raw.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    if !is_valid_calendar_date(&raw[0..10]) {
        return None;
    }
    let year: i64 = raw[0..4].parse().ok()?;
    let month: u32 = raw[5..7].parse().ok()?;
    let day: u32 = raw[8..10].parse().ok()?;
    let hour: u32 = raw[11..13].parse().ok()?;
    let minute: u32 = raw[14..16].parse().ok()?;
    let second: u32 = raw[17..19].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut rest = &raw[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }
    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        let mag = oh * 3600 + om * 60;
        if rest.as_bytes()[0] == b'-' {
            -mag
        } else {
            mag
        }
    } else {
        return None;
    };
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_secs)?;
    Some(secs)
}

const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Returns `true` when `snapshot`'s freshness timestamp (`checkedAt` falling back to `asOf`)
/// parses as a valid RFC 3339 UTC timestamp within `[now_utc_secs - max_age_secs, now_utc_secs + SPEND_FUTURE_SKEW_SECS]`.
#[must_use]
pub fn is_spend_snapshot_fresh(
    snapshot: &EpicSpendSnapshot,
    now_utc_secs: i64,
    max_age_secs: u64,
) -> bool {
    let ts_raw = snapshot.checked_at.as_deref().unwrap_or(&snapshot.as_of);
    let Some(ts_secs) = parse_rfc3339_utc_epoch_secs(ts_raw) else {
        return false;
    };
    if ts_secs > now_utc_secs.saturating_add(SPEND_FUTURE_SKEW_SECS) {
        return false;
    }
    let max_age = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
    now_utc_secs.saturating_sub(ts_secs) <= max_age
}

/// Evaluates spend snapshot freshness against `now_utc_secs`, `now_utc_month`, and `max_age_secs`
/// (`SPEC.md` §9.8).
///
/// Returns `(fresh_for_month_turn, fresh_current_month)`:
/// - `fresh_for_month_turn` is `true` iff `snapshot` passes [`is_spend_snapshot_fresh`] and its
///   `month` equals `now_utc_month` or [`previous_utc_month(now_utc_month)`].
/// - `fresh_current_month` is `true` iff `snapshot` passes [`is_spend_snapshot_fresh`], its
///   `month` equals `now_utc_month`, and `through_date` is present.
#[must_use]
pub fn spend_snapshot_freshness(
    snapshot: Option<&EpicSpendSnapshot>,
    now_utc_secs: i64,
    now_utc_month: &str,
    max_age_secs: u64,
) -> (bool, bool) {
    let Some(snap) = snapshot else {
        return (false, false);
    };
    if !is_spend_snapshot_fresh(snap, now_utc_secs, max_age_secs) {
        return (false, false);
    }
    let fresh_for_month_turn = snap.month == now_utc_month
        || previous_utc_month(now_utc_month).as_deref() == Some(snap.month.as_str());
    let fresh_current_month = snap.month == now_utc_month && snap.through_date.is_some();
    (fresh_for_month_turn, fresh_current_month)
}

struct BudgetValidatorCtx<'a> {
    file_path: &'a str,
    side: TreeSide,
    spans: &'a SpanMap,
    findings: Vec<ValidationFinding>,
}

impl<'a> BudgetValidatorCtx<'a> {
    fn new(file_path: &'a str, side: TreeSide, spans: &'a SpanMap) -> Self {
        Self {
            file_path,
            side,
            spans,
            findings: Vec::new(),
        }
    }

    fn err_val(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.value_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn err_key(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.key_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn require_object<'v>(
        &mut self,
        val: &'v Value,
        pointer: &str,
    ) -> Option<&'v Map<String, Value>> {
        match val.as_object() {
            Some(map) => Some(map),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a YAML mapping", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn check_closed_keys(&mut self, obj: &Map<String, Value>, pointer: &str, allowed: &[&str]) {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                let key_ptr = join_pointer(pointer, key);
                let safe_key: String = key.escape_debug().collect();
                let rule_ref = if looks_like_forbidden_budget_schema_key(key) {
                    "W21"
                } else {
                    "schema"
                };
                self.err_key(
                    &key_ptr,
                    "schema-unknown-field",
                    rule_ref,
                    format!(
                        "unexpected property `{safe_key}` at `{}` (additionalProperties: false)",
                        display_ptr(pointer)
                    ),
                );
            }
        }
    }

    fn require_field<'v>(
        &mut self,
        obj: &'v Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<&'v Value> {
        match obj.get(key) {
            Some(v) => Some(v),
            None => {
                self.err_key(
                    parent_ptr,
                    "schema-missing-field",
                    "schema",
                    format!(
                        "missing required property `{key}` at `{}`",
                        display_ptr(parent_ptr)
                    ),
                );
                None
            }
        }
    }

    fn as_string(&mut self, val: &Value, pointer: &str) -> Option<String> {
        match val.as_str() {
            Some(s) => Some(s.to_owned()),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn as_u64_range(&mut self, val: &Value, pointer: &str, min: u64, max: u64) -> Option<u64> {
        let Some(num) = val.as_number() else {
            self.err_val(
                pointer,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be an integer", display_ptr(pointer)),
            );
            return None;
        };
        if let Some(u) = num.as_u64() {
            if u < min || u > max {
                self.err_val(
                    pointer,
                    "schema-out-of-range",
                    "schema",
                    format!("`{}` must be between {min} and {max}", display_ptr(pointer)),
                );
                return None;
            }
            return Some(u);
        }
        if num.is_i64() {
            self.err_val(
                pointer,
                "schema-out-of-range",
                "schema",
                format!("`{}` must be between {min} and {max}", display_ptr(pointer)),
            );
            return None;
        }
        self.err_val(
            pointer,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be an integer", display_ptr(pointer)),
        );
        None
    }

    fn parse_currency(&mut self, val: &Value, pointer: &str) -> Option<BudgetCurrency> {
        let s = self.as_string(val, pointer)?;
        match s.as_str() {
            "USD" => Some(BudgetCurrency::Usd),
            "EUR" => Some(BudgetCurrency::Eur),
            _ => {
                self.err_val(
                    pointer,
                    "schema-invalid-enum",
                    "schema",
                    format!("`{}` must be `USD` or `EUR`", display_ptr(pointer)),
                );
                None
            }
        }
    }
}

fn display_ptr(pointer: &str) -> &str {
    if pointer.is_empty() { "/" } else { pointer }
}

fn looks_like_forbidden_budget_schema_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ["price", "cost", "billing", "rate", "taskbudget", "tariff"]
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Validates a parsed root `budgets.yaml` value against `schemas/budgets.schema.json` (`SPEC.md` §9.8, `W59`).
#[must_use]
pub fn validate_budgets_value(
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<BudgetsFile>, Vec<ValidationFinding>) {
    let mut ctx = BudgetValidatorCtx::new(file_path, side, spans);
    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(root, "", &["schema", "budgets"]);

    if let Some(schema_val) = ctx.require_field(root, "", "schema")
        && let Some(s) = ctx.as_string(schema_val, "/schema")
        && s != WORKSPACE_SCHEMA_VERSION
    {
        ctx.err_val(
            "/schema",
            "schema-invalid-const",
            "schema",
            format!("`/schema` must equal `{WORKSPACE_SCHEMA_VERSION}`"),
        );
    }

    let Some(b_val) = ctx.require_field(root, "", "budgets") else {
        return (None, ctx.findings);
    };
    let Some(b_obj) = ctx.require_object(b_val, "/budgets") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(
        b_obj,
        "/budgets",
        &[
            "singleWriter",
            "monthReset",
            "carryOver",
            "currency",
            "thresholds",
            "sourceDigest",
            "epics",
            "allocations",
        ],
    );

    let single_writer = ctx
        .require_field(b_obj, "/budgets", "singleWriter")
        .and_then(|v| ctx.as_string(v, "/budgets/singleWriter"))
        .and_then(|s| match s.as_str() {
            "enterprise" => Some(BudgetSingleWriter::Enterprise),
            "declarations" => Some(BudgetSingleWriter::Declarations),
            _ => {
                ctx.err_val(
                    "/budgets/singleWriter",
                    "schema-invalid-enum",
                    "W59",
                    "`/budgets/singleWriter` must be `enterprise` or `declarations`",
                );
                None
            }
        });

    let month_reset = ctx
        .require_field(b_obj, "/budgets", "monthReset")
        .and_then(|v| ctx.as_string(v, "/budgets/monthReset"))
        .and_then(|s| {
            if s == "utc-calendar-month" {
                Some(s)
            } else {
                ctx.err_val(
                    "/budgets/monthReset",
                    "schema-invalid-const",
                    "schema",
                    "`/budgets/monthReset` must equal `utc-calendar-month`",
                );
                None
            }
        });

    let carry_over = ctx
        .require_field(b_obj, "/budgets", "carryOver")
        .and_then(|v| match v.as_bool() {
            Some(false) => Some(false),
            Some(true) => {
                ctx.err_val(
                    "/budgets/carryOver",
                    "schema-invalid-const",
                    "schema",
                    "`/budgets/carryOver` must equal `false`",
                );
                None
            }
            None => {
                ctx.err_val(
                    "/budgets/carryOver",
                    "schema-invalid-type",
                    "schema",
                    "`/budgets/carryOver` must be a boolean",
                );
                None
            }
        });

    let currency = ctx
        .require_field(b_obj, "/budgets", "currency")
        .and_then(|v| ctx.parse_currency(v, "/budgets/currency"));

    let mut thresholds = BudgetThresholds::default();
    if let Some(th_val) = b_obj.get("thresholds")
        && let Some(th_obj) = ctx.require_object(th_val, "/budgets/thresholds")
    {
        ctx.check_closed_keys(
            th_obj,
            "/budgets/thresholds",
            &["warnPercent", "suspendPercent"],
        );
        if let Some(wp) = th_obj.get("warnPercent")
            && let Some(n) = ctx.as_u64_range(wp, "/budgets/thresholds/warnPercent", 1, 99)
            && let Ok(v) = u8::try_from(n)
        {
            thresholds.warn_percent = v;
        }
        if let Some(sp) = th_obj.get("suspendPercent")
            && let Some(n) = ctx.as_u64_range(sp, "/budgets/thresholds/suspendPercent", 2, 100)
            && let Ok(v) = u8::try_from(n)
        {
            thresholds.suspend_percent = v;
        }
        if thresholds.warn_percent >= thresholds.suspend_percent {
            ctx.err_val(
                "/budgets/thresholds",
                "budget-thresholds-invalid",
                "W59",
                format!(
                    "`budgets.thresholds.warnPercent` ({}) must be strictly less than `suspendPercent` ({})",
                    thresholds.warn_percent, thresholds.suspend_percent
                ),
            );
        }
    }

    let mut source_digest = None;
    if let Some(sd_val) = b_obj.get("sourceDigest")
        && let Some(sd_str) = ctx.as_string(sd_val, "/budgets/sourceDigest")
    {
        if !is_sha256_digest(&sd_str) {
            ctx.err_val(
                "/budgets/sourceDigest",
                "schema-invalid-format",
                "schema",
                "`/budgets/sourceDigest` must match `sha256:<64-lowercase-hex>`",
            );
        } else {
            source_digest = Some(sd_str);
        }
    }

    let mut epics = Vec::new();
    if let Some(epics_val) = ctx.require_field(b_obj, "/budgets", "epics") {
        let ptr = "/budgets/epics";
        match epics_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ptr, idx);
                    if let Some(entry) = validate_epic_budget_entry(&mut ctx, item, &ip, currency) {
                        epics.push(entry);
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/budgets/epics` must be a YAML sequence",
            ),
        }
    }

    let mut allocations = Vec::new();
    if let Some(alloc_val) = b_obj.get("allocations") {
        let ptr = "/budgets/allocations";
        match alloc_val.as_array() {
            Some(items) => {
                let mut seen_keys = BTreeSet::new();
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ptr, idx);
                    if let Some(entry) =
                        validate_allocation_budget_entry(&mut ctx, item, &ip, currency)
                    {
                        if !seen_keys.insert(entry.allocation_key.clone()) {
                            ctx.err_val(
                                &join_pointer(&ip, "allocationKey"),
                                "budget-duplicate-allocation-key",
                                "W59",
                                format!(
                                    "duplicate `allocationKey` `{}` in `budgets.allocations[]`",
                                    entry.allocation_key
                                ),
                            );
                        } else {
                            allocations.push(entry);
                        }
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/budgets/allocations` must be a YAML sequence",
            ),
        }
    }

    let doc = if ctx.findings.is_empty() {
        match (single_writer, month_reset, carry_over, currency) {
            (Some(single_writer), Some(month_reset), Some(carry_over), Some(currency)) => {
                Some(BudgetsFile {
                    budgets: BudgetsSpec {
                        single_writer,
                        month_reset,
                        carry_over,
                        currency,
                        thresholds,
                        source_digest,
                        epics,
                        allocations,
                    },
                })
            }
            _ => None,
        }
    } else {
        None
    };

    (doc, ctx.findings)
}

fn validate_epic_budget_entry(
    ctx: &mut BudgetValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
    top_currency: Option<BudgetCurrency>,
) -> Option<EpicBudgetEntry> {
    let obj = ctx.require_object(val, ptr)?;
    ctx.check_closed_keys(
        obj,
        ptr,
        &[
            "boardItem",
            "boardRepo",
            "allocationKey",
            "monthlyBudgetCents",
            "currency",
            "raiseApproval",
        ],
    );

    let board_item = ctx
        .require_field(obj, ptr, "boardItem")
        .and_then(|v| ctx.as_u64_range(v, &join_pointer(ptr, "boardItem"), 1, MAX_BOARD_ITEM));

    let mut board_repo = None;
    if let Some(br_val) = obj.get("boardRepo") {
        let br_ptr = join_pointer(ptr, "boardRepo");
        if let Some(br_str) = ctx.as_string(br_val, &br_ptr) {
            if !is_board_repo(&br_str) {
                ctx.err_val(
                    &br_ptr,
                    "schema-invalid-format",
                    "schema",
                    format!("`{br_ptr}` must be `owner/name` of a board repository"),
                );
            } else {
                board_repo = Some(br_str);
            }
        }
    }

    let allocation_key = ctx
        .require_field(obj, ptr, "allocationKey")
        .and_then(|v| ctx.as_string(v, &join_pointer(ptr, "allocationKey")))
        .and_then(|s| {
            let ap = join_pointer(ptr, "allocationKey");
            if !is_allocation_key(&s) {
                ctx.err_val(
                    &ap,
                    "schema-invalid-format",
                    "W59",
                    format!(
                        "`{ap}` must be 1..=128 trimmed printable ASCII characters (`SPEC.md` §9.8)"
                    ),
                );
                None
            } else {
                Some(s)
            }
        });

    let monthly_budget_cents = ctx
        .require_field(obj, ptr, "monthlyBudgetCents")
        .and_then(|v| {
            ctx.as_u64_range(
                v,
                &join_pointer(ptr, "monthlyBudgetCents"),
                1,
                MAX_MONTHLY_BUDGET_CENTS,
            )
        });

    let mut currency = None;
    if let Some(cur_val) = obj.get("currency") {
        let cp = join_pointer(ptr, "currency");
        if let Some(parsed) = ctx.parse_currency(cur_val, &cp) {
            if let Some(top) = top_currency
                && parsed != top
            {
                ctx.err_val(
                    &cp,
                    "budget-currency-mismatch",
                    "W59",
                    format!(
                        "`{cp}` currency `{parsed}` must match top-level `budgets.currency` `{top}`"
                    ),
                );
            } else {
                currency = Some(parsed);
            }
        }
    }

    let raise_approval = obj
        .get("raiseApproval")
        .and_then(|v| validate_raise_approval(ctx, v, &join_pointer(ptr, "raiseApproval")));

    Some(EpicBudgetEntry {
        board_item: board_item?,
        board_repo,
        allocation_key: allocation_key?,
        monthly_budget_cents: monthly_budget_cents?,
        currency,
        raise_approval,
    })
}

fn validate_allocation_budget_entry(
    ctx: &mut BudgetValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
    top_currency: Option<BudgetCurrency>,
) -> Option<AllocationBudgetEntry> {
    let obj = ctx.require_object(val, ptr)?;
    ctx.check_closed_keys(
        obj,
        ptr,
        &[
            "allocationKey",
            "monthlyBudgetCents",
            "currency",
            "raiseApproval",
        ],
    );

    let allocation_key = ctx
        .require_field(obj, ptr, "allocationKey")
        .and_then(|v| ctx.as_string(v, &join_pointer(ptr, "allocationKey")))
        .and_then(|s| {
            let ap = join_pointer(ptr, "allocationKey");
            if !is_allocation_key(&s) {
                ctx.err_val(
                    &ap,
                    "schema-invalid-format",
                    "W59",
                    format!(
                        "`{ap}` must be 1..=128 trimmed printable ASCII characters (`SPEC.md` §9.8)"
                    ),
                );
                None
            } else {
                Some(s)
            }
        });

    let monthly_budget_cents = ctx
        .require_field(obj, ptr, "monthlyBudgetCents")
        .and_then(|v| {
            ctx.as_u64_range(
                v,
                &join_pointer(ptr, "monthlyBudgetCents"),
                1,
                MAX_MONTHLY_BUDGET_CENTS,
            )
        });

    let mut currency = None;
    if let Some(cur_val) = obj.get("currency") {
        let cp = join_pointer(ptr, "currency");
        if let Some(parsed) = ctx.parse_currency(cur_val, &cp) {
            if let Some(top) = top_currency
                && parsed != top
            {
                ctx.err_val(
                    &cp,
                    "budget-currency-mismatch",
                    "W59",
                    format!(
                        "`{cp}` currency `{parsed}` must match top-level `budgets.currency` `{top}`"
                    ),
                );
            } else {
                currency = Some(parsed);
            }
        }
    }

    let raise_approval = obj
        .get("raiseApproval")
        .and_then(|v| validate_raise_approval(ctx, v, &join_pointer(ptr, "raiseApproval")));

    Some(AllocationBudgetEntry {
        allocation_key: allocation_key?,
        monthly_budget_cents: monthly_budget_cents?,
        currency,
        raise_approval,
    })
}

fn validate_raise_approval(
    ctx: &mut BudgetValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
) -> Option<BudgetRaiseApproval> {
    let obj = ctx.require_object(val, ptr)?;
    ctx.check_closed_keys(
        obj,
        ptr,
        &["requestedBy", "approvedBy", "approvedAt", "reason"],
    );

    let requested_by = validate_account_field(ctx, obj, ptr, "requestedBy");
    let approved_by = validate_account_field(ctx, obj, ptr, "approvedBy");

    let approved_at = ctx
        .require_field(obj, ptr, "approvedAt")
        .and_then(|v| ctx.as_string(v, &join_pointer(ptr, "approvedAt")))
        .and_then(|s| {
            let dp = join_pointer(ptr, "approvedAt");
            if !is_valid_calendar_date(&s) {
                ctx.err_val(
                    &dp,
                    "schema-invalid-format",
                    "W61",
                    format!("`{dp}` must be a valid UTC calendar date `YYYY-MM-DD`"),
                );
                None
            } else {
                Some(s)
            }
        });

    let reason = ctx
        .require_field(obj, ptr, "reason")
        .and_then(|v| ctx.as_string(v, &join_pointer(ptr, "reason")))
        .and_then(|s| {
            let rp = join_pointer(ptr, "reason");
            if !is_raise_reason(&s) {
                ctx.err_val(
                    &rp,
                    "schema-invalid-format",
                    "W61",
                    format!("`{rp}` must be 5..=512 trimmed printable ASCII characters"),
                );
                None
            } else {
                Some(s)
            }
        });

    if let (Some(req), Some(app)) = (requested_by.as_deref(), approved_by.as_deref())
        && req.eq_ignore_ascii_case(app)
    {
        ctx.err_val(
            &join_pointer(ptr, "approvedBy"),
            "budget-raise-self-approval",
            "W61",
            "`raiseApproval.approvedBy` must differ from `raiseApproval.requestedBy` (four-eyes approval, `SPEC.md` §9.8)",
        );
    }

    Some(BudgetRaiseApproval {
        requested_by: requested_by?,
        approved_by: approved_by?,
        approved_at: approved_at?,
        reason: reason?,
    })
}

fn validate_account_field(
    ctx: &mut BudgetValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
) -> Option<String> {
    let val = ctx.require_field(obj, parent_ptr, field)?;
    let ptr = join_pointer(parent_ptr, field);
    let s = ctx.as_string(val, &ptr)?;
    if !is_opaque_account_id(&s) {
        ctx.err_val(
            &ptr,
            "schema-invalid-format",
            "W61",
            format!(
                "`{ptr}` must be an opaque technical account ID (`^[A-Za-z0-9._:/-]{{1,128}}$`, no personal name or email)"
            ),
        );
        return None;
    }
    if contains_spiffe_scheme_ci(&s) {
        ctx.err_val(
            &ptr,
            "budget-spiffe-account-forbidden",
            "W61",
            format!("`{ptr}` must not carry a `spiffe://` URI"),
        );
        return None;
    }
    Some(s)
}

// ============================================================================
// Runtime MTD spend ConfigMap (`workspace-epic-spend/v1`) and budget evaluation
// ============================================================================

/// One model's dated nano-currency per-token pricing entry in `mtd.json` (`SPEC.md` §§9.5 B9/B10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelPriceEntry {
    pub input_nano: u64,
    pub cached_input_nano: u64,
    pub output_nano: u64,
    pub source: String,
    pub date: String,
}

/// Dated price table carried in `mtd.json` for intra-month token-cap projection (`SPEC.md` §9.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelPriceTable {
    pub currency: BudgetCurrency,
    pub models: BTreeMap<String, ModelPriceEntry>,
}

const fn default_true() -> bool {
    true
}

/// One epic's MTD spend breakdown inside `mtd.json` (`SPEC.md` §9.5 B10, `nexus_iac#108`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpicSpendEntry {
    pub board_repo: String,
    pub board_item: u64,
    #[serde(default)]
    pub workspaces: Vec<String>,
    pub total_cents: i64,
    pub compute_cents: i64,
    pub volumes_cents: i64,
    pub snapshots_cents: i64,
    pub model_cents: i64,
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
    /// `false` when the ledger refused unpriced/invalid model calls for this epic (`nexus_iac#114` M5);
    /// the controller fails closed for this epic only without blocking sibling epics.
    #[serde(default = "default_true")]
    pub complete: bool,
    /// Count of refused model usage calls excluded from `modelCents` for this epic (`nexus_iac#114` M5).
    #[serde(default)]
    pub refused_calls: u64,
}

fn deserialize_rate_as_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            let parsed = trimmed.parse::<f64>().map_err(|_| {
                serde::de::Error::custom("exchangeRate.rate must be a decimal number")
            })?;
            if !parsed.is_finite() || parsed <= 0.0 {
                return Err(serde::de::Error::custom(
                    "exchangeRate.rate must be finite and > 0",
                ));
            }
            Ok(trimmed.to_owned())
        }
        serde_json::Value::Number(n) => {
            let parsed = n
                .as_f64()
                .ok_or_else(|| serde::de::Error::custom("exchangeRate.rate must be finite"))?;
            if !parsed.is_finite() || parsed <= 0.0 {
                return Err(serde::de::Error::custom(
                    "exchangeRate.rate must be finite and > 0",
                ));
            }
            Ok(n.to_string())
        }
        _ => Err(serde::de::Error::custom(
            "exchangeRate.rate must be a positive JSON number or decimal string",
        )),
    }
}

/// Optional FX rate metadata carried in `mtd.json` when provider/price currencies are converted
/// into the installation's target currency (`nexus_iac#108`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendExchangeRate {
    pub from: BudgetCurrency,
    pub to: BudgetCurrency,
    #[serde(deserialize_with = "deserialize_rate_as_string")]
    pub rate: String,
    pub source: String,
    pub date: String,
}

/// Parsed and validated `ConfigMap/<ns>/<name>` key `mtd.json` (`workspace-epic-spend/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EpicSpendSnapshot {
    pub schema: String,
    pub installation: String,
    #[serde(default)]
    pub factory: Option<String>,
    pub month: String,
    pub as_of: String,
    #[serde(default)]
    pub checked_at: Option<String>,
    #[serde(default)]
    pub through_date: Option<String>,
    #[serde(default)]
    pub bill_through: Option<String>,
    pub provisional: bool,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// `false` when any model call (including `unreferenced` calls) was refused in this snapshot
    /// (`nexus_iac#114` `ledger/publish.py`).
    #[serde(default = "default_true")]
    pub complete: bool,
    /// Total refused model calls across all epics plus unreferenced calls (`nexus_iac#114`).
    #[serde(default)]
    pub refused_calls: u64,
    pub currency: BudgetCurrency,
    #[serde(default)]
    pub compute_cents: Option<i64>,
    #[serde(default)]
    pub volumes_cents: Option<i64>,
    #[serde(default)]
    pub snapshots_cents: Option<i64>,
    #[serde(default)]
    pub model_cents: Option<i64>,
    #[serde(default)]
    pub total_cents: Option<i64>,
    #[serde(default)]
    pub input_tokens: Option<u64>,
    #[serde(default)]
    pub cached_input_tokens: Option<u64>,
    #[serde(default)]
    pub output_tokens: Option<u64>,
    pub epics: Vec<EpicSpendEntry>,
    #[serde(default)]
    pub exchange_rate: Option<SpendExchangeRate>,
    #[serde(default)]
    pub price_table: Option<ModelPriceTable>,
    #[serde(default)]
    pub provider_comparison: Option<Value>,
}

/// Parses and strictly validates `mtd.json` (`workspace-epic-spend/v1`), failing closed on foreign
/// installations, currency mismatches, malformed months, or inconsistent spend sums (`SPEC.md` §9.8).
pub fn parse_and_validate_epic_spend_json(
    raw: &str,
    expected_installation: &str,
    expected_currency: BudgetCurrency,
) -> Result<EpicSpendSnapshot, String> {
    let snapshot: EpicSpendSnapshot =
        serde_json::from_str(raw).map_err(|err| format!("invalid mtd.json payload: {err}"))?;
    if snapshot.schema != EPIC_SPEND_SCHEMA_VERSION {
        return Err(format!(
            "unsupported mtd.json schema `{}`; expected `{EPIC_SPEND_SCHEMA_VERSION}`",
            snapshot.schema
        ));
    }
    if snapshot.installation != expected_installation {
        return Err(format!(
            "mtd.json installation `{}` does not match `{expected_installation}` (fail-closed)",
            snapshot.installation
        ));
    }
    if !is_valid_utc_month(&snapshot.month) {
        return Err(format!(
            "mtd.json month `{}` is not YYYY-MM",
            snapshot.month
        ));
    }
    if parse_rfc3339_utc_epoch_secs(&snapshot.as_of).is_none() {
        return Err(format!(
            "mtd.json asOf `{}` is not a valid RFC 3339 UTC timestamp",
            snapshot.as_of
        ));
    }
    if let Some(ref ca) = snapshot.checked_at
        && parse_rfc3339_utc_epoch_secs(ca).is_none()
    {
        return Err(format!(
            "mtd.json checkedAt `{ca}` is not a valid RFC 3339 UTC timestamp"
        ));
    }
    if let Some(ref td) = snapshot.through_date
        && !is_valid_calendar_date(td)
    {
        return Err(format!("mtd.json throughDate `{td}` is not YYYY-MM-DD"));
    }
    if let Some(ref bt) = snapshot.bill_through
        && !is_valid_calendar_date(bt)
    {
        return Err(format!("mtd.json billThrough `{bt}` is not YYYY-MM-DD"));
    }
    if snapshot.currency != expected_currency {
        return Err(format!(
            "mtd.json currency `{}` does not match budgets.yaml currency `{expected_currency}`",
            snapshot.currency
        ));
    }
    if let Some(ref pt) = snapshot.price_table {
        if pt.currency != expected_currency {
            return Err(format!(
                "mtd.json priceTable currency `{}` does not match `{expected_currency}`",
                pt.currency
            ));
        }
        for (model_name, entry) in &pt.models {
            if model_name.trim().is_empty() {
                return Err("mtd.json priceTable contains an empty model key".to_owned());
            }
            if !is_valid_calendar_date(&entry.date) {
                return Err(format!(
                    "mtd.json priceTable model `{model_name}` has invalid date `{}`",
                    entry.date
                ));
            }
        }
    }
    let mut seen_epics = BTreeSet::new();
    let mut sum_total: i128 = 0;
    let mut sum_epic_refused: u128 = 0;
    let mut any_epic_incomplete = false;
    for entry in &snapshot.epics {
        if !is_board_repo(&entry.board_repo) || entry.board_item == 0 {
            return Err(format!(
                "mtd.json epic entry `{}`#{} has invalid board coordinates",
                entry.board_repo, entry.board_item
            ));
        }
        if !seen_epics.insert((entry.board_repo.as_str(), entry.board_item)) {
            return Err(format!(
                "mtd.json contains duplicate epic entry `{}`#{}",
                entry.board_repo, entry.board_item
            ));
        }
        let sum = i128::from(entry.compute_cents)
            + i128::from(entry.volumes_cents)
            + i128::from(entry.snapshots_cents)
            + i128::from(entry.model_cents);
        if sum != i128::from(entry.total_cents) {
            return Err(format!(
                "mtd.json epic `{}`#{} totalCents ({}) != sum of parts ({sum})",
                entry.board_repo, entry.board_item, entry.total_cents
            ));
        }
        if entry.refused_calls > 0 && entry.complete {
            return Err(format!(
                "mtd.json epic `{}`#{} has refusedCalls ({}) > 0 but complete is true",
                entry.board_repo, entry.board_item, entry.refused_calls
            ));
        }
        if !entry.complete {
            any_epic_incomplete = true;
        }
        sum_epic_refused = sum_epic_refused.saturating_add(u128::from(entry.refused_calls));
        sum_total += i128::from(entry.total_cents);
    }
    if snapshot.refused_calls > 0 && snapshot.complete {
        return Err(format!(
            "mtd.json top-level refusedCalls ({}) > 0 but complete is true",
            snapshot.refused_calls
        ));
    }
    if any_epic_incomplete && snapshot.complete {
        return Err(
            "mtd.json contains an incomplete epic entry but top-level complete is true".to_owned(),
        );
    }
    if u128::from(snapshot.refused_calls) < sum_epic_refused {
        return Err(format!(
            "mtd.json top-level refusedCalls ({}) < sum of epic refusedCalls ({sum_epic_refused})",
            snapshot.refused_calls
        ));
    }
    if let Some(top_total) = snapshot.total_cents
        && i128::from(top_total) != sum_total
    {
        return Err(format!(
            "mtd.json top-level totalCents ({top_total}) != sum of epic totals ({sum_total})"
        ));
    }
    Ok(snapshot)
}

/// Operational budget state for a Stream's epic (`SPEC.md` §§4.6, 5.8, 9.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BudgetState {
    Ok,
    Stale,
    Warning,
    ModelBlocked,
    Suspended,
}

impl BudgetState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Stale => "stale",
            Self::Warning => "warning",
            Self::ModelBlocked => "model-blocked",
            Self::Suspended => "suspended",
        }
    }
}

/// Deterministic evaluation result for one epic in the current UTC calendar month.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpicBudgetEvaluation {
    pub board_repo: String,
    pub board_item: u64,
    pub allocation_key: String,
    pub currency: BudgetCurrency,
    pub month: String,
    pub monthly_budget_cents: u64,
    /// Optional shared `allocations[]` monthly ceiling for `allocation_key`, recorded alongside
    /// `monthly_budget_cents` on `ResourceQuota/workspace-budget-suspend` so an allocation-only
    /// raise lifts a shared-cap suspension cleanly (`SPEC.md` §9.8).
    pub allocation_cap_cents: Option<u64>,
    /// Tightest effective monthly money cap (`min(epic, shared allocation)`).
    pub effective_cap_cents: u64,
    pub spent_cents: u64,
    pub effective_remaining_cents: u64,
    pub provisional: bool,
    pub state: BudgetState,
    pub shared_cap_triggered: bool,
    /// `true` when a shared `allocations[]` cap leaves equal or less remaining headroom than the
    /// individual epic cap (so projected token caps must divide across all active Streams sharing
    /// `allocation_key`).
    pub shared_remaining_tighter: bool,
    pub incomplete_spend: bool,
}

/// Evaluates threshold state for `spent_cents` against positive `cap_cents` using exact `u128`
/// cross-multiplication (zero floating-point rounding drift).
#[must_use]
pub fn evaluate_threshold_state(
    spent_cents: u64,
    cap_cents: u64,
    thresholds: BudgetThresholds,
) -> BudgetState {
    if cap_cents == 0 {
        return BudgetState::Suspended;
    }
    let lhs = u128::from(spent_cents).saturating_mul(100);
    let suspend_rhs = u128::from(cap_cents).saturating_mul(u128::from(thresholds.suspend_percent));
    if lhs >= suspend_rhs {
        return BudgetState::Suspended;
    }
    let warn_rhs = u128::from(cap_cents).saturating_mul(u128::from(thresholds.warn_percent));
    if lhs >= warn_rhs {
        return BudgetState::Warning;
    }
    BudgetState::Ok
}

/// Evaluates an epic's monthly budget against the latest MTD spend snapshot for `now_utc_month`.
///
/// When `spend` is `None` or belongs to a prior UTC calendar month (`spend.month != now_utc_month`),
/// effective MTD spend resets to `0` (`carryOver: false`, automatic month-turn lift).
#[must_use]
pub fn evaluate_epic_budget(
    budgets: &BudgetsSpec,
    default_board_repo: &str,
    spend: Option<&EpicSpendSnapshot>,
    now_utc_month: &str,
    target_board_repo: &str,
    target_board_item: u64,
) -> Option<EpicBudgetEvaluation> {
    let entry = budgets.epics.iter().find(|e| {
        e.board_item == target_board_item
            && e.board_repo.as_deref().unwrap_or(default_board_repo) == target_board_repo
    })?;

    let active_spend = spend.filter(|s| s.month == now_utc_month);
    let provisional = active_spend.is_none_or(|s| s.provisional);

    let entry_for = |repo: &str, item: u64| -> Option<&EpicSpendEntry> {
        active_spend.and_then(|s| {
            s.epics
                .iter()
                .find(|e| e.board_item == item && e.board_repo == repo)
        })
    };
    let spend_for = |repo: &str, item: u64| -> u64 {
        entry_for(repo, item).map_or(0, |e| u64::try_from(e.total_cents).unwrap_or(0))
    };
    let is_incomplete = |repo: &str, item: u64| -> bool {
        entry_for(repo, item).is_some_and(|e| !e.complete || e.refused_calls > 0)
    };

    let spent_cents = spend_for(target_board_repo, target_board_item);
    let epic_remaining = entry.monthly_budget_cents.saturating_sub(spent_cents);
    let epic_state =
        evaluate_threshold_state(spent_cents, entry.monthly_budget_cents, budgets.thresholds);

    let mut allocation_cap_cents = None;
    let mut effective_cap_cents = entry.monthly_budget_cents;
    let mut effective_remaining_cents = epic_remaining;
    let mut state = epic_state;
    let mut shared_cap_triggered = false;
    let mut shared_remaining_tighter = false;
    let mut incomplete_spend = is_incomplete(target_board_repo, target_board_item);

    if let Some(shared) = budgets
        .allocations
        .iter()
        .find(|a| a.allocation_key == entry.allocation_key)
    {
        allocation_cap_cents = Some(shared.monthly_budget_cents);
        effective_cap_cents = effective_cap_cents.min(shared.monthly_budget_cents);
        let mut shared_spent: u64 = 0;
        for other in &budgets.epics {
            if other.allocation_key == entry.allocation_key {
                let repo = other.board_repo.as_deref().unwrap_or(default_board_repo);
                shared_spent = shared_spent.saturating_add(spend_for(repo, other.board_item));
                if is_incomplete(repo, other.board_item) {
                    incomplete_spend = true;
                }
            }
        }
        let shared_remaining = shared.monthly_budget_cents.saturating_sub(shared_spent);
        let shared_state = evaluate_threshold_state(
            shared_spent,
            shared.monthly_budget_cents,
            budgets.thresholds,
        );
        if shared_remaining <= epic_remaining {
            shared_remaining_tighter = true;
        }
        effective_remaining_cents = effective_remaining_cents.min(shared_remaining);
        if shared_state > state {
            state = shared_state;
            shared_cap_triggered = true;
        }
    }

    // Fail closed on model calls only (`ModelBlocked` -> `429`) when the ledger reported
    // unpriced/refused model calls (`complete: false` / `refusedCalls > 0`), while
    // keeping full `Suspended` when priced spend itself has already reached 100%.
    if incomplete_spend {
        effective_remaining_cents = 0;
        if state < BudgetState::Suspended {
            state = BudgetState::ModelBlocked;
        }
    }

    Some(EpicBudgetEvaluation {
        board_repo: target_board_repo.to_owned(),
        board_item: target_board_item,
        allocation_key: entry.allocation_key.clone(),
        currency: budgets.currency,
        month: now_utc_month.to_owned(),
        monthly_budget_cents: entry.monthly_budget_cents,
        allocation_cap_cents,
        effective_cap_cents,
        spent_cents,
        effective_remaining_cents,
        provisional,
        state,
        shared_cap_triggered,
        shared_remaining_tighter,
        incomplete_spend,
    })
}

/// Projects remaining monthly budget into a conservative intra-month gateway token cap override
/// (`SPEC.md` §9.8, `W64`).
///
/// Uses `maxNanoPerToken = max(inputNano, cachedInputNano, outputNano)` across all declared models
/// and returns `Some(cap)` only when `floor(remainingCents * 10^7 / maxNanoPerToken)` is strictly
/// lower than `min(stream_tokens_per_day, u32::MAX)`. Returns `None` when the declared Stream daily
/// cap already fits within remaining budget or when `price_table` has no non-zero rates.
#[must_use]
pub fn compute_projected_token_cap(
    remaining_cents: u64,
    stream_tokens_per_day: u64,
    price_table: &ModelPriceTable,
) -> Option<u32> {
    let max_nano = price_table
        .models
        .values()
        .map(|m| u128::from(m.output_nano.max(m.input_nano).max(m.cached_input_nano)))
        .max()
        .unwrap_or(0);
    if max_nano == 0 {
        return None;
    }
    let projected = u128::from(remaining_cents).saturating_mul(NANO_UNITS_PER_CENT) / max_nano;
    let declared_cap = u128::from(stream_tokens_per_day.min(u64::from(u32::MAX)));
    if projected < declared_cap {
        Some(u32::try_from(projected).unwrap_or(u32::MAX))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strict_yaml::parse_strict_yaml_with_spans;

    fn sample_price_table() -> ModelPriceTable {
        let mut models = BTreeMap::new();
        models.insert(
            "deepseek-flash".to_owned(),
            ModelPriceEntry {
                input_nano: 300,
                cached_input_nano: 6,
                output_nano: 1200,
                source: "deepseek-api".to_owned(),
                date: "2026-11-02".to_owned(),
            },
        );
        models.insert(
            "deepseek-v4-pro".to_owned(),
            ModelPriceEntry {
                input_nano: 1320,
                cached_input_nano: 44,
                output_nano: 3960,
                source: "deepseek-api".to_owned(),
                date: "2026-11-04".to_owned(),
            },
        );
        ModelPriceTable {
            currency: BudgetCurrency::Usd,
            models,
        }
    }

    #[test]
    fn validates_budgets_yaml_and_rejects_self_approval_and_bad_thresholds() {
        let yaml = r#"
schema: workspaces/v1
budgets:
  singleWriter: declarations
  monthReset: utc-calendar-month
  carryOver: false
  currency: USD
  thresholds:
    warnPercent: 80
    suspendPercent: 100
  epics:
    - boardItem: 17
      allocationKey: ALLOC-100
      monthlyBudgetCents: 10000
      raiseApproval:
        requestedBy: acct:a
        approvedBy: acct:b
        approvedAt: "2026-11-26"
        reason: "Additional compute for milestone"
"#;
        let parsed = parse_strict_yaml_with_spans(yaml).expect("parse");
        let (doc, findings) =
            validate_budgets_value(&parsed.0, &parsed.1, "budgets.yaml", TreeSide::Head);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        let doc = doc.expect("valid budgets doc");
        assert_eq!(doc.budgets.epics.len(), 1);
        assert_eq!(doc.budgets.epics[0].monthly_budget_cents, 10_000);

        let self_approved = yaml.replace("approvedBy: acct:b", "approvedBy: acct:a");
        let parsed_bad = parse_strict_yaml_with_spans(&self_approved).expect("parse");
        let (doc_bad, findings_bad) =
            validate_budgets_value(&parsed_bad.0, &parsed_bad.1, "budgets.yaml", TreeSide::Head);
        assert!(doc_bad.is_none());
        assert!(
            findings_bad
                .iter()
                .any(|f| f.code == "budget-raise-self-approval"),
            "expected self-approval finding: {findings_bad:?}"
        );
    }

    #[test]
    fn evaluates_thresholds_shared_allocation_cap_month_reset_and_projection() {
        let budgets = BudgetsSpec {
            single_writer: BudgetSingleWriter::Declarations,
            month_reset: "utc-calendar-month".to_owned(),
            carry_over: false,
            currency: BudgetCurrency::Usd,
            thresholds: BudgetThresholds::default(),
            source_digest: None,
            epics: vec![
                EpicBudgetEntry {
                    board_item: 17,
                    board_repo: None,
                    allocation_key: "ALLOC-SHARED".to_owned(),
                    monthly_budget_cents: 10_000,
                    currency: None,
                    raise_approval: None,
                },
                EpicBudgetEntry {
                    board_item: 18,
                    board_repo: None,
                    allocation_key: "ALLOC-SHARED".to_owned(),
                    monthly_budget_cents: 10_000,
                    currency: None,
                    raise_approval: None,
                },
            ],
            allocations: vec![AllocationBudgetEntry {
                allocation_key: "ALLOC-SHARED".to_owned(),
                monthly_budget_cents: 12_000,
                currency: None,
                raise_approval: None,
            }],
        };

        let spend_79 = EpicSpendSnapshot {
            schema: EPIC_SPEND_SCHEMA_VERSION.to_owned(),
            installation: "kestrel-eu".to_owned(),
            factory: Some("kestrel".to_owned()),
            month: "2026-11".to_owned(),
            as_of: "2026-11-26T00:00:00Z".to_owned(),
            checked_at: None,
            through_date: Some("2026-11-25".to_owned()),
            bill_through: None,
            provisional: true,
            snapshot_id: Some("snap-1".to_owned()),
            complete: true,
            refused_calls: 0,
            currency: BudgetCurrency::Usd,
            compute_cents: Some(7_000),
            volumes_cents: Some(500),
            snapshots_cents: Some(0),
            model_cents: Some(400),
            total_cents: Some(7_900),
            input_tokens: Some(1_000),
            cached_input_tokens: Some(0),
            output_tokens: Some(500),
            epics: vec![EpicSpendEntry {
                board_repo: "org/board".to_owned(),
                board_item: 17,
                workspaces: vec!["alpha".to_owned()],
                total_cents: 7_900,
                compute_cents: 7_000,
                volumes_cents: 500,
                snapshots_cents: 0,
                model_cents: 400,
                input_tokens: 1_000,
                cached_input_tokens: 0,
                output_tokens: 500,
                complete: true,
                refused_calls: 0,
            }],
            exchange_rate: None,
            price_table: Some(sample_price_table()),
            provider_comparison: None,
        };
        let eval79 = evaluate_epic_budget(
            &budgets,
            "org/board",
            Some(&spend_79),
            "2026-11",
            "org/board",
            17,
        )
        .expect("eval");
        assert_eq!(eval79.state, BudgetState::Ok);
        assert_eq!(eval79.effective_remaining_cents, 2_100);

        // Shared allocation ceiling triggers suspension even when epic 17 itself is only at 79%.
        let mut spend_shared = spend_79.clone();
        spend_shared.epics.push(EpicSpendEntry {
            board_repo: "org/board".to_owned(),
            board_item: 18,
            workspaces: vec!["beta".to_owned()],
            total_cents: 4_100,
            compute_cents: 4_100,
            volumes_cents: 0,
            snapshots_cents: 0,
            model_cents: 0,
            input_tokens: 0,
            cached_input_tokens: 0,
            output_tokens: 0,
            complete: true,
            refused_calls: 0,
        });
        let eval_shared = evaluate_epic_budget(
            &budgets,
            "org/board",
            Some(&spend_shared),
            "2026-11",
            "org/board",
            17,
        )
        .expect("eval");
        assert_eq!(eval_shared.state, BudgetState::Suspended);
        assert!(eval_shared.shared_cap_triggered);
        assert_eq!(eval_shared.effective_remaining_cents, 0);

        // New UTC calendar month resets spend to 0 automatically.
        let eval_next_month = evaluate_epic_budget(
            &budgets,
            "org/board",
            Some(&spend_shared),
            "2026-12",
            "org/board",
            17,
        )
        .expect("eval");
        assert_eq!(eval_next_month.state, BudgetState::Ok);
        assert_eq!(eval_next_month.spent_cents, 0);
        assert_eq!(eval_next_month.effective_remaining_cents, 10_000);

        // Token-cap projection: 100 cents ($1.00) at 3960 nano/tok => floor(1_000_000_000 / 3960) = 252_525 tokens.
        let projected = compute_projected_token_cap(100, 2_000_000, &sample_price_table());
        assert_eq!(projected, Some(252_525));
        // When remaining budget buys more than stream_tokens_per_day, no tighter override is needed.
        assert_eq!(
            compute_projected_token_cap(100, 100_000, &sample_price_table()),
            None
        );

        // Regression (#160): `cached_input_nano` MUST be included in `maxNanoPerToken` so the
        // conservative token cap holds even if a price table lists `cachedInputNano` above both
        // `inputNano` and `outputNano` (including when `inputNano == outputNano == 0`).
        let mut cached_heavy = sample_price_table();
        cached_heavy.models.insert(
            "cached-dominant".to_owned(),
            ModelPriceEntry {
                input_nano: 500,
                cached_input_nano: 10_000,
                output_nano: 1_500,
                source: "fixture-table".to_owned(),
                date: "2026-11-28".to_owned(),
            },
        );
        // 100 cents ($1.00) at 10_000 nano/tok => floor(1_000_000_000 / 10_000) = 100_000 tokens.
        assert_eq!(
            compute_projected_token_cap(100, 2_000_000, &cached_heavy),
            Some(100_000)
        );
        let cached_only = ModelPriceTable {
            currency: BudgetCurrency::Usd,
            models: BTreeMap::from([(
                "cached-only".to_owned(),
                ModelPriceEntry {
                    input_nano: 0,
                    cached_input_nano: 5_000,
                    output_nano: 0,
                    source: "fixture-table".to_owned(),
                    date: "2026-11-28".to_owned(),
                },
            )]),
        };
        assert_eq!(
            compute_projected_token_cap(100, 2_000_000, &cached_only),
            Some(200_000)
        );
    }

    #[test]
    fn spend_parser_fails_closed_on_foreign_installation_and_bad_sum() {
        let good_json = serde_json::to_string(&EpicSpendSnapshot {
            schema: EPIC_SPEND_SCHEMA_VERSION.to_owned(),
            installation: "kestrel-eu".to_owned(),
            factory: Some("kestrel".to_owned()),
            month: "2026-11".to_owned(),
            as_of: "2026-11-26T00:00:00Z".to_owned(),
            checked_at: Some("2026-11-26T00:05:00Z".to_owned()),
            through_date: Some("2026-11-25".to_owned()),
            bill_through: Some("2026-11-24".to_owned()),
            provisional: true,
            snapshot_id: Some("sha256:abc".to_owned()),
            complete: true,
            refused_calls: 0,
            currency: BudgetCurrency::Usd,
            compute_cents: Some(300),
            volumes_cents: Some(100),
            snapshots_cents: Some(50),
            model_cents: Some(50),
            total_cents: Some(500),
            input_tokens: Some(100),
            cached_input_tokens: Some(10),
            output_tokens: Some(50),
            epics: vec![EpicSpendEntry {
                board_repo: "org/board".to_owned(),
                board_item: 17,
                workspaces: vec!["alpha".to_owned()],
                total_cents: 500,
                compute_cents: 300,
                volumes_cents: 100,
                snapshots_cents: 50,
                model_cents: 50,
                input_tokens: 100,
                cached_input_tokens: 10,
                output_tokens: 50,
                complete: true,
                refused_calls: 0,
            }],
            exchange_rate: None,
            price_table: Some(sample_price_table()),
            provider_comparison: None,
        })
        .expect("json");
        assert!(
            parse_and_validate_epic_spend_json(&good_json, "kestrel-eu", BudgetCurrency::Usd)
                .is_ok()
        );
        assert!(
            parse_and_validate_epic_spend_json(&good_json, "other", BudgetCurrency::Usd).is_err()
        );
        assert!(
            parse_and_validate_epic_spend_json(&good_json, "kestrel-eu", BudgetCurrency::Eur)
                .is_err()
        );

        let bad_sum = good_json.replace("\"totalCents\":500", "\"totalCents\":501");
        assert!(
            parse_and_validate_epic_spend_json(&bad_sum, "kestrel-eu", BudgetCurrency::Usd)
                .is_err()
        );

        // Exact UTC-day-1 empty-month payload emitted by installation base (`throughDate: null`,
        // `epics: []`, `exchangeRate`, `providerComparison`, optional `priceTable`).
        let day1_json = r#"{
            "schema": "workspace-epic-spend/v1",
            "installation": "kestrel-eu",
            "factory": "kestrel",
            "month": "2026-12",
            "currency": "EUR",
            "asOf": "2026-12-01T00:05:00Z",
            "throughDate": null,
            "provisional": true,
            "snapshotId": "snap-dec-1",
            "computeCents": 0,
            "volumesCents": 0,
            "snapshotsCents": 0,
            "modelCents": 0,
            "totalCents": 0,
            "inputTokens": 0,
            "cachedInputTokens": 0,
            "outputTokens": 0,
            "epics": [],
            "exchangeRate": {
                "from": "USD",
                "to": "EUR",
                "rate": 0.92,
                "source": "ecb",
                "date": "2026-12-01"
            }
        }"#;
        let parsed_day1 =
            parse_and_validate_epic_spend_json(day1_json, "kestrel-eu", BudgetCurrency::Eur)
                .expect("day-1 payload with numeric exchangeRate.rate must validate");
        assert!(parsed_day1.epics.is_empty());
        assert!(parsed_day1.through_date.is_none());
        assert!(parsed_day1.price_table.is_none());
        assert_eq!(
            parsed_day1.exchange_rate.as_ref().map(|r| r.rate.as_str()),
            Some("0.92")
        );
        // String decimal `exchangeRate.rate` is also accepted; zero/boolean rates fail closed.
        let string_rate_json = day1_json.replace("\"rate\": 0.92", "\"rate\": \"0.95\"");
        let parsed_str_rate = parse_and_validate_epic_spend_json(
            &string_rate_json,
            "kestrel-eu",
            BudgetCurrency::Eur,
        )
        .expect("string exchangeRate.rate must validate");
        assert_eq!(
            parsed_str_rate
                .exchange_rate
                .as_ref()
                .map(|r| r.rate.as_str()),
            Some("0.95")
        );
        let zero_rate_json = day1_json.replace("\"rate\": 0.92", "\"rate\": 0");
        assert!(
            parse_and_validate_epic_spend_json(&zero_rate_json, "kestrel-eu", BudgetCurrency::Eur)
                .is_err()
        );

        // M1 + M5 (`nexus_iac#114`): full golden `publish.py` wire payload with top-level
        // `complete`/`refusedCalls`/`snapshotId`/cost totals and per-epic `complete: false` +
        // `refusedCalls > 0` fails closed for that epic ONLY while leaving sibling complete epics
        // unaffected; inconsistent top-level/per-epic flags and bad timestamps fail closed.
        let m5_json = r#"{
            "schema": "workspace-epic-spend/v1",
            "installation": "kestrel-eu",
            "factory": "kestrel",
            "month": "2026-11",
            "currency": "USD",
            "asOf": "2026-11-26T00:05:00Z",
            "checkedAt": "2026-11-26T00:05:00Z",
            "throughDate": "2026-11-25",
            "billThrough": "2026-11-24",
            "provisional": true,
            "snapshotId": "snap-2026-11-26T000500Z",
            "complete": false,
            "refusedCalls": 3,
            "computeCents": 1000,
            "volumesCents": 0,
            "snapshotsCents": 0,
            "modelCents": 0,
            "totalCents": 1000,
            "inputTokens": 0,
            "cachedInputTokens": 0,
            "outputTokens": 0,
            "epics": [
                {
                    "boardRepo": "org/board",
                    "boardItem": 17,
                    "workspaces": ["alpha"],
                    "totalCents": 500,
                    "computeCents": 500,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 0,
                    "inputTokens": 0,
                    "cachedInputTokens": 0,
                    "outputTokens": 0,
                    "complete": false,
                    "refusedCalls": 2
                },
                {
                    "boardRepo": "org/board",
                    "boardItem": 19,
                    "workspaces": ["beta"],
                    "totalCents": 500,
                    "computeCents": 500,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 0,
                    "inputTokens": 0,
                    "cachedInputTokens": 0,
                    "outputTokens": 0,
                    "complete": true,
                    "refusedCalls": 0
                }
            ]
        }"#;
        let parsed_m5 =
            parse_and_validate_epic_spend_json(m5_json, "kestrel-eu", BudgetCurrency::Usd)
                .expect("M1/M5 golden publish.py payload must parse");
        assert!(!parsed_m5.complete);
        assert_eq!(parsed_m5.refused_calls, 3);
        assert_eq!(
            parsed_m5.checked_at.as_deref(),
            Some("2026-11-26T00:05:00Z")
        );
        assert_eq!(parsed_m5.bill_through.as_deref(), Some("2026-11-24"));

        // M4 freshness and UTC calendar helpers (including Python `isoformat()` `+00:00` + microseconds).
        assert_eq!(
            parse_rfc3339_utc_epoch_secs("2026-11-26T00:05:00.123456+00:00"),
            parse_rfc3339_utc_epoch_secs("2026-11-26T00:05:00Z")
        );
        let iso_plus_zero = m5_json.replace(
            "\"checkedAt\": \"2026-11-26T00:05:00Z\"",
            "\"checkedAt\": \"2026-11-26T00:05:00.123456+00:00\"",
        );
        assert!(
            parse_and_validate_epic_spend_json(&iso_plus_zero, "kestrel-eu", BudgetCurrency::Usd)
                .is_ok()
        );
        let now_fresh = parse_rfc3339_utc_epoch_secs("2026-11-26T12:00:00Z").expect("fresh ts");
        let now_stale = parse_rfc3339_utc_epoch_secs("2026-11-29T00:00:00Z").expect("stale ts");
        let now_past = parse_rfc3339_utc_epoch_secs("2026-11-25T23:50:00Z").expect("past ts");
        assert!(is_spend_snapshot_fresh(
            &parsed_m5,
            now_fresh,
            DEFAULT_SPEND_MAX_AGE_SECS
        ));
        assert!(!is_spend_snapshot_fresh(
            &parsed_m5,
            now_stale,
            DEFAULT_SPEND_MAX_AGE_SECS
        ));
        assert!(!is_spend_snapshot_fresh(
            &parsed_m5,
            now_past,
            DEFAULT_SPEND_MAX_AGE_SECS
        ));
        assert_eq!(utc_month_from_epoch_secs(now_fresh), "2026-11");
        assert_eq!(previous_utc_month("2026-01").as_deref(), Some("2025-12"));
        assert_eq!(previous_utc_month("2026-12").as_deref(), Some("2026-11"));
        assert_eq!(
            spend_snapshot_freshness(
                Some(&parsed_m5),
                now_fresh,
                "2026-11",
                DEFAULT_SPEND_MAX_AGE_SECS
            ),
            (true, true)
        );
        assert_eq!(
            spend_snapshot_freshness(
                Some(&parsed_m5),
                now_fresh,
                "2026-12",
                DEFAULT_SPEND_MAX_AGE_SECS
            ),
            (true, false)
        );
        assert_eq!(
            spend_snapshot_freshness(
                Some(&parsed_m5),
                now_fresh,
                "2027-01",
                DEFAULT_SPEND_MAX_AGE_SECS
            ),
            (false, false)
        );
        assert_eq!(
            spend_snapshot_freshness(None, now_fresh, "2026-11", DEFAULT_SPEND_MAX_AGE_SECS),
            (false, false)
        );

        let budgets = BudgetsSpec {
            single_writer: BudgetSingleWriter::Declarations,
            month_reset: "utc-calendar-month".to_owned(),
            carry_over: false,
            currency: BudgetCurrency::Usd,
            thresholds: BudgetThresholds::default(),
            source_digest: None,
            epics: vec![
                EpicBudgetEntry {
                    board_repo: None,
                    board_item: 17,
                    allocation_key: "ALLOC-17".to_owned(),
                    monthly_budget_cents: 10_000,
                    currency: None,
                    raise_approval: None,
                },
                EpicBudgetEntry {
                    board_repo: None,
                    board_item: 19,
                    allocation_key: "ALLOC-19".to_owned(),
                    monthly_budget_cents: 10_000,
                    currency: None,
                    raise_approval: None,
                },
            ],
            allocations: Vec::new(),
        };
        let eval_refused = evaluate_epic_budget(
            &budgets,
            "org/board",
            Some(&parsed_m5),
            "2026-11",
            "org/board",
            17,
        )
        .expect("epic 17 eval");
        assert_eq!(eval_refused.state, BudgetState::ModelBlocked);
        assert!(eval_refused.incomplete_spend);
        assert_eq!(eval_refused.effective_remaining_cents, 0);

        let eval_healthy = evaluate_epic_budget(
            &budgets,
            "org/board",
            Some(&parsed_m5),
            "2026-11",
            "org/board",
            19,
        )
        .expect("epic 19 eval");
        assert_eq!(eval_healthy.state, BudgetState::Ok);
        assert!(!eval_healthy.incomplete_spend);
        assert_eq!(eval_healthy.effective_remaining_cents, 9_500);

        // Inconsistent per-epic and top-level `complete` / `refusedCalls` must fail closed.
        let inconsistent_epic = m5_json.replace("\"complete\": false", "\"complete\": true");
        assert!(
            parse_and_validate_epic_spend_json(
                &inconsistent_epic,
                "kestrel-eu",
                BudgetCurrency::Usd
            )
            .is_err()
        );
        let inconsistent_top_complete =
            m5_json.replacen("\"complete\": false", "\"complete\": true", 1);
        assert!(
            parse_and_validate_epic_spend_json(
                &inconsistent_top_complete,
                "kestrel-eu",
                BudgetCurrency::Usd
            )
            .is_err()
        );
        let inconsistent_top_refused =
            m5_json.replacen("\"refusedCalls\": 3", "\"refusedCalls\": 1", 1);
        assert!(
            parse_and_validate_epic_spend_json(
                &inconsistent_top_refused,
                "kestrel-eu",
                BudgetCurrency::Usd
            )
            .is_err()
        );
        let bad_checked_at = m5_json.replace("2026-11-26T00:05:00Z", "not-a-timestamp");
        assert!(
            parse_and_validate_epic_spend_json(&bad_checked_at, "kestrel-eu", BudgetCurrency::Usd)
                .is_err()
        );

        // Non-ASCII multi-byte UTF-8 timestamps must return None (never panic on byte slicing).
        assert_eq!(parse_rfc3339_utc_epoch_secs("2026-11-26T00:00:éZ"), None);
        assert_eq!(parse_rfc3339_utc_epoch_secs("2026-11-26T00:00:00é"), None);
        assert_eq!(
            parse_rfc3339_utc_epoch_secs("2026-11-26T00:00:00+00:é"),
            None
        );
        let non_ascii_ts = m5_json.replace("2026-11-26T00:05:00Z", "2026-11-26T00:00:éZ");
        assert!(
            parse_and_validate_epic_spend_json(&non_ascii_ts, "kestrel-eu", BudgetCurrency::Usd)
                .is_err()
        );
    }
}
