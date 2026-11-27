//! Feature: WS-COST-6. Offline observation side of the publisher/consumer differential harness.

use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use workspace_controller::budget::{SuspendQuotaRecord, resolve_stream_budget_state};
use workspace_controller::check::run_check;
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_model::budgets::{
    DEFAULT_SPEND_MAX_AGE_SECS, evaluate_epic_budget, parse_and_validate_epic_spend_json,
    parse_rfc3339_utc_epoch_secs, spend_snapshot_freshness, utc_month_from_epoch_secs,
    validate_budgets_value,
};
use workspace_model::declarations::TreeSide;
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PriorSuspended {
    month: String,
    epic_cap_cents: u64,
    #[serde(default)]
    allocation_cap_cents: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    id: String,
    base: PathBuf,
    head: PathBuf,
    #[serde(default)]
    mtd: Option<Value>,
    now: String,
    installation: String,
    board: String,
    #[serde(default)]
    prior_suspended: Option<PriorSuspended>,
}

fn observe(case: &Case) -> Result<Map<String, Value>, Box<dyn Error>> {
    let report = run_check(&CheckArgs {
        base: case.base.clone(),
        head: case.head.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })?;
    if !report.is_ok() {
        let codes: Vec<_> = report.findings.iter().map(|f| &f.code).collect();
        let mut out = Map::new();
        out.insert("declarationErrors".to_owned(), json!(codes));
        return Ok(out);
    }
    let file = fs::read_to_string(case.head.join("budgets.yaml"))?;
    let (value, spans) = parse_strict_yaml_with_spans(&file)
        .map_err(|_| "strict parser disagrees with workspace-controller check")?;
    let (doc, _) = validate_budgets_value(&value, &spans, "budgets.yaml", TreeSide::Head);
    let budgets = doc
        .ok_or("budget validator disagrees with workspace-controller check")?
        .budgets;
    let (snapshot, snapshot_missing, snapshot_rejected) = match &case.mtd {
        None => (None, true, false),
        Some(mtd_val) => {
            let raw = serde_json::to_string(mtd_val)?;
            match parse_and_validate_epic_spend_json(&raw, &case.installation, budgets.currency) {
                Ok(snap) => (Some(snap), false, false),
                Err(_) => (None, false, true),
            }
        }
    };
    let now = parse_rfc3339_utc_epoch_secs(&case.now).ok_or("invalid corpus observation time")?;
    let month = utc_month_from_epoch_secs(now);
    let (fresh_for_month_turn, fresh_current_month) =
        spend_snapshot_freshness(snapshot.as_ref(), now, &month, DEFAULT_SPEND_MAX_AGE_SECS);
    let mut decisions = Vec::new();
    for epic in &budgets.epics {
        let board = epic.board_repo.as_deref().unwrap_or(&case.board);
        let result = evaluate_epic_budget(
            &budgets,
            &case.board,
            snapshot.as_ref(),
            &month,
            board,
            epic.board_item,
        )
        .ok_or("missing declared epic")?;
        let quota = case.prior_suspended.as_ref().map(|ps| SuspendQuotaRecord {
            month: ps.month.clone(),
            epic: format!("{board}#{}", epic.board_item),
            epic_cap_cents: ps.epic_cap_cents,
            allocation_cap_cents: ps.allocation_cap_cents,
            budget_quiesced: true,
        });
        let state = resolve_stream_budget_state(
            &result,
            &month,
            fresh_for_month_turn,
            fresh_current_month,
            quota.as_ref(),
        );
        decisions.push(json!({
            "boardRepo": board,
            "boardItem": epic.board_item,
            "spentCents": result.spent_cents,
            "remainingCents": result.effective_remaining_cents,
            "incompleteSpend": result.incomplete_spend,
            "provisional": result.provisional,
            "state": state.as_str(),
        }));
    }
    let mut out = Map::new();
    if snapshot_missing {
        out.insert("snapshotMissing".to_owned(), Value::Bool(true));
    }
    if snapshot_rejected {
        out.insert("snapshotRejected".to_owned(), Value::Bool(true));
    }
    out.insert("fresh".to_owned(), Value::Bool(fresh_for_month_turn));
    out.insert("decisions".to_owned(), Value::Array(decisions));
    Ok(out)
}

fn observe_line(line: &str) -> Value {
    let raw_id = serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "<unknown>".to_owned());
    match serde_json::from_str::<Case>(line) {
        Ok(case) => match observe(&case) {
            Ok(mut map) => {
                map.insert("id".to_owned(), Value::String(case.id));
                Value::Object(map)
            }
            Err(err) => json!({"id": case.id, "error": err.to_string()}),
        },
        Err(err) => json!({"id": raw_id, "error": format!("invalid request payload: {err}")}),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let result = observe_line(&line?);
        serde_json::to_writer(&mut output, &result)?;
        writeln!(output)?;
    }
    Ok(())
}
