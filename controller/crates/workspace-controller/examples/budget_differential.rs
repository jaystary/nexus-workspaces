//! Feature: WS-COST-6. Offline observation side of the publisher/consumer differential harness.

use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};
use workspace_controller::check::run_check;
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_model::budgets::{
    evaluate_epic_budget, is_spend_snapshot_fresh, parse_and_validate_epic_spend_json,
    parse_rfc3339_utc_epoch_secs, utc_month_from_epoch_secs, validate_budgets_value,
};
use workspace_model::declarations::TreeSide;
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;

#[derive(Deserialize)]
struct Case {
    base: PathBuf,
    head: PathBuf,
    mtd: Value,
    now: String,
    installation: String,
    board: String,
}

fn observe(case: Case) -> Result<Value, Box<dyn Error>> {
    let report = run_check(&CheckArgs {
        base: case.base,
        head: case.head.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })?;
    if !report.is_ok() {
        let codes: Vec<_> = report.findings.iter().map(|f| &f.code).collect();
        return Ok(json!({"declarationErrors": codes}));
    }
    let file = fs::read_to_string(case.head.join("budgets.yaml"))?;
    let (value, spans) = parse_strict_yaml_with_spans(&file)
        .map_err(|_| "strict parser disagrees with workspace-controller check")?;
    let (doc, _) = validate_budgets_value(&value, &spans, "budgets.yaml", TreeSide::Head);
    let budgets = doc
        .ok_or("budget validator disagrees with workspace-controller check")?
        .budgets;
    let raw = serde_json::to_string(&case.mtd)?;
    let Ok(snapshot) =
        parse_and_validate_epic_spend_json(&raw, &case.installation, budgets.currency)
    else {
        return Ok(json!({"snapshotRejected": true}));
    };
    let now = parse_rfc3339_utc_epoch_secs(&case.now).ok_or("invalid corpus observation time")?;
    let month = utc_month_from_epoch_secs(now);
    let mut decisions = Vec::new();
    for epic in &budgets.epics {
        let board = epic.board_repo.as_deref().unwrap_or(&case.board);
        let result = evaluate_epic_budget(
            &budgets,
            &case.board,
            Some(&snapshot),
            &month,
            board,
            epic.board_item,
        )
        .ok_or("missing declared epic")?;
        decisions.push(json!({
            "boardRepo": board,
            "boardItem": epic.board_item,
            "spentCents": result.spent_cents,
            "remainingCents": result.effective_remaining_cents,
            "incompleteSpend": result.incomplete_spend,
            "provisional": result.provisional,
            "state": result.state.as_str(),
        }));
    }
    Ok(json!({"fresh": is_spend_snapshot_fresh(&snapshot, now, 172_800), "decisions": decisions}))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let result = observe(serde_json::from_str(&line?)?)?;
        serde_json::to_writer(&mut output, &result)?;
        writeln!(output)?;
    }
    Ok(())
}
