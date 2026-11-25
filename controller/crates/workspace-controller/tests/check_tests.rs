//! Feature: WS4b
//!
//! Comprehensive offline `C` integration test suite for `workspace-controller check` (`WS4b`).
//!
//! Covers:
//! - Positive fixtures across both disjoint invented vocabularies (`nordwerk` and `suedlicht`, `W7`),
//!   Zentrale swap (`W18`), initial bootstrap PRs, and valid lifecycle/ring/access transitions.
//! - 100% parity against all 86 invalid declaration counter-examples in
//!   `fixtures/invalid/{installation,stream,tombstones}/`.
//! - Live parity with `charts/pins/vcluster-ring-defaults.yaml` (`U18`).
//! - Strict-YAML refusals (`name: no`, duplicate key, anchor, alias, merge key, multi-doc, directive)
//!   with exact line/column and stable codes (`D20`).
//! - Over 35 distinct cross-file and PR-diff refusal fixtures across `W2`, `W10`, `W15`, `W21`,
//!   `W31`, `W34`, `W35`, `W36`, `W38`, `W40`, and `U18`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers and assertions"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use workspace_controller::check::{CheckReport, CheckStatus, TreeSide, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_model::declarations::{
    validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;
use workspace_model::u18::U18Matrix;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn fixtures_dir() -> PathBuf {
    repo_root().join("fixtures")
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Copies only declaration files (`installation.yaml`, `tombstones.yaml`, `streams/*.yaml`)
/// from a fixture root into `dst`.
fn copy_declaration_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst.join("streams")).unwrap();
    fs::copy(src.join("installation.yaml"), dst.join("installation.yaml")).unwrap();
    fs::copy(src.join("tombstones.yaml"), dst.join("tombstones.yaml")).unwrap();
    for entry in fs::read_dir(src.join("streams")).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, dst.join("streams").join(entry.file_name())).unwrap();
        }
    }
}

struct PrFixture {
    root: PathBuf,
    base: PathBuf,
    head: PathBuf,
}

impl PrFixture {
    fn from_vocab(vocab: &str) -> Self {
        let root = temp_dir(&format!("ws4b-{vocab}"));
        let base = root.join("base");
        let head = root.join("head");
        let src = fixtures_dir().join(vocab);
        copy_declaration_tree(&src, &base);
        copy_declaration_tree(&src, &head);
        Self { root, base, head }
    }

    fn run(&self) -> CheckReport {
        run_check(&CheckArgs {
            base: self.base.clone(),
            head: self.head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap()
    }

    fn run_cli(&self, extra_args: &[&str]) -> (i32, CheckReport, String) {
        let bin = env!("CARGO_BIN_EXE_workspace-controller");
        let mut cmd = Command::new(bin);
        cmd.args([
            "check",
            "--base",
            self.base.to_str().unwrap(),
            "--head",
            self.head.to_str().unwrap(),
            "--format",
            "json",
        ]);
        cmd.args(extra_args);
        let out = cmd.output().unwrap();
        let code = out.status.code().unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let report: CheckReport = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "CLI output was not valid CheckReport JSON (exit={code}): {e}\nstdout={stdout}\nstderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (code, report, stdout)
    }

    fn replace_in_head(&self, rel: &str, from: &str, to: &str) {
        let p = self.head.join(rel);
        let raw = fs::read_to_string(&p).unwrap();
        assert!(raw.contains(from), "{rel} did not contain {from:?}");
        fs::write(&p, raw.replacen(from, to, 1)).unwrap();
    }

    fn replace_in_base(&self, rel: &str, from: &str, to: &str) {
        let p = self.base.join(rel);
        let raw = fs::read_to_string(&p).unwrap();
        assert!(raw.contains(from), "{rel} did not contain {from:?}");
        fs::write(&p, raw.replacen(from, to, 1)).unwrap();
    }
}

impl Drop for PrFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_refused(report: &CheckReport, expected_code: &str, expected_rule: &str) {
    assert_eq!(
        report.status,
        CheckStatus::Failed,
        "expected failure with code `{expected_code}`, but check passed!"
    );
    assert!(
        report.findings.iter().any(|f| f.code == expected_code
            && f.rule_ref == expected_rule
            && f.line >= 1
            && f.column >= 1),
        "expected finding ({expected_code}, {expected_rule}), got {:?}",
        report.findings
    );
}

#[test]
fn positive_fixtures_pass_for_both_disjoint_vocabularies_zentrale_swap_and_bootstrap() {
    // 1. Clean declaration-tree check for both disjoint vocabularies (nordwerk and suedlicht, W7).
    for vocab in ["nordwerk", "suedlicht"] {
        let pr = PrFixture::from_vocab(vocab);
        let report = pr.run();
        assert!(
            report.is_ok(),
            "valid fixture `{vocab}` failed check: {:?}",
            report.findings
        );
        assert_eq!(report.base_files_checked, 7);
        assert_eq!(report.head_files_checked, 7);
    }

    // 2. W18 Zentrale swap PR: replacing all 4 Zentrale services in installation.yaml passes.
    let swap_pr = PrFixture::from_vocab("nordwerk");
    fs::copy(
        fixtures_dir().join("nordwerk/zentrale-swap/installation.yaml"),
        swap_pr.head.join("installation.yaml"),
    )
    .unwrap();
    let (code, swap_report, _) = swap_pr.run_cli(&[]);
    assert_eq!(
        code, 0,
        "W18 Zentrale swap failed: {:?}",
        swap_report.findings
    );

    // 3. Initial bootstrap PR: empty base directory -> valid head with active + sleeping Streams.
    for vocab in ["nordwerk", "suedlicht"] {
        let tmp = temp_dir(&format!("ws4b-bootstrap-{vocab}"));
        let base = tmp.join("base");
        let head = tmp.join("head");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(head.join("streams")).unwrap();
        let src = fixtures_dir().join(vocab);
        fs::copy(
            src.join("installation.yaml"),
            head.join("installation.yaml"),
        )
        .unwrap();
        fs::copy(src.join("tombstones.yaml"), head.join("tombstones.yaml")).unwrap();
        // Copy one active and one sleeping Stream (valid initial states).
        if vocab == "nordwerk" {
            fs::copy(
                src.join("streams/versand.yaml"),
                head.join("streams/versand.yaml"),
            )
            .unwrap();
            fs::copy(
                src.join("streams/werkstatt.yaml"),
                head.join("streams/werkstatt.yaml"),
            )
            .unwrap();
        } else {
            fs::copy(
                src.join("streams/harbor-ops.yaml"),
                head.join("streams/harbor-ops.yaml"),
            )
            .unwrap();
            fs::copy(
                src.join("streams/lantern-dev.yaml"),
                head.join("streams/lantern-dev.yaml"),
            )
            .unwrap();
        }
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert!(
            report.is_ok(),
            "bootstrap PR for `{vocab}` failed: {:?}",
            report.findings
        );
        assert_eq!(report.base_files_checked, 0);
        assert_eq!(report.head_files_checked, 4);
        let _ = fs::remove_dir_all(&tmp);
    }

    // 4. Valid PR transitions on nordwerk: detached deletion + tombstone, gitops->admin, ring upgrade,
    //    usesKernel true->false while sleeping, active->draining, draining->sleeping.
    let valid_nw = PrFixture::from_vocab("nordwerk");
    // Delete detached `pruefstand` and add to tombstones.yaml.
    fs::remove_file(valid_nw.head.join("streams/pruefstand.yaml")).unwrap();
    let tomb = fs::read_to_string(valid_nw.head.join("tombstones.yaml")).unwrap();
    fs::write(
        valid_nw.head.join("tombstones.yaml"),
        format!("{tomb}  - pruefstand\n"),
    )
    .unwrap();
    // Upgrade `lagerplanung` access gitops -> admin, active -> draining.
    valid_nw.replace_in_head(
        "streams/lagerplanung.yaml",
        "access: gitops",
        "access: admin",
    );
    valid_nw.replace_in_head(
        "streams/lagerplanung.yaml",
        "lifecycle: active",
        "lifecycle: draining",
    );
    // Transition `abrechnung` draining -> sleeping (K4 runs in WS8b).
    valid_nw.replace_in_head(
        "streams/abrechnung.yaml",
        "lifecycle: draining",
        "lifecycle: sleeping",
    );
    // Upgrade ring 1 from vCluster 0.37.7 / kubernetesVersion 1.35.10 -> vCluster 0.38.0 / 1.36.6
    // (canary ring 0 is already on 0.38.0 / 1.36.6; matching images.kubernetes tag updated too).
    valid_nw.replace_in_head("installation.yaml", "vcluster:0.37.7@", "vcluster:0.38.0@");
    valid_nw.replace_in_head(
        "installation.yaml",
        "vcluster-oss:0.37.7@",
        "vcluster-oss:0.38.0@",
    );
    valid_nw.replace_in_head(
        "installation.yaml",
        "kubernetesVersion: 1.35.10",
        "kubernetesVersion: 1.36.6",
    );
    valid_nw.replace_in_head(
        "installation.yaml",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:1.35.10@",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:v1.36.6@",
    );
    let r = valid_nw.run();
    assert!(r.is_ok(), "valid nordwerk PR failed: {:?}", r.findings);

    // 5. Valid PR transitions on suedlicht: delete detached `anchor-old` + tombstone, move `harbor-ops`
    //    from ring 1 (1.34.13) up to ring 0 (1.36.6), `beacon-lab` (usesKernel: false) active -> sleeping.
    let valid_sl = PrFixture::from_vocab("suedlicht");
    fs::remove_file(valid_sl.head.join("streams/anchor-old.yaml")).unwrap();
    let tomb_sl = fs::read_to_string(valid_sl.head.join("tombstones.yaml")).unwrap();
    fs::write(
        valid_sl.head.join("tombstones.yaml"),
        format!("{tomb_sl}  - anchor-old\n"),
    )
    .unwrap();
    valid_sl.replace_in_head("streams/harbor-ops.yaml", "ring: 1", "ring: 0");
    valid_sl.replace_in_head(
        "streams/beacon-lab.yaml",
        "lifecycle: active",
        "lifecycle: sleeping",
    );
    let r_sl = valid_sl.run();
    assert!(
        r_sl.is_ok(),
        "valid suedlicht PR failed: {:?}",
        r_sl.findings
    );
}

#[test]
fn u18_matrix_matches_charts_pins_vcluster_ring_defaults_and_enforces_host_minor() {
    let pins_path = repo_root().join("charts/pins/vcluster-ring-defaults.yaml");
    let pins_text = fs::read_to_string(&pins_path).unwrap();
    let parsed_pins = U18Matrix::from_strict_yaml(&pins_text).unwrap();
    assert_eq!(
        parsed_pins,
        U18Matrix::default_pins(),
        "embedded U18 default matrix drifted from charts/pins/vcluster-ring-defaults.yaml"
    );

    let pr = PrFixture::from_vocab("suedlicht");
    for host_minor in ["1.34", "1.35", "1.36"] {
        let (code, rep, _) = pr.run_cli(&[
            "--u18-matrix",
            pins_path.to_str().unwrap(),
            "--host-k8s-minor",
            host_minor,
        ]);
        assert_eq!(
            code, 0,
            "expected pass with --u18-matrix and host {host_minor}: {:?}",
            rep.findings
        );
    }

    // Canary ring 0 (vCluster 0.38.0 / k8s 1.36.6) + ring 1 (vCluster 0.37.7 / k8s 1.35.10)
    // passes U18 across host Kubernetes 1.34, 1.35, and 1.36; moving a Stream from ring 1 up to
    // ring 0 passes, while moving a Stream from ring 0 down to ring 1 is refused (W40).
    let nw_upgrade = PrFixture::from_vocab("nordwerk");
    nw_upgrade.replace_in_head("streams/lagerplanung.yaml", "ring: 1", "ring: 0");
    for host_minor in ["1.34", "1.35", "1.36"] {
        let (code, rep, _) = nw_upgrade.run_cli(&[
            "--u18-matrix",
            pins_path.to_str().unwrap(),
            "--host-k8s-minor",
            host_minor,
        ]);
        assert_eq!(
            code, 0,
            "expected nordwerk ring 1 -> ring 0 (0.37.7 -> 0.38.0) upgrade pass on host {host_minor}: {:?}",
            rep.findings
        );
    }
    let nw_downgrade = PrFixture::from_vocab("nordwerk");
    nw_downgrade.replace_in_head("streams/versand.yaml", "ring: 0", "ring: 1");
    assert_refused(&nw_downgrade.run(), "stream-ring-version-downgrade", "W40");

    // Unsupported host minor -> exit 1 with ring-k8s-version-not-admitted.
    let (code_bad_host, rep_bad_host, _) = pr.run_cli(&[
        "--u18-matrix",
        pins_path.to_str().unwrap(),
        "--host-k8s-minor",
        "1.33",
    ]);
    assert_eq!(code_bad_host, 1);
    assert_refused(&rep_bad_host, "ring-k8s-version-not-admitted", "U18");

    // Malformed --host-k8s-minor or missing --u18-matrix -> exit 2 (tool invocation error).
    let bin = env!("CARGO_BIN_EXE_workspace-controller");
    let bad_flag = Command::new(bin)
        .args([
            "check",
            "--base",
            pr.base.to_str().unwrap(),
            "--head",
            pr.head.to_str().unwrap(),
            "--host-k8s-minor",
            "not-a-version",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));

    let missing_u18 = Command::new(bin)
        .args([
            "check",
            "--base",
            pr.base.to_str().unwrap(),
            "--head",
            pr.head.to_str().unwrap(),
            "--u18-matrix",
            pr.root.join("no-such-matrix.yaml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing_u18.status.code(), Some(2));
}

fn expected_schema_code_for_invalid_fixture(category: &str, fname: &str) -> &'static str {
    match (category, fname) {
        // installation (58)
        ("installation", "extra-top-level-property.yaml")
        | ("installation", "extra-installation-property.yaml")
        | ("installation", "task-budget-field.yaml")
        | ("installation", "price-field-in-usage-kinds.yaml")
        | ("installation", "gateway-extra-property.yaml")
        | ("installation", "pools-controlplane-tolerations-unknown-field.yaml") => {
            "schema-unknown-field"
        }
        ("installation", "bad-schema-version.yaml")
        | ("installation", "invalid-cni-policy-kind.yaml")
        | ("installation", "invalid-provisioner.yaml")
        | ("installation", "invalid-usage-kind-cpu-unit.yaml")
        | ("installation", "invalid-usage-kind-own-node-unit.yaml") => "schema-invalid-const",
        ("installation", "factory-name-31-chars.yaml")
        | ("installation", "identity-missing-group-scheme-placeholder.yaml")
        | ("installation", "identity-workload-subject-kube-system.yaml")
        | ("installation", "gateway-identity-token-path-traversal.yaml")
        | ("installation", "identity-ca-private-key.yaml")
        | ("installation", "identity-ca-malformed-pem.yaml")
        | ("installation", "identity-login-redirect-wildcard.yaml")
        | ("installation", "identity-login-redirect-http-nonloopback.yaml")
        | ("installation", "bad-image-digest.yaml")
        | ("installation", "bad-chart-ref-no-digest.yaml")
        | ("installation", "bad-chart-ref-no-version.yaml")
        | ("installation", "invalid-ring-key.yaml")
        | ("installation", "core-service-leading-digit.yaml")
        | ("installation", "bad-cidr.yaml")
        | ("installation", "bad-spiffe-id.yaml")
        | ("installation", "declassification-stream-36-chars.yaml")
        | ("installation", "entry-domain-over-214-chars.yaml")
        | ("installation", "gateway-bad-hosted-backend.yaml")
        | ("installation", "pools-own-sandboxed-families-invalid-name.yaml")
        | ("installation", "pools-controlplane-tolerations-empty-key.yaml") => {
            "schema-invalid-format"
        }
        ("installation", "identity-login-redirect-duplicate.yaml")
        | ("installation", "pools-own-sandboxed-families-duplicate.yaml")
        | ("installation", "pools-controlplane-tolerations-duplicate.yaml") => {
            "schema-duplicate-item"
        }
        ("installation", "identity-both-incluster-and-cidrs.yaml")
        | ("installation", "identity-neither-incluster-nor-cidrs.yaml")
        | ("installation", "identity-service-without-podselector.yaml") => {
            "schema-identity-target-invalid"
        }
        ("installation", "host-cidrs-mode-empty-cidrs.yaml")
        | ("installation", "empty-pod-selector.yaml")
        | ("installation", "pools-own-sandboxed-families-empty.yaml")
        | ("installation", "pools-controlplane-tolerations-empty.yaml") => {
            "schema-empty-collection"
        }
        ("installation", "host-cidrs-mode-missing-cidrs.yaml")
        | ("installation", "host-cidrs-mode-missing-port.yaml")
        | ("installation", "host-missing-cni-policy-kind.yaml")
        | ("installation", "missing-coredns-image.yaml")
        | ("installation", "gateway-missing-token-limit-service.yaml")
        | ("installation", "pools-controlplane-tolerations-missing-key.yaml")
        | ("installation", "pools-controlplane-tolerations-equal-missing-value.yaml") => {
            "schema-missing-field"
        }
        ("installation", "host-cnientity-with-cidrs.yaml")
        | ("installation", "host-cnientity-with-port.yaml") => "schema-host-egress-invalid",
        ("installation", "negative-model-tokens.yaml")
        | ("installation", "zero-snapshot-interval.yaml")
        | ("installation", "gateway-token-limit-service-bad-port.yaml")
        | ("installation", "pools-own-sandboxed-families-over-16.yaml")
        | ("installation", "pools-controlplane-tolerations-over-8.yaml") => "schema-out-of-range",
        ("installation", "pools-own-sandboxed-nested-virt-string.yaml") => "schema-invalid-type",
        ("installation", "pools-controlplane-tolerations-invalid-effect.yaml") => {
            "schema-invalid-enum"
        }
        ("installation", "pools-controlplane-tolerations-exists-with-value.yaml") => {
            "schema-toleration-invalid"
        }
        // stream (31)
        ("stream", "extra-top-level-property.yaml")
        | ("stream", "extra-stream-property.yaml")
        | ("stream", "stream-factory-field.yaml")
        | ("stream", "task-budget-field.yaml")
        | ("stream", "price-field.yaml") => "schema-unknown-field",
        ("stream", "bad-schema-version.yaml") => "schema-invalid-const",
        ("stream", "name-36-chars.yaml")
        | ("stream", "name-empty.yaml")
        | ("stream", "name-leading-digit.yaml")
        | ("stream", "name-leading-hyphen.yaml")
        | ("stream", "name-trailing-hyphen.yaml")
        | ("stream", "name-trailing-newline.yaml")
        | ("stream", "name-uppercase.yaml")
        | ("stream", "offer-service-58-chars.yaml")
        | ("stream", "offer-service-leading-digit.yaml")
        | ("stream", "bad-output-data-class.yaml")
        | ("stream", "reach-stream-36-chars.yaml")
        | ("stream", "reach-service-58-chars.yaml")
        | ("stream", "delivery-path-traversal.yaml") => "schema-invalid-format",
        ("stream", "offer-port-zero.yaml")
        | ("stream", "offer-port-out-of-range.yaml")
        | ("stream", "negative-model-tokens.yaml")
        | ("stream", "negative-ring.yaml") => "schema-out-of-range",
        ("stream", "invalid-lifecycle.yaml")
        | ("stream", "invalid-access.yaml")
        | ("stream", "invalid-pool.yaml")
        | ("stream", "invalid-runtime.yaml") => "schema-invalid-enum",
        ("stream", "missing-offers.yaml")
        | ("stream", "missing-reaches.yaml")
        | ("stream", "missing-ring.yaml") => "schema-missing-field",
        ("stream", "uses-kernel-string.yaml") => "schema-invalid-type",
        // tombstones (6)
        ("tombstones", "bad-schema-version.yaml") => "schema-invalid-const",
        ("tombstones", "duplicate-tombstones.yaml") => "schema-duplicate-item",
        ("tombstones", "extra-property.yaml") => "schema-unknown-field",
        ("tombstones", "invalid-dns-label.yaml")
        | ("tombstones", "name-36-chars.yaml")
        | ("tombstones", "name-leading-digit.yaml") => "schema-invalid-format",
        other => panic!("unmapped invalid fixture {other:?}"),
    }
}

#[test]
fn exact_schema_parity_rejects_all_95_invalid_declaration_fixtures() {
    let invalid_root = fixtures_dir().join("invalid");
    let categories = [
        ("installation", 58usize),
        ("stream", 31usize),
        ("tombstones", 6usize),
    ];

    let mut total_checked = 0usize;
    for (category, expected_count) in categories {
        let mut files: Vec<PathBuf> = fs::read_dir(invalid_root.join(category))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yaml"))
            .collect();
        files.sort();
        assert_eq!(
            files.len(),
            expected_count,
            "unexpected fixture count in fixtures/invalid/{category}"
        );

        for path in files {
            total_checked += 1;
            let fname = path.file_name().unwrap().to_str().unwrap();
            let raw = fs::read_to_string(&path).unwrap();
            let expected_code = expected_schema_code_for_invalid_fixture(category, fname);

            // 1. Direct single-file strict-YAML + schema validator check asserting the exact
            //    intended schema finding code (never masked by U18 or cross-file rules).
            match parse_strict_yaml_with_spans(&raw) {
                Err(yaml_err) => {
                    // `price-field-in-usage-kinds.yaml` has unquoted `priceUsd: 0.05` which strict-YAML refuses;
                    // verify it ALSO fails schema-unknown-field (`W21`) when scalar is integer.
                    assert_eq!(
                        fname, "price-field-in-usage-kinds.yaml",
                        "unexpected strict-YAML parse failure on {category}/{fname}: {yaml_err}"
                    );
                    let int_variant = raw.replace("priceUsd: 0.05", "priceUsd: 5");
                    let (val, spans) = parse_strict_yaml_with_spans(&int_variant).unwrap();
                    let (doc, findings) = validate_installation_value(
                        &val,
                        &spans,
                        "installation.yaml",
                        TreeSide::Head,
                    );
                    assert!(doc.is_none());
                    assert!(
                        findings
                            .iter()
                            .any(|f| f.code == expected_code && f.rule_ref == "W21"),
                        "expected {expected_code} (W21) rejection for priceUsd, got {findings:?}"
                    );
                }
                Ok((val, spans)) => {
                    let (accepted, findings) = match category {
                        "installation" => {
                            let (d, f) = validate_installation_value(
                                &val,
                                &spans,
                                "installation.yaml",
                                TreeSide::Head,
                            );
                            (d.is_some(), f)
                        }
                        "stream" => {
                            let (d, f) = validate_stream_value(
                                &val,
                                &spans,
                                "streams/fixture.yaml",
                                TreeSide::Head,
                            );
                            (d.is_some(), f)
                        }
                        "tombstones" => {
                            let (d, f) = validate_tombstones_value(
                                &val,
                                &spans,
                                "tombstones.yaml",
                                TreeSide::Head,
                            );
                            (d.is_some(), f)
                        }
                        _ => panic!("unknown category"),
                    };
                    assert!(
                        !accepted && !findings.is_empty(),
                        "PARITY FAILURE: invalid fixture `fixtures/invalid/{category}/{fname}` was accepted!"
                    );
                    assert!(
                        findings.iter().any(|f| f.code == expected_code),
                        "fixture `fixtures/invalid/{category}/{fname}` failed with wrong code: expected `{expected_code}`, got {findings:?}"
                    );
                }
            }

            // 2. End-to-end `workspace-controller check` CLI refusal check.
            let pr = PrFixture::from_vocab("nordwerk");
            match category {
                "installation" => fs::write(pr.head.join("installation.yaml"), &raw).unwrap(),
                "stream" => fs::write(pr.head.join("streams/lagerplanung.yaml"), &raw).unwrap(),
                "tombstones" => fs::write(pr.head.join("tombstones.yaml"), &raw).unwrap(),
                _ => panic!("unknown category"),
            }
            let (exit_code, report, _) = pr.run_cli(&[]);
            assert_eq!(
                exit_code, 1,
                "CLI did not exit 1 for fixtures/invalid/{category}/{fname}: {report:?}"
            );
            assert_eq!(report.status, CheckStatus::Failed);
        }
    }
    assert_eq!(total_checked, 95);

    // 3. Positive schema boundary corpus (exact max lengths and boundary values must pass).
    let pr_boundary = PrFixture::from_vocab("nordwerk");
    let max_factory = format!("f{}z", "a".repeat(28)); // 30 chars
    let max_stream = format!("a{}9", "b".repeat(33)); // 35 chars RFC 1035
    let max_offer_svc = format!("s{}0", "t".repeat(55)); // 57 chars RFC 1035
    let fit_reach_svc = format!("r{}1", "q".repeat(25)); // 27 chars -> 35 + 1 + 27 = 63 chars!
    pr_boundary.replace_in_head(
        "installation.yaml",
        "factory: nordwerk",
        &format!("factory: {max_factory}"),
    );
    pr_boundary.replace_in_head("installation.yaml", "cpu: 500m", "cpu: \"0.50\"");
    let offering = format!(
        "schema: workspaces/v1\nstream:\n  name: {max_stream}\n  lifecycle: active\n  size: small\n  pool: shared\n  runtime: default\n  access: gitops\n  usesKernel: false\n  dataClass: normal\n  modelTokensPerDay: 0\n  offers:\n    - namespace: ns-a\n      service: {max_offer_svc}\n      port: 65535\n    - namespace: ns-b\n      service: {fit_reach_svc}\n      port: 1\n  reaches: []\n  ring: 1\n  boardItem: 1\n"
    );
    let reaching = format!(
        "schema: workspaces/v1\nstream:\n  name: consumer-a\n  lifecycle: sleeping\n  size: small\n  pool: shared\n  runtime: default\n  access: gitops\n  usesKernel: false\n  dataClass: normal\n  modelTokensPerDay: 4294967295\n  offers: []\n  reaches:\n    - stream: {max_stream}\n      service: {fit_reach_svc}\n      port: 1\n  ring: 1\n  boardItem: 1\n"
    );
    fs::write(
        pr_boundary.head.join(format!("streams/{max_stream}.yaml")),
        offering,
    )
    .unwrap();
    fs::write(pr_boundary.head.join("streams/consumer-a.yaml"), reaching).unwrap();
    let boundary_rep = pr_boundary.run();
    assert!(
        boundary_rep.is_ok(),
        "valid boundary corpus failed check: {:?}",
        boundary_rep.findings
    );

    // 4. W11 / D22: when installation.core is present, modelTokensPerDay > u32::MAX (4294967295)
    //    must be rejected at PR check time so check never passes caps that charts/boundary rejects.
    let pr_u32 = PrFixture::from_vocab("nordwerk");
    pr_u32.replace_in_head(
        "streams/lagerplanung.yaml",
        "modelTokensPerDay: 2000000",
        "modelTokensPerDay: 4294967296",
    );
    let u32_rep = pr_u32.run();
    assert_eq!(u32_rep.status, CheckStatus::Failed);
    assert!(
        u32_rep
            .findings
            .iter()
            .any(|f| f.code == "gateway-token-cap-exceeds-u32"),
        "expected gateway-token-cap-exceeds-u32 finding, got {:?}",
        u32_rep.findings
    );
}

#[test]
fn strict_yaml_refusals_emit_line_column_and_stable_codes() {
    // 1. Ambiguous YAML 1.1 scalar `name: no` with exact line/column.
    let pr_no = PrFixture::from_vocab("nordwerk");
    pr_no.replace_in_head(
        "streams/lagerplanung.yaml",
        "name: lagerplanung",
        "name: no",
    );
    let (code, rep, _) = pr_no.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-ambiguous-scalar", "D20");
    let f = rep
        .findings
        .iter()
        .find(|f| f.code == "yaml-ambiguous-scalar")
        .unwrap();
    assert_eq!(f.path, "streams/lagerplanung.yaml");
    assert_eq!(f.line, 3);
    assert_eq!(f.column, 9);

    // 2. Duplicate mapping key with exact line/column.
    let pr_dup = PrFixture::from_vocab("suedlicht");
    pr_dup.replace_in_head(
        "streams/harbor-ops.yaml",
        "  ring: 1",
        "  ring: 1\n  ring: 0",
    );
    let (code, rep, _) = pr_dup.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-duplicate-key", "D20");
    let dup_f = rep
        .findings
        .iter()
        .find(|f| f.code == "yaml-duplicate-key")
        .unwrap();
    assert_eq!(dup_f.path, "streams/harbor-ops.yaml");
    assert!(dup_f.line > 1);
    assert_eq!(dup_f.column, 3);

    // 3. Anchor forbidden.
    let pr_anchor = PrFixture::from_vocab("nordwerk");
    pr_anchor.replace_in_head("streams/werkstatt.yaml", "pool: own", "pool: &p own");
    let (code, rep, _) = pr_anchor.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-anchor-forbidden", "D20");

    // 4. Alias forbidden.
    let pr_alias = PrFixture::from_vocab("nordwerk");
    pr_alias.replace_in_head("streams/werkstatt.yaml", "pool: own", "pool: *p");
    let (code, rep, _) = pr_alias.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-alias-forbidden", "D20");

    // 5. Merge key `<<` forbidden.
    let pr_merge = PrFixture::from_vocab("suedlicht");
    pr_merge.replace_in_head("tombstones.yaml", "tombstones:", "<<: extra\ntombstones:");
    let (code, rep, _) = pr_merge.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-merge-key-forbidden", "D20");

    // 6. Multi-document YAML forbidden.
    let pr_multi = PrFixture::from_vocab("nordwerk");
    let cur = fs::read_to_string(pr_multi.head.join("tombstones.yaml")).unwrap();
    fs::write(
        pr_multi.head.join("tombstones.yaml"),
        format!("{cur}\n---\nschema: workspaces/v1\n"),
    )
    .unwrap();
    let (code, rep, _) = pr_multi.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-multi-document-forbidden", "D20");

    // 7. `%YAML 1.1` directive forbidden.
    let pr_dir = PrFixture::from_vocab("suedlicht");
    let cur = fs::read_to_string(pr_dir.head.join("tombstones.yaml")).unwrap();
    fs::write(
        pr_dir.head.join("tombstones.yaml"),
        format!("%YAML 1.1\n---\n{cur}"),
    )
    .unwrap();
    let (code, rep, _) = pr_dir.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "yaml-syntax-error", "D20");
}

#[test]
fn w2_names_tombstones_and_deletion_refusal_fixtures() {
    // 1. Filename mismatch (`streams/wrong-file.yaml` containing `name: werkstatt`).
    let pr = PrFixture::from_vocab("nordwerk");
    fs::rename(
        pr.head.join("streams/werkstatt.yaml"),
        pr.head.join("streams/wrong-file.yaml"),
    )
    .unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-filename-mismatch", "W2");

    // 2. Duplicate stream name across two files.
    let pr = PrFixture::from_vocab("suedlicht");
    fs::copy(
        pr.head.join("streams/lantern-dev.yaml"),
        pr.head.join("streams/lantern-dup.yaml"),
    )
    .unwrap();
    let rep = pr.run();
    assert_refused(&rep, "duplicate-stream-name", "W2");
    assert_refused(&rep, "stream-filename-mismatch", "W2");

    // 3. Tombstone name reuse (creating `alt-archiv` in nordwerk).
    let pr = PrFixture::from_vocab("nordwerk");
    let reused = fs::read_to_string(pr.head.join("streams/werkstatt.yaml"))
        .unwrap()
        .replace("name: werkstatt", "name: alt-archiv");
    fs::write(pr.head.join("streams/alt-archiv.yaml"), reused).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-name-tombstoned", "W2");

    // 4. Tombstone removal between base and head (suedlicht removes `old-harbor`).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head("tombstones.yaml", "  - old-harbor\n", "");
    let rep = pr.run();
    assert_refused(&rep, "tombstone-removed", "W2");

    // 5. In-place rename inside same filename (`streams/werkstatt.yaml` changes `name`).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/werkstatt.yaml",
        "name: werkstatt",
        "name: werkstatt-v2",
    );
    let rep = pr.run();
    assert_refused(&rep, "stream-rename-forbidden", "W2");
    assert_refused(&rep, "stream-filename-mismatch", "W2");

    // 6. Deleting an `active` Stream refused (not detached).
    let pr = PrFixture::from_vocab("nordwerk");
    fs::remove_file(pr.head.join("streams/versand.yaml")).unwrap();
    let tomb = fs::read_to_string(pr.head.join("tombstones.yaml")).unwrap();
    fs::write(
        pr.head.join("tombstones.yaml"),
        format!("{tomb}  - versand\n"),
    )
    .unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-delete-not-detached", "W36");

    // 7. Deleting a `sleeping` Stream refused (not detached).
    let pr = PrFixture::from_vocab("suedlicht");
    fs::remove_file(pr.head.join("streams/lantern-dev.yaml")).unwrap();
    let tomb = fs::read_to_string(pr.head.join("tombstones.yaml")).unwrap();
    fs::write(
        pr.head.join("tombstones.yaml"),
        format!("{tomb}  - lantern-dev\n"),
    )
    .unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-delete-not-detached", "W36");

    // 8. Deleting a `draining` Stream refused (not detached).
    let pr = PrFixture::from_vocab("suedlicht");
    fs::remove_file(pr.head.join("streams/compass-dr.yaml")).unwrap();
    let tomb = fs::read_to_string(pr.head.join("tombstones.yaml")).unwrap();
    fs::write(
        pr.head.join("tombstones.yaml"),
        format!("{tomb}  - compass-dr\n"),
    )
    .unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-delete-not-detached", "W36");

    // 9. Deleting a `detached` Stream without adding its name to `tombstones.yaml`.
    let pr = PrFixture::from_vocab("nordwerk");
    fs::remove_file(pr.head.join("streams/pruefstand.yaml")).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "stream-delete-missing-tombstone", "W2");

    // 10. Deleting `tombstones.yaml` refused.
    let pr = PrFixture::from_vocab("suedlicht");
    fs::remove_file(pr.head.join("tombstones.yaml")).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "missing-tombstones-file", "W2");

    // 11. Invalid `.yml` extension, dot-prefixed hidden Stream file (H1 bypass guard), and
    //     subdirectory inside `streams/`.
    let pr = PrFixture::from_vocab("nordwerk");
    fs::copy(
        pr.head.join("streams/werkstatt.yaml"),
        pr.head.join("streams/extra.yml"),
    )
    .unwrap();
    fs::copy(
        pr.head.join("streams/versand.yaml"),
        pr.head.join("streams/.hidden.yaml"),
    )
    .unwrap();
    fs::create_dir_all(pr.head.join("streams/nested")).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "invalid-stream-filename", "W2");
    assert_refused(&rep, "unexpected-stream-entry", "W2");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == "invalid-stream-filename" && f.path == "streams/.hidden.yaml"),
        "dot-prefixed file inside streams/ must be explicitly refused, got {:?}",
        rep.findings
    );
}

#[test]
fn lifecycle_uses_kernel_and_w15_access_ratchet_refusal_fixtures() {
    // 12. New Stream directly in `draining`.
    let pr = PrFixture::from_vocab("nordwerk");
    let new_s = fs::read_to_string(pr.head.join("streams/werkstatt.yaml"))
        .unwrap()
        .replace("name: werkstatt", "name: neu-drain")
        .replace("lifecycle: sleeping", "lifecycle: draining")
        .replace("size: large", "size: small");
    fs::write(pr.head.join("streams/neu-drain.yaml"), new_s).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-invalid-initial-state", "W35");

    // 13. New Stream directly in `detached`.
    let pr = PrFixture::from_vocab("suedlicht");
    let new_s = fs::read_to_string(pr.head.join("streams/lantern-dev.yaml"))
        .unwrap()
        .replace("name: lantern-dev", "name: new-det")
        .replace("lifecycle: sleeping", "lifecycle: detached")
        .replace("size: xl", "size: compact");
    fs::write(pr.head.join("streams/new-det.yaml"), new_s).unwrap();
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-invalid-initial-state", "W35");

    // 14. `active -> sleeping` on `usesKernel: true` Stream (W34).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/lagerplanung.yaml",
        "lifecycle: active",
        "lifecycle: sleeping",
    );
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-transition-forbidden", "W34");

    // 15. `active -> detached` on `usesKernel: true` Stream (W34).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/harbor-ops.yaml",
        "lifecycle: active",
        "lifecycle: detached",
    );
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-transition-forbidden", "W34");

    // 16. `usesKernel: true -> false` while `active` (drain bypass attempt, W34).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/lagerplanung.yaml",
        "usesKernel: true",
        "usesKernel: false",
    );
    let rep = pr.run();
    assert_refused(&rep, "uses-kernel-disable-requires-stopped", "W34");

    // 17. `usesKernel: true -> false` while `draining` (drain bypass attempt, W34).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/compass-dr.yaml",
        "usesKernel: true",
        "usesKernel: false",
    );
    let rep = pr.run();
    assert_refused(&rep, "uses-kernel-disable-requires-stopped", "W34");

    // 18. `usesKernel: false -> true` while leaving `draining` to `sleeping` (W34).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_base(
        "streams/compass-dr.yaml",
        "usesKernel: true",
        "usesKernel: false",
    );
    pr.replace_in_head(
        "streams/compass-dr.yaml",
        "lifecycle: draining",
        "lifecycle: sleeping",
    );
    let rep = pr.run();
    assert_refused(&rep, "uses-kernel-enable-during-drain-exit", "W34");

    // 19. `sleeping -> draining` forbidden.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/werkstatt.yaml",
        "lifecycle: sleeping",
        "lifecycle: draining",
    );
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-transition-forbidden", "W35");

    // 20. `detached -> sleeping` and `detached -> draining` forbidden.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/anchor-old.yaml",
        "lifecycle: detached",
        "lifecycle: sleeping",
    );
    let rep = pr.run();
    assert_refused(&rep, "lifecycle-transition-forbidden", "W35");

    let pr2 = PrFixture::from_vocab("nordwerk");
    pr2.replace_in_head(
        "streams/pruefstand.yaml",
        "lifecycle: detached",
        "lifecycle: draining",
    );
    let rep2 = pr2.run();
    assert_refused(&rep2, "lifecycle-transition-forbidden", "W35");

    // 21. W15 access ratchet: `admin -> gitops` refused on both vocabularies.
    let pr_nw = PrFixture::from_vocab("nordwerk");
    pr_nw.replace_in_head("streams/versand.yaml", "access: admin", "access: gitops");
    assert_refused(&pr_nw.run(), "access-downgrade-forbidden", "W15");

    let pr_sl = PrFixture::from_vocab("suedlicht");
    pr_sl.replace_in_head("streams/beacon-lab.yaml", "access: admin", "access: gitops");
    assert_refused(&pr_sl.run(), "access-downgrade-forbidden", "W15");
}

#[test]
fn w40_rings_and_u18_version_monotonicity_refusal_fixtures() {
    // 22. Lowering rings[r].kubernetesVersion (including numeric semver 1.35.10 -> 1.35.9!).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "installation.yaml",
        "kubernetesVersion: 1.35.10",
        "kubernetesVersion: 1.35.9",
    );
    pr.replace_in_head(
        "installation.yaml",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:1.35.10@",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:1.35.9@",
    );
    let rep = pr.run();
    assert_refused(&rep, "ring-version-downgrade", "W40");

    // 22b. Mismatched `images.kubernetes` tag vs declared `kubernetesVersion` (prevents silent image downgrade).
    let pr_img_drift = PrFixture::from_vocab("nordwerk");
    pr_img_drift.replace_in_head(
        "installation.yaml",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:1.35.10@",
        "kubernetes: registry.nordwerk.example.org/mirror/loft-sh/kubernetes:1.34.13@",
    );
    assert_refused(
        &pr_img_drift.run(),
        "ring-k8s-image-version-mismatch",
        "W40",
    );

    // 22c. Un-admitted vCluster chart version outside the U18 matrix.
    let pr_vc_ver = PrFixture::from_vocab("suedlicht");
    pr_vc_ver.replace_in_head(
        "installation.yaml",
        "vcluster:0.38.0@sha256:",
        "vcluster:0.20.0@sha256:",
    );
    assert_refused(
        &pr_vc_ver.run(),
        "ring-vcluster-version-not-admitted",
        "U18",
    );

    // 23. Moving Stream to a ring with lower kubernetesVersion (suedlicht ring 0 1.36.6 -> ring 1 1.34.13).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head("streams/beacon-lab.yaml", "ring: 0", "ring: 1");
    let rep = pr.run();
    assert_refused(&rep, "stream-ring-version-downgrade", "W40");

    // 24. Unknown Stream ring reference.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head("streams/lagerplanung.yaml", "ring: 1", "ring: 9");
    let rep = pr.run();
    assert_refused(&rep, "unknown-stream-ring", "W40");

    // 25. Ring kubernetesVersion outside U18 admitted matrix (1.37.0 or 1.33.4).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "installation.yaml",
        "kubernetesVersion: 1.36.6",
        "kubernetesVersion: 1.37.0",
    );
    pr.replace_in_head(
        "installation.yaml",
        "kubernetes: mirror.suedlicht.example.net/library/kubernetes:1.36.6@",
        "kubernetes: mirror.suedlicht.example.net/library/kubernetes:1.37.0@",
    );
    let rep = pr.run();
    assert_refused(&rep, "ring-k8s-version-not-admitted", "U18");
}

#[test]
fn w38_capacity_offers_reaches_and_declassification_refusal_fixtures() {
    // 26. CPU capacity sum exceeded (nordwerk active+draining+sleeping = 44 CPU; lower cap to 43).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head("installation.yaml", "cpu: \"64\"", "cpu: \"43\"");
    let rep = pr.run();
    assert_refused(&rep, "capacity-cpu-exceeded", "W38");

    // Positive control: exact capacity boundary (44 CPU, 88Gi) PASSES even though detached `pruefstand`
    // is size `small` (+2 CPU, +4Gi) — proving detached Streams are excluded from capacity sum!
    let pr_exact = PrFixture::from_vocab("nordwerk");
    pr_exact.replace_in_head("installation.yaml", "cpu: \"64\"", "cpu: \"44\"");
    pr_exact.replace_in_head("installation.yaml", "memory: 128Gi", "memory: 88Gi");
    let rep_exact = pr_exact.run();
    assert!(
        rep_exact.is_ok(),
        "exact capacity excluding detached Stream should pass: {:?}",
        rep_exact.findings
    );

    // 27. Memory capacity sum exceeded (suedlicht active+draining+sleeping = 120Gi; lower cap to 119.5Gi).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head("installation.yaml", "memory: 256Gi", "memory: 119.5Gi");
    let rep = pr.run();
    assert_refused(&rep, "capacity-memory-exceeded", "W38");

    // 28. Unknown Stream size and unknown Stream dataClass.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head("streams/werkstatt.yaml", "size: large", "size: mega");
    pr.replace_in_head(
        "streams/werkstatt.yaml",
        "dataClass: public",
        "dataClass: secret-tier",
    );
    let rep = pr.run();
    assert_refused(&rep, "unknown-stream-size", "W38");
    assert_refused(&rep, "unknown-stream-data-class", "W38");

    // 29. Reaches targeting a missing Stream.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/beacon-lab.yaml",
        "stream: harbor-ops",
        "stream: ghost-stream",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-target-stream-missing", "W38");

    // 30. Reaches targeting a missing service on an existing Stream.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/beacon-lab.yaml",
        "service: berth-api",
        "service: wrong-api",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-target-service-missing", "W38");

    // 31. Reaches port mismatch against target offer.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head("streams/abrechnung.yaml", "port: 8080", "port: 9090");
    let rep = pr.run();
    assert_refused(&rep, "reach-target-port-mismatch", "W38");

    // 32. Self-reach forbidden.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/lagerplanung.yaml",
        "    - stream: versand\n      service: status-feed\n      port: 8443",
        "    - stream: lagerplanung\n      service: lager-api\n      port: 8080",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-self-forbidden", "W38");

    // 33. Cross-dataClass response leak without declassification (remove outputDataClass on `versand`).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/versand.yaml",
        "      outputDataClass: normal\n",
        "",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-response-data-class-violation", "W38");

    // 34. Unapproved declassification (`versand` keeps `outputDataClass: normal`, removed from `installation.declassifications`).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "installation.yaml",
        "  declassifications:\n    - stream: versand\n      service: status-feed\n      outputDataClass: normal\n",
        "  declassifications: []\n",
    );
    let rep = pr.run();
    assert_refused(&rep, "offer-declassification-unapproved", "W38");

    // 35. Declassification outputDataClass still higher than reaching Stream (`public` reaches `versand` declassified only to `normal`).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/werkstatt.yaml",
        "  reaches: []",
        "  reaches:\n    - stream: versand\n      service: status-feed\n      port: 8443",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-response-data-class-violation", "W38");

    // 36. Cross-dataClass request flow violation (`vertraulich` Stream reaching `normal` Stream).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/versand.yaml",
        "  reaches: []",
        "  reaches:\n    - stream: lagerplanung\n      service: lager-api\n      port: 8080",
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-request-data-class-violation", "W38");

    // 37. `offer.outputDataClass` higher than offering Stream's own `dataClass`.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/lagerplanung.yaml",
        "      port: 8080",
        "      port: 8080\n      outputDataClass: vertraulich",
    );
    let rep = pr.run();
    assert_refused(&rep, "offer-output-data-class-exceeds-stream", "W38");

    // 38. Duplicate `service` name across two `offers` of the same Stream (different namespaces/ports).
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/harbor-ops.yaml",
        "      port: 9000",
        "      port: 9000\n    - namespace: dock-alt\n      service: berth-api\n      port: 9001",
    );
    let rep = pr.run();
    assert_refused(&rep, "duplicate-offer-service", "W38");

    // 39. Duplicate reach alias collision (`a-b` + `c` vs `a` + `b-c`, both produce `a-b-c`).
    let pr = PrFixture::from_vocab("suedlicht");
    let s_ab = fs::read_to_string(pr.head.join("streams/harbor-ops.yaml"))
        .unwrap()
        .replace("name: harbor-ops", "name: a-b")
        .replace("service: berth-api", "service: c");
    let s_a = fs::read_to_string(pr.head.join("streams/harbor-ops.yaml"))
        .unwrap()
        .replace("name: harbor-ops", "name: a")
        .replace("service: berth-api", "service: b-c");
    fs::write(pr.head.join("streams/a-b.yaml"), s_ab).unwrap();
    fs::write(pr.head.join("streams/a.yaml"), s_a).unwrap();
    pr.replace_in_head(
        "streams/beacon-lab.yaml",
        "    - stream: harbor-ops\n      service: berth-api\n      port: 9000",
        "    - stream: a-b\n      service: c\n      port: 9000\n    - stream: a\n      service: b-c\n      port: 9000",
    );
    let rep = pr.run();
    assert_refused(&rep, "duplicate-reach-alias", "W38");

    // 40. Reach alias `<stream>-<service>` > 63 chars (valid 35-char stream + 35-char service = 71 > 63).
    let pr = PrFixture::from_vocab("suedlicht");
    let long_stream = "s".repeat(35);
    let long_service = "p".repeat(35);
    let long_target = fs::read_to_string(pr.head.join("streams/harbor-ops.yaml"))
        .unwrap()
        .replace("name: harbor-ops", &format!("name: {long_stream}"))
        .replace("service: berth-api", &format!("service: {long_service}"));
    fs::write(
        pr.head.join(format!("streams/{long_stream}.yaml")),
        long_target,
    )
    .unwrap();
    pr.replace_in_head(
        "streams/beacon-lab.yaml",
        "    - stream: harbor-ops\n      service: berth-api\n      port: 9000",
        &format!("    - stream: {long_stream}\n      service: {long_service}\n      port: 9000"),
    );
    let rep = pr.run();
    assert_refused(&rep, "reach-alias-too-long", "W38");
}

#[test]
fn w31_cross_installation_and_consistency_refusal_fixtures_and_determinism() {
    // 41. SPIFFE trust domain mismatch (foreign installation trust domain).
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "installation.yaml",
        "kernelSpiffeId: spiffe://trust.nordwerk.example.org/core/kernel",
        "kernelSpiffeId: spiffe://trust.other-inst.example.net/core/kernel",
    );
    assert_refused(&pr.run(), "spiffe-trust-domain-mismatch", "W31");

    // 42. Controller SPIFFE ID colliding with kernel SPIFFE ID or impersonating `/stream/`.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "installation.yaml",
        "controllerSpiffeId: spiffe://spiffe.suedlicht.example.net/platform/reconciler",
        "controllerSpiffeId: spiffe://spiffe.suedlicht.example.net/stream/harbor-ops",
    );
    assert_refused(&pr.run(), "spiffe-stream-prefix-forbidden", "W31");

    // 43. Ring chart / image pointing at foreign registry host OR outside registry path prefix.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "installation.yaml",
        "vcluster: registry.nordwerk.example.org/mirror/loft-sh/vcluster-oss:0.37.7@sha256:3333333333333333333333333333333333333333333333333333333333333333",
        "vcluster: registry.other.example.net/mirror/loft-sh/vcluster-oss:0.37.7@sha256:3333333333333333333333333333333333333333333333333333333333333333",
    );
    assert_refused(&pr.run(), "ring-registry-host-mismatch", "W31");

    let pr_snap = PrFixture::from_vocab("nordwerk");
    pr_snap.replace_in_head(
        "installation.yaml",
        "snapshot: registry.nordwerk.example.org/mirror/library/python:",
        "snapshot: docker.io/library/python:",
    );
    assert_refused(&pr_snap.run(), "ring-registry-host-mismatch", "W31");

    let pr_snap_tag = PrFixture::from_vocab("nordwerk");
    pr_snap_tag.replace_in_head(
        "installation.yaml",
        "python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67",
        "python:3.14.10-alpine3.24",
    );
    assert_refused(&pr_snap_tag.run(), "schema-invalid-format", "W40");

    let pr_prefix = PrFixture::from_vocab("suedlicht");
    pr_prefix.replace_in_head(
        "installation.yaml",
        "oci://mirror.suedlicht.example.net/library/charts/vcluster:0.38.0@",
        "oci://mirror.suedlicht.example.net/other-project/charts/vcluster:0.38.0@",
    );
    assert_refused(&pr_prefix.run(), "ring-registry-host-mismatch", "W31");

    // 44. URL path traversal (`..` and encoded `..%2f`) in Stream delivery.repo.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "streams/harbor-ops.yaml",
        "repo: https://code.suedlicht.example.net/suedlicht/harbor-ops.git",
        "repo: https://code.suedlicht.example.net/suedlicht/../other/harbor-ops.git",
    );
    assert_refused(&pr.run(), "url-path-traversal", "W31");

    let pr_enc = PrFixture::from_vocab("suedlicht");
    pr_enc.replace_in_head(
        "streams/harbor-ops.yaml",
        "repo: https://code.suedlicht.example.net/suedlicht/harbor-ops.git",
        "repo: https://code.suedlicht.example.net/suedlicht/..%2fother/harbor-ops.git",
    );
    assert_refused(&pr_enc.run(), "url-path-traversal", "W31");

    // 45. URL targeting another Stream's virtual cluster service (`*.stream-*.svc` or search-path `*.stream-*`)
    //     or raw IPv4 literal host.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "streams/lagerplanung.yaml",
        "repo: https://git.nordwerk.example.org/nordwerk/lagerplanung.git",
        "repo: https://vc-versand.stream-versand.svc:443/repo.git",
    );
    assert_refused(&pr.run(), "cross-stream-url-forbidden", "W31");

    let pr_short = PrFixture::from_vocab("nordwerk");
    pr_short.replace_in_head(
        "streams/lagerplanung.yaml",
        "repo: https://git.nordwerk.example.org/nordwerk/lagerplanung.git",
        "repo: https://vc-versand.stream-versand/repo.git",
    );
    assert_refused(&pr_short.run(), "cross-stream-url-forbidden", "W31");

    let pr_ip = PrFixture::from_vocab("suedlicht");
    pr_ip.replace_in_head(
        "streams/harbor-ops.yaml",
        "repo: https://code.suedlicht.example.net/suedlicht/harbor-ops.git",
        "repo: https://10.96.0.12/suedlicht/harbor-ops.git",
    );
    assert_refused(&pr_ip.run(), "ip-literal-url-forbidden", "W31");

    // 46. Installation system namespace colliding with reserved `stream-*` prefix.
    let pr = PrFixture::from_vocab("suedlicht");
    pr.replace_in_head(
        "installation.yaml",
        "namespace: deploy-ctrl",
        "namespace: stream-deploy",
    );
    assert_refused(&pr.run(), "reserved-stream-namespace-collision", "W31");

    // 47. `hostedModelClearance` not in `dataClasses`.
    let pr = PrFixture::from_vocab("nordwerk");
    pr.replace_in_head(
        "installation.yaml",
        "hostedModelClearance: normal",
        "hostedModelClearance: unknown-tier",
    );
    assert_refused(&pr.run(), "unknown-hosted-model-clearance", "W10");

    // 48. Deterministic JSON output byte-for-byte across repeated invocations with multiple findings.
    let pr_det = PrFixture::from_vocab("nordwerk");
    pr_det.replace_in_head("streams/versand.yaml", "access: admin", "access: gitops");
    pr_det.replace_in_head("tombstones.yaml", "  - frueh-probe\n", "");
    pr_det.replace_in_head("installation.yaml", "cpu: \"64\"", "cpu: \"10\"");
    let (code1, rep1, json1) = pr_det.run_cli(&[]);
    let (code2, rep2, json2) = pr_det.run_cli(&[]);
    assert_eq!(code1, 1);
    assert_eq!(code2, 1);
    assert_eq!(rep1, rep2);
    assert_eq!(
        json1, json2,
        "JSON output must be byte-for-byte deterministic"
    );
    assert!(rep1.findings.len() >= 3);
}

#[test]
fn admin_stream_on_ring_without_snapshot_image_is_refused() {
    // Counter-example fixture: the standalone set with ring 0 (sleeping admin Stream `studio`) lacking images.snapshot.
    let pr_bad = PrFixture::from_vocab("snapshot-image-invalid");
    let rep_bad = pr_bad.run();
    assert!(
        rep_bad.findings.iter().any(|f| {
            f.code == "admin-stream-ring-without-snapshot-image"
                && f.rule_ref == "W39"
                && f.path == "streams/studio.yaml"
        }),
        "{rep_bad:?}"
    );
    assert_refused(&rep_bad, "admin-stream-ring-without-snapshot-image", "W39");

    // A ring that carries only gitops Streams needs no snapshot image (suedlicht ring 1).
    let pr_gitops = PrFixture::from_vocab("suedlicht");
    let ring1 = "    \"1\":";
    let inst = std::fs::read_to_string(pr_gitops.head.join("installation.yaml")).unwrap();
    let start = inst.find(ring1).expect("suedlicht ring 1");
    let snap = start
        + inst[start..]
            .find("        snapshot: ")
            .expect("ring 1 snapshot image");
    let end = snap + inst[snap..].find('\n').unwrap() + 1;
    std::fs::write(
        pr_gitops.head.join("installation.yaml"),
        format!("{}{}", &inst[..snap], &inst[end..]),
    )
    .unwrap();
    let rep_gitops = pr_gitops.run();
    assert!(
        !rep_gitops
            .findings
            .iter()
            .any(|f| f.code == "admin-stream-ring-without-snapshot-image"),
        "{rep_gitops:?}"
    );
}

#[test]
fn standalone_fixture_without_core_passes_and_uses_kernel_without_core_fails_closed() {
    let pr_ok = PrFixture::from_vocab("standalone");
    let (code_ok, rep_ok, _) = pr_ok.run_cli(&[]);
    assert_eq!(code_ok, 0, "standalone fixture must pass check: {rep_ok:?}");
    assert!(rep_ok.is_ok());
    assert!(rep_ok.findings.is_empty());

    // Negative standalone fixture: `installation.core` omitted while `streams/kernel-req.yaml` sets `usesKernel: true`.
    let pr_bad = PrFixture::from_vocab("standalone-invalid");
    let (code_bad, rep_bad, _) = pr_bad.run_cli(&[]);
    assert_eq!(
        code_bad, 1,
        "standalone-invalid must fail closed: {rep_bad:?}"
    );
    assert!(!rep_bad.is_ok());
    assert!(
        rep_bad.findings.iter().any(|f| {
            f.code == "uses-kernel-requires-core"
                && f.rule_ref == "W20"
                && f.path == "streams/kernel-req.yaml"
        }),
        "expected uses-kernel-requires-core on streams/kernel-req.yaml, got {:?}",
        rep_bad.findings
    );

    // Enabling `usesKernel: true` in a PR against a standalone base also fails closed.
    let pr_toggle = PrFixture::from_vocab("standalone");
    pr_toggle.replace_in_head(
        "streams/atelier.yaml",
        "usesKernel: false",
        "usesKernel: true",
    );
    assert_refused(&pr_toggle.run(), "uses-kernel-requires-core", "W20");
}

#[test]
fn check_rejects_non_canonical_metering_usage_kind_units_across_all_four_kinds() {
    for (old_line, bad_line, expected_canonical) in [
        ("        unit: mcpu-s", "        unit: mcpu-hour", "mcpu-s"),
        ("        unit: mib-s", "        unit: mib-hour", "mib-s"),
        ("        unit: gib-h", "        unit: gib-hour", "gib-h"),
        ("        unit: node-s", "        unit: node-hour", "node-s"),
    ] {
        let pr = PrFixture::from_vocab("nordwerk");
        pr.replace_in_head("installation.yaml", old_line, bad_line);
        let (code, rep, _) = pr.run_cli(&[]);
        assert_eq!(code, 1, "expected exit 1 for {bad_line}, got {rep:?}");
        assert_refused(&rep, "schema-invalid-const", "schema");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.message.contains(expected_canonical)),
            "finding message should cite canonical unit `{expected_canonical}`: {:?}",
            rep.findings
        );
    }
}

#[test]
fn throwaway_host_installation_and_stream_declarations_pass_full_check_including_w31_and_u18() {
    let deploy_dir = repo_root().join("deploy").join("throwaway-host");
    let head = temp_dir("throwaway-check");
    fs::create_dir_all(head.join("streams")).unwrap();
    fs::copy(
        deploy_dir.join("installation-kernel.yaml"),
        head.join("installation.yaml"),
    )
    .unwrap();
    fs::write(
        head.join("tombstones.yaml"),
        "schema: workspaces/v1\ntombstones: []\n",
    )
    .unwrap();
    fs::copy(
        deploy_dir.join("stream-kernel.yaml"),
        head.join("streams").join("kern01.yaml"),
    )
    .unwrap();
    fs::copy(
        deploy_dir.join("stream-standalone.yaml"),
        head.join("streams").join("stand01.yaml"),
    )
    .unwrap();

    let args = CheckArgs {
        base: head.clone(),
        head: head.clone(),
        format: OutputFormat::Json,
        host_k8s_minor: Some("1.35".to_owned()),
        u18_matrix: Some(
            repo_root()
                .join("charts")
                .join("pins")
                .join("vcluster-ring-defaults.yaml"),
        ),
    };
    let report = run_check(&args).expect("run_check on throwaway declarations must execute");
    assert_eq!(
        report.status,
        CheckStatus::Ok,
        "deploy/throwaway-host declarations must pass workspace-controller check (W31, U18, W21): {report:?}"
    );
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let _ = fs::remove_dir_all(&head);
}

#[test]
fn private_ca_and_login_redirect_uris_pass_valid_fixture_and_fail_closed_on_malformed_inputs() {
    // 1. Complete private-CA fixture (standalone installation with inline certificateAuthority and
    //    custom loginRedirectUris) passes full `workspace-controller check`.
    let pr_private_ca = PrFixture::from_vocab("private-ca");
    let report = pr_private_ca.run();
    assert!(
        report.is_ok(),
        "valid private-ca fixture failed check: {:?}",
        report.findings
    );
    assert_eq!(report.base_files_checked, 4);
    assert_eq!(report.head_files_checked, 4);

    // 2. Non-X.509 DER inside CERTIFICATE PEM headers (`MAMBAf8=`) fails closed.
    let pr_fake_der = PrFixture::from_vocab("private-ca");
    let raw_inst = fs::read_to_string(pr_fake_der.head.join("installation.yaml")).unwrap();
    let pem_start = raw_inst
        .find("    certificateAuthority: |\n")
        .expect("private-ca fixture must contain certificateAuthority");
    let login_start = raw_inst
        .find("    loginRedirectUris:\n")
        .expect("private-ca fixture must contain loginRedirectUris");
    let before_ca = &raw_inst[..pem_start];
    let after_ca = &raw_inst[login_start..];
    let fake_der_yaml = format!(
        "{before_ca}    certificateAuthority: |\n      -----BEGIN CERTIFICATE-----\n      MAMBAf8=\n      -----END CERTIFICATE-----\n{after_ca}"
    );
    fs::write(pr_fake_der.head.join("installation.yaml"), &fake_der_yaml).unwrap();
    assert_refused(&pr_fake_der.run(), "schema-invalid-format", "W15");

    // 3. Raw uppercase PEM private-key header (constructed dynamically to satisfy static hygiene)
    //    fails closed.
    let pr_priv_key = PrFixture::from_vocab("private-ca");
    let priv_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let priv_end = concat!("-----END ", "PRIVATE KEY-----");
    let priv_yaml = format!(
        "{before_ca}    certificateAuthority: |\n      {priv_begin}\n      MAMBAf8=\n      {priv_end}\n{after_ca}"
    );
    fs::write(pr_priv_key.head.join("installation.yaml"), &priv_yaml).unwrap();
    assert_refused(&pr_priv_key.run(), "schema-invalid-format", "W15");

    // 4. Trailing junk text outside PEM blocks fails closed.
    let pr_junk = PrFixture::from_vocab("private-ca");
    let junk_yaml = raw_inst.replacen(
        "-----END CERTIFICATE-----\n",
        "-----END CERTIFICATE-----\n      trailing-junk\n",
        1,
    );
    fs::write(pr_junk.head.join("installation.yaml"), &junk_yaml).unwrap();
    assert_refused(&pr_junk.run(), "schema-invalid-format", "W15");

    // 5. Oversized CA bundle (> 65,536 decoded PEM bytes) fails closed.
    let pr_oversize = PrFixture::from_vocab("private-ca");
    let single_cert = &raw_inst[pem_start + "    certificateAuthority: |\n".len()..login_start];
    let mut big_bundle = String::from("    certificateAuthority: |\n");
    while big_bundle.len() < 85_000 {
        big_bundle.push_str(single_cert);
    }
    let oversize_yaml = format!("{before_ca}{big_bundle}{after_ca}");
    fs::write(pr_oversize.head.join("installation.yaml"), &oversize_yaml).unwrap();
    assert_refused(&pr_oversize.run(), "schema-invalid-format", "W15");

    // 6. More than 16 loginRedirectUris fails closed (`schema-out-of-range`).
    let pr_too_many = PrFixture::from_vocab("private-ca");
    let mut uris_block = String::from("    loginRedirectUris:\n");
    for port in 8000..8017 {
        uris_block.push_str(&format!("      - http://localhost:{port}\n"));
    }
    let rest_after_uris = raw_inst
        .find("  git:\n")
        .expect("private-ca fixture must contain git section");
    let too_many_yaml = format!(
        "{}{uris_block}{}",
        &raw_inst[..login_start],
        &raw_inst[rest_after_uris..]
    );
    fs::write(pr_too_many.head.join("installation.yaml"), &too_many_yaml).unwrap();
    assert_refused(&pr_too_many.run(), "schema-out-of-range", "W15");

    // 7. Path-traversal, double-slash, and >253-byte hostname redirect URIs fail closed.
    for bad_uri in [
        "https://connect.kiesel.example.org/oidc/../escape",
        "https://connect.kiesel.example.org//",
        "https://connect.kiesel.example.org/oidc//callback",
        &format!(
            "https://{}.{}.{}.{}.{}.example.org/callback",
            "a".repeat(50),
            "b".repeat(50),
            "c".repeat(50),
            "d".repeat(50),
            "e".repeat(50),
        ),
    ] {
        let pr_bad_uri = PrFixture::from_vocab("private-ca");
        pr_bad_uri.replace_in_head(
            "installation.yaml",
            "https://connect.kiesel.example.org/callback",
            bad_uri,
        );
        assert_refused(&pr_bad_uri.run(), "schema-invalid-format", "W15");
    }

    // 8. M5: Offline `check` rejects Stream `<name>-login` colliding with active or tombstoned `<name>`,
    //    and rejects `controller.identityClientId` colliding with `stream-<name>` or `stream-<name>-login`.
    let pr_login_collision = PrFixture::from_vocab("private-ca");
    let quarz_yaml =
        fs::read_to_string(pr_login_collision.head.join("streams/quarz.yaml")).unwrap();
    fs::write(
        pr_login_collision.head.join("streams/quarz-login.yaml"),
        quarz_yaml.replace("name: quarz", "name: quarz-login"),
    )
    .unwrap();
    assert_refused(
        &pr_login_collision.run(),
        "stream-login-client-id-collision",
        "W15",
    );

    let pr_tomb_collision = PrFixture::from_vocab("private-ca");
    fs::write(
        pr_tomb_collision.head.join("streams/glimmer-login.yaml"),
        quarz_yaml.replace("name: quarz", "name: glimmer-login"),
    )
    .unwrap();
    assert_refused(
        &pr_tomb_collision.run(),
        "stream-login-client-id-collision",
        "W15",
    );

    for colliding_ctrl_id in ["stream-quarz", "stream-quarz-login"] {
        let pr_ctrl_collision = PrFixture::from_vocab("private-ca");
        pr_ctrl_collision.replace_in_head(
            "installation.yaml",
            "identityClientId: kiesel-ws-controller",
            &format!("identityClientId: {colliding_ctrl_id}"),
        );
        assert_refused(
            &pr_ctrl_collision.run(),
            "controller-client-id-collision",
            "W15",
        );
    }
}

#[test]
fn pools_own_sandboxed_families_and_nested_virtualization_validate_and_fail_closed() {
    // 1. Both kernel-integrated (nordwerk) and standalone (no core) installations parse omitted
    //    defaults (`sandboxed_instance_families: None`, `sandboxed_nested_virtualization: false`)
    //    and explicit values cleanly.
    for (vocab, anchor) in [
        ("nordwerk", "      sandboxedNodeClass: nw-ec2-kata\n"),
        (
            "standalone",
            "      sandboxedNodeClass: meridian-ec2-kata\n",
        ),
    ] {
        let base_raw =
            fs::read_to_string(fixtures_dir().join(vocab).join("installation.yaml")).unwrap();
        let (val_default, spans_default) = parse_strict_yaml_with_spans(&base_raw).unwrap();
        let (doc_default, findings_default) = validate_installation_value(
            &val_default,
            &spans_default,
            "installation.yaml",
            TreeSide::Head,
        );
        assert!(findings_default.is_empty(), "{findings_default:?}");
        let own_default = &doc_default.unwrap().installation.pools.own;
        assert_eq!(own_default.sandboxed_instance_families, None);
        assert!(!own_default.sandboxed_nested_virtualization);

        let pr_valid = PrFixture::from_vocab(vocab);
        pr_valid.replace_in_head(
            "installation.yaml",
            anchor,
            &format!(
                "{anchor}      sandboxedInstanceFamilies:\n        - m7i\n        - c7i\n      sandboxedNestedVirtualization: true\n"
            ),
        );
        let rep = pr_valid.run();
        assert!(
            rep.is_ok(),
            "{vocab} with valid families + nested virt failed: {:?}",
            rep.findings
        );

        let head_raw = fs::read_to_string(pr_valid.head.join("installation.yaml")).unwrap();
        let (val_nv, spans_nv) = parse_strict_yaml_with_spans(&head_raw).unwrap();
        let (doc_nv, findings_nv) =
            validate_installation_value(&val_nv, &spans_nv, "installation.yaml", TreeSide::Head);
        assert!(findings_nv.is_empty(), "{findings_nv:?}");
        let own_nv = &doc_nv.unwrap().installation.pools.own;
        assert_eq!(
            own_nv.sandboxed_instance_families,
            Some(vec!["m7i".to_owned(), "c7i".to_owned()])
        );
        assert!(own_nv.sandboxed_nested_virtualization);
    }

    // 1b. Exact 16-family maximum + explicit `sandboxedNestedVirtualization: false` passes cleanly.
    let pr_16_false = PrFixture::from_vocab("nordwerk");
    let anchor = "      sandboxedNodeClass: nw-ec2-kata\n";
    pr_16_false.replace_in_head(
        "installation.yaml",
        anchor,
        &format!(
            "{anchor}      sandboxedInstanceFamilies: [m5, m6i, m6a, m7i, m7a, c5, c6i, c6a, c7i, c7a, r5, r6i, r6a, r7i, i3en, a123456789012345]\n      sandboxedNestedVirtualization: false\n"
        ),
    );
    let rep_16 = pr_16_false.run();
    assert!(
        rep_16.is_ok(),
        "exact 16 families + false nested virt failed: {:?}",
        rep_16.findings
    );
    let raw_16 = fs::read_to_string(pr_16_false.head.join("installation.yaml")).unwrap();
    let (val_16, spans_16) = parse_strict_yaml_with_spans(&raw_16).unwrap();
    let (doc_16, findings_16) =
        validate_installation_value(&val_16, &spans_16, "installation.yaml", TreeSide::Head);
    assert!(findings_16.is_empty(), "{findings_16:?}");
    let own_16 = &doc_16.unwrap().installation.pools.own;
    assert_eq!(
        own_16.sandboxed_instance_families.as_ref().unwrap().len(),
        16
    );
    assert!(!own_16.sandboxed_nested_virtualization);

    // 2. Fail-closed boundary rejections on invalid family names, empty/duplicate/over-16 arrays,
    //    non-string items, trailing newlines, non-boolean nested-virt, and unknown own-pool keys,
    //    asserting exact finding codes and non-zero source (line, column) spans.
    for (extra, expected_code) in [
        (
            "      sandboxedInstanceFamilies: []\n",
            "schema-empty-collection",
        ),
        (
            "      sandboxedInstanceFamilies: [m7i, m7i]\n",
            "schema-duplicate-item",
        ),
        (
            "      sandboxedInstanceFamilies: [m]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [7i]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [a1234567890123456]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [M7i]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [m7i.xlarge]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [m7i-flex]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [\"m7i\\n\"]\n",
            "schema-invalid-format",
        ),
        (
            "      sandboxedInstanceFamilies: [123]\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedInstanceFamilies: m7i\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedInstanceFamilies: null\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedNestedVirtualization: \"true\"\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedNestedVirtualization: 1\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedNestedVirtualization: null\n",
            "schema-invalid-type",
        ),
        (
            "      sandboxedInstanceFamily: [m7i]\n",
            "schema-unknown-field",
        ),
    ] {
        let pr_bad = PrFixture::from_vocab("nordwerk");
        pr_bad.replace_in_head("installation.yaml", anchor, &format!("{anchor}{extra}"));
        let rep_bad = pr_bad.run();
        assert_refused(&rep_bad, expected_code, "schema");
        assert!(
            rep_bad
                .findings
                .iter()
                .all(|f| f.line >= 180 && f.column >= 1),
            "expected accurate line/col span for {extra:?}, got {:?}",
            rep_bad.findings
        );
    }

    // 3. 17 valid families with an invalid 17th entry reports both `schema-out-of-range` and `schema-invalid-format`.
    let pr_17_bad = PrFixture::from_vocab("nordwerk");
    pr_17_bad.replace_in_head(
        "installation.yaml",
        anchor,
        &format!(
            "{anchor}      sandboxedInstanceFamilies: [m5, m6i, m6a, m7i, m7a, c5, c6i, c6a, c7i, c7a, r5, r6i, r6a, r7i, r7a, i4i, M7I]\n"
        ),
    );
    let rep_17_bad = pr_17_bad.run();
    assert_refused(&rep_17_bad, "schema-out-of-range", "schema");
    assert_refused(&rep_17_bad, "schema-invalid-format", "schema");
}

#[test]
fn pools_controlplane_tolerations_validate_and_fail_closed() {
    use workspace_model::declarations::{K8sToleration, TolerationEffect, TolerationOperator};

    // 1. Both kernel-integrated (nordwerk) and standalone (no core) installations default to empty
    //    tolerations when omitted and parse valid Equal/Exists tolerations cleanly.
    for (vocab, anchor) in [
        ("nordwerk", "        nw.example.org/pool: control-plane\n"),
        (
            "standalone",
            "        meridian.example.org/pool: control-plane\n",
        ),
    ] {
        let base_raw =
            fs::read_to_string(fixtures_dir().join(vocab).join("installation.yaml")).unwrap();
        let (val_default, spans_default) = parse_strict_yaml_with_spans(&base_raw).unwrap();
        let (doc_default, findings_default) = validate_installation_value(
            &val_default,
            &spans_default,
            "installation.yaml",
            TreeSide::Head,
        );
        assert!(findings_default.is_empty(), "{findings_default:?}");
        assert!(
            doc_default
                .unwrap()
                .installation
                .pools
                .control_plane
                .tolerations
                .is_empty()
        );

        let pr_valid = PrFixture::from_vocab(vocab);
        pr_valid.replace_in_head(
            "installation.yaml",
            anchor,
            &format!(
                "{anchor}      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          value: steuerung\n          effect: NoSchedule\n        - key: node-role.kubernetes.io/control-plane\n          operator: Exists\n          effect: PreferNoSchedule\n        - key: dedicated\n          operator: Equal\n          value: cp-1\n          effect: NoExecute\n"
            ),
        );
        let rep = pr_valid.run();
        assert!(
            rep.is_ok(),
            "{vocab} with valid controlPlane tolerations failed: {:?}",
            rep.findings
        );

        let head_raw = fs::read_to_string(pr_valid.head.join("installation.yaml")).unwrap();
        let (val_tols, spans_tols) = parse_strict_yaml_with_spans(&head_raw).unwrap();
        let (doc_tols, findings_tols) = validate_installation_value(
            &val_tols,
            &spans_tols,
            "installation.yaml",
            TreeSide::Head,
        );
        assert!(findings_tols.is_empty(), "{findings_tols:?}");
        assert_eq!(
            doc_tols
                .unwrap()
                .installation
                .pools
                .control_plane
                .tolerations,
            vec![
                K8sToleration {
                    key: "fabrik.example.org/pool".to_owned(),
                    operator: TolerationOperator::Equal,
                    value: Some("steuerung".to_owned()),
                    effect: TolerationEffect::NoSchedule,
                },
                K8sToleration {
                    key: "node-role.kubernetes.io/control-plane".to_owned(),
                    operator: TolerationOperator::Exists,
                    value: None,
                    effect: TolerationEffect::PreferNoSchedule,
                },
                K8sToleration {
                    key: "dedicated".to_owned(),
                    operator: TolerationOperator::Equal,
                    value: Some("cp-1".to_owned()),
                    effect: TolerationEffect::NoExecute,
                },
            ]
        );
    }

    // 1b. Exact 8-entry maximum passes cleanly.
    let anchor = "        nw.example.org/pool: control-plane\n";
    let mut eight_block = String::from("      tolerations:\n");
    for i in 0..8 {
        eight_block.push_str(&format!(
            "        - key: taint.example.org/k{i}\n          operator: Exists\n          effect: NoSchedule\n"
        ));
    }
    let pr_8 = PrFixture::from_vocab("nordwerk");
    pr_8.replace_in_head(
        "installation.yaml",
        anchor,
        &format!("{anchor}{eight_block}"),
    );
    let rep_8 = pr_8.run();
    assert!(
        rep_8.is_ok(),
        "exact 8 tolerations failed: {:?}",
        rep_8.findings
    );

    // 2. Fail-closed boundary rejections with exact codes and source line/col spans.
    let overlong_prefix_key = format!(
        "{}.{}.{}.{}.{}.example.org/pool",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50),
        "d".repeat(50),
        "e".repeat(50),
    );
    let overlong_prefix_yaml = format!(
        "      tolerations:\n        - key: {overlong_prefix_key}\n          operator: Exists\n          effect: NoSchedule\n"
    );
    for (extra, expected_code) in [
        ("      tolerations: []\n", "schema-empty-collection"),
        ("      tolerations: null\n", "schema-invalid-type"),
        ("      tolerations: bad\n", "schema-invalid-type"),
        ("      tolerations: [\"bad\"]\n", "schema-invalid-type"),
        (
            "      tolerations:\n        - key: \"\"\n          operator: Exists\n          effect: NoSchedule\n",
            "schema-invalid-format",
        ),
        (
            "      tolerations:\n        - operator: Exists\n          effect: NoSchedule\n",
            "schema-missing-field",
        ),
        (
            "      tolerations:\n        - key: \"*\"\n          operator: Exists\n          effect: NoSchedule\n",
            "schema-invalid-format",
        ),
        (overlong_prefix_yaml.as_str(), "schema-invalid-format"),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: In\n          effect: NoSchedule\n",
            "schema-invalid-enum",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          effect: NoSchedule\n",
            "schema-missing-field",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Exists\n          effect: EvictNow\n",
            "schema-invalid-enum",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Exists\n",
            "schema-missing-field",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          effect: NoSchedule\n",
            "schema-missing-field",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          value: \"\"\n          effect: NoSchedule\n",
            "schema-invalid-format",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          value: -bad\n          effect: NoSchedule\n",
            "schema-invalid-format",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          value: 42\n          effect: NoSchedule\n",
            "schema-invalid-type",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Exists\n          value: steuerung\n          effect: NoSchedule\n",
            "schema-toleration-invalid",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Exists\n          effect: NoSchedule\n        - key: fabrik.example.org/pool\n          operator: Exists\n          effect: NoSchedule\n",
            "schema-duplicate-item",
        ),
        (
            "      tolerations:\n        - key: fabrik.example.org/pool\n          operator: Equal\n          value: steuerung\n          effect: NoExecute\n          tolerationSeconds: 30\n",
            "schema-unknown-field",
        ),
        ("      toleration: []\n", "schema-unknown-field"),
    ] {
        let pr_bad = PrFixture::from_vocab("nordwerk");
        pr_bad.replace_in_head("installation.yaml", anchor, &format!("{anchor}{extra}"));
        let rep_bad = pr_bad.run();
        assert_refused(&rep_bad, expected_code, "schema");
        assert!(
            rep_bad
                .findings
                .iter()
                .all(|f| f.line >= 170 && f.column >= 1),
            "expected accurate line/col span for {extra:?}, got {:?}",
            rep_bad.findings
        );
    }

    // 3. 9 entries with an invalid 9th entry reports both `schema-out-of-range` and `schema-invalid-enum`.
    let mut nine_bad = String::from("      tolerations:\n");
    for i in 0..8 {
        nine_bad.push_str(&format!(
            "        - key: taint.example.org/k{i}\n          operator: Exists\n          effect: NoSchedule\n"
        ));
    }
    nine_bad.push_str(
        "        - key: taint.example.org/k8\n          operator: Exists\n          effect: BadEffect\n",
    );
    let pr_9_bad = PrFixture::from_vocab("nordwerk");
    pr_9_bad.replace_in_head("installation.yaml", anchor, &format!("{anchor}{nine_bad}"));
    let rep_9_bad = pr_9_bad.run();
    assert_refused(&rep_9_bad, "schema-out-of-range", "schema");
    assert_refused(&rep_9_bad, "schema-invalid-enum", "schema");
}

#[test]
fn board_item_form_w43_and_w48_offline_without_a_forge() {
    // W48: a non-integer or zero `boardItem` is refused by schema; the offline check has no forge,
    // so it reads no board (the number 999999 names no issue anywhere and still passes).
    for (value, code, rule) in [
        ("0", "schema-out-of-range", "schema"),
        ("-3", "schema-out-of-range", "schema"),
        ("\"17\"", "schema-invalid-type", "schema"),
        ("1.5", "yaml-unsupported-number", "D20"),
    ] {
        let pr = PrFixture::from_vocab("standalone");
        pr.replace_in_head(
            "streams/atelier.yaml",
            "boardItem: 22",
            &format!("boardItem: {value}"),
        );
        assert_refused(&pr.run(), code, rule);
    }
    let pr = PrFixture::from_vocab("standalone");
    pr.replace_in_head("streams/atelier.yaml", "boardItem: 22", "boardItem: 999999");
    let (code, rep, _) = pr.run_cli(&[]);
    assert_eq!(code, 0, "{rep:?}");

    // W43: required on head (`stream-board-item-missing`), admitted absent on base.
    let pr = PrFixture::from_vocab("standalone");
    pr.replace_in_head("streams/atelier.yaml", "\n  boardItem: 22", "");
    let (code, rep, _) = pr.run_cli(&[]);
    assert_eq!(code, 1);
    assert_refused(&rep, "stream-board-item-missing", "W43");
    let pr = PrFixture::from_vocab("standalone");
    pr.replace_in_base("streams/atelier.yaml", "\n  boardItem: 22", "");
    assert!(pr.run().is_ok());

    // `installation.board` form: defaults need no field, unknown keys and bad values are refused.
    let pr = PrFixture::from_vocab("standalone");
    pr.replace_in_head(
        "installation.yaml",
        "  labelPrefix:",
        "  board: {repo: planung/tafel, epicLabel: typ/epos, taskLabel: typ/aufgabe}\n  labelPrefix:",
    );
    assert!(pr.run().is_ok());
    for (board, code) in [
        ("{repo: tafel}", "schema-invalid-format"),
        ("{repo: ../tafel}", "schema-invalid-format"),
        ("{epicLabel: \"\"}", "schema-invalid-format"),
        ("{taskLabel: \" kind/task\"}", "schema-invalid-format"),
        ("{owner: planung}", "schema-unknown-field"),
        ("null", "schema-invalid-type"),
    ] {
        let pr = PrFixture::from_vocab("standalone");
        pr.replace_in_head(
            "installation.yaml",
            "  labelPrefix:",
            &format!("  board: {board}\n  labelPrefix:"),
        );
        assert_refused(&pr.run(), code, "schema");
    }
    // A leading dot is admitted, as for `git.declarationRepo`; exactly `.` is not.
    for (board, ok) in [
        ("{repo: .planung/.tafel}", true),
        ("{repo: planung/.}", false),
    ] {
        let pr = PrFixture::from_vocab("standalone");
        pr.replace_in_head(
            "installation.yaml",
            "  labelPrefix:",
            &format!("  board: {board}\n  labelPrefix:"),
        );
        assert_eq!(pr.run().is_ok(), ok, "{board}");
    }
    // Equal effective labels (here the epic label set to the default task label) can never pass
    // W45, so `check` refuses them on `/installation/board`.
    for board in [
        "{epicLabel: kind/task}",
        "{epicLabel: typ/x, taskLabel: typ/x}",
    ] {
        let pr = PrFixture::from_vocab("standalone");
        pr.replace_in_head(
            "installation.yaml",
            "  labelPrefix:",
            &format!("  board: {board}\n  labelPrefix:"),
        );
        assert_refused(&pr.run(), "board-labels-equal", "W56");
    }
}

/// `SPEC.md` sections 4.2, 4.3 and 5.9 (`#122`): applications need `entry.appDomain`, malformed
/// declarations are refused, and neither a client ID, a domain nor a group meets another one.
#[test]
fn applications_need_app_domain_and_malformed_or_colliding_declarations_are_refused() {
    const APPS: &str = "  applications:\n    - namespace: lager\n      service: lager-ui\n      port: 8081\n      path: /\n  applicationRoles:\n    - planung\n  ring: 1\n";
    const DOMAIN: &str = "    domain: streams.nordwerk.example.org\n";
    let with_app_domain = |app_domain: &str| format!("{DOMAIN}    appDomain: {app_domain}\n");
    let ours = |rep: &CheckReport| -> Vec<String> {
        rep.findings
            .iter()
            .filter(|f| f.path == "streams/lagerplanung.yaml" || f.path == "installation.yaml")
            .map(|f| f.code.clone())
            .collect()
    };
    let apps_pr = || {
        let pr = PrFixture::from_vocab("nordwerk");
        pr.replace_in_head("streams/lagerplanung.yaml", "  ring: 1\n", APPS);
        pr
    };

    // Without appDomain: refused.
    let pr = apps_pr();
    assert_refused(&pr.run(), "applications-without-app-domain", "schema");

    // With it: the Stream and the installation are clean.
    pr.replace_in_head(
        "installation.yaml",
        DOMAIN,
        &with_app_domain("apps.nordwerk.example.org"),
    );
    let rep = pr.run();
    assert!(ours(&rep).is_empty(), "{rep:?}");

    // appDomain equal to, a child of, or a parent of entry.domain.
    for app_domain in [
        "streams.nordwerk.example.org",
        "apps.streams.nordwerk.example.org",
        "nordwerk.example.org",
    ] {
        let pr = apps_pr();
        pr.replace_in_head("installation.yaml", DOMAIN, &with_app_domain(app_domain));
        assert_refused(&pr.run(), "app-domain-overlaps-entry-domain", "schema");
    }

    // Malformed declarations.
    let second = |path: &str, service: &str| {
        format!(
            "      path: /\n    - namespace: lager\n      service: {service}\n      port: 8082\n      path: {path}\n"
        )
    };
    for (label, apps, code) in [
        ("path under /oauth2/", APPS.replace("path: /\n", "path: /oauth2/x/\n"), "schema-invalid-format"),
        ("path without trailing slash", APPS.replace("path: /\n", "path: /api\n"), "schema-invalid-format"),
        ("path segment `..`", APPS.replace("path: /\n", "path: /../\n"), "schema-invalid-format"),
        ("path segment starting with `.`", APPS.replace("path: /\n", "path: /.well-known/\n"), "schema-invalid-format"),
        ("empty path segment", APPS.replace("path: /\n", "path: /a//\n"), "schema-invalid-format"),
        ("percent-encoded path", APPS.replace("path: /\n", "path: /a%2e/\n"), "schema-invalid-format"),
        (
            "applications without applicationRoles",
            APPS.replace("  applicationRoles:\n    - planung\n", ""),
            "schema-missing-field",
        ),
        (
            "applicationRoles without applications",
            APPS.replace(
                "  applications:\n    - namespace: lager\n      service: lager-ui\n      port: 8081\n      path: /\n",
                "",
            ),
            "schema-missing-field",
        ),
        (
            "empty applicationRoles",
            APPS.replace("  applicationRoles:\n    - planung\n", "  applicationRoles: []\n"),
            "schema-empty-collection",
        ),
        (
            "duplicate role",
            APPS.replace("    - planung\n", "    - planung\n    - planung\n"),
            "schema-invalid-format",
        ),
        ("duplicate service", APPS.replace("      path: /\n", &second("/api/", "lager-ui")), "schema-duplicate-item"),
        ("duplicate path", APPS.replace("      path: /\n", &second("/", "lager-bff")), "schema-duplicate-item"),
    ] {
        let pr = PrFixture::from_vocab("nordwerk");
        pr.replace_in_head("streams/lagerplanung.yaml", "  ring: 1\n", &apps);
        let rep = pr.run();
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == code && f.path == "streams/lagerplanung.yaml"),
            "{label}: expected {code}, got {:?}",
            rep.findings
        );
    }

    // `stream-<name>-apps` (W15): a Stream named `<name>-apps` beside a Stream with applications or a
    // tombstoned `<name>`; the controller's and the connect page's client IDs.
    let pr = apps_pr();
    let lager = fs::read_to_string(pr.head.join("streams/lagerplanung.yaml")).unwrap();
    fs::write(
        pr.head.join("streams/lagerplanung-apps.yaml"),
        lager
            .replace("name: lagerplanung", "name: lagerplanung-apps")
            .replace(APPS, "  ring: 1\n"),
    )
    .unwrap();
    assert_refused(&pr.run(), "stream-apps-client-id-collision", "W15");

    // Without applications on `lagerplanung`, the name `lagerplanung-apps` is free.
    let pr = PrFixture::from_vocab("nordwerk");
    fs::write(
        pr.head.join("streams/lagerplanung-apps.yaml"),
        lager
            .replace("name: lagerplanung", "name: lagerplanung-apps")
            .replace(APPS, "  ring: 1\n"),
    )
    .unwrap();
    assert!(
        !pr.run()
            .findings
            .iter()
            .any(|f| f.code == "stream-apps-client-id-collision"),
        "a Stream without applications holds no -apps client"
    );

    let pr = PrFixture::from_vocab("nordwerk");
    fs::write(
        pr.head.join("streams/alt-archiv-apps.yaml"),
        lager
            .replace("name: lagerplanung", "name: alt-archiv-apps")
            .replace(APPS, "  ring: 1\n"),
    )
    .unwrap();
    assert_refused(&pr.run(), "stream-apps-client-id-collision", "W15");

    let pr = apps_pr();
    pr.replace_in_head(
        "installation.yaml",
        "identityClientId: nordwerk-ws-controller",
        "identityClientId: stream-lagerplanung-apps",
    );
    assert_refused(&pr.run(), "controller-client-id-collision", "W15");

    for client_id in ["stream-lagerplanung-apps", "stream-alt-archiv-apps"] {
        let pr = PrFixture::from_vocab("nordwerk");
        let inst = fs::read_to_string(pr.head.join("installation.yaml")).unwrap();
        fs::write(
            pr.head.join("installation.yaml"),
            format!("{inst}\n  connect:\n    clientId: {client_id}\n"),
        )
        .unwrap();
        assert_refused(&pr.run(), "connect-client-id-collision", "W15");
    }

    // A flat group scheme lets role `b-dev` of Stream `a` render the group of role `dev` of Stream
    // `a-b`; here role `x-lead` of `lagerplanung` meets `lead` of `lagerplanung-x`. The default
    // scheme keeps them apart.
    for (scheme, refused) in [
        ("\"{factory}-{stream}-{role}\"", true),
        ("/{factory}/{stream}/{role}", false),
    ] {
        let pr = apps_pr();
        pr.replace_in_head(
            "installation.yaml",
            "groupScheme: /{factory}/{stream}/{role}",
            &format!("groupScheme: {scheme}"),
        );
        pr.replace_in_head(
            "streams/lagerplanung.yaml",
            "    - planung\n",
            "    - x-lead\n",
        );
        fs::write(
            pr.head.join("streams/lagerplanung-x.yaml"),
            lager
                .replace("name: lagerplanung", "name: lagerplanung-x")
                .replace(APPS, "  ring: 1\n"),
        )
        .unwrap();
        let rep = pr.run();
        assert_eq!(
            rep.findings
                .iter()
                .any(|f| f.code == "application-role-group-collision"),
            refused,
            "{scheme}: {rep:?}"
        );
        if refused {
            assert_refused(&rep, "application-role-group-collision", "schema");
        }
    }
}
