//! Feature: WS-ENT-2, WS4b
//!
//! End-to-end and unit verification of the S2 `B3A` statutory partition lock (`MF-7`),
//! dynamic project-unit prohibition under `B3A`/`B4` (`SF-8`), and merge-`base` Ed25519
//! `nexus-partition-cosign-v1` cryptographic verification across offline `workspace-controller check`
//! and the live `PrGatePipeline` (`SPEC.md` §8.4, `#218`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests for MF-7/SF-8 B3A partition lock and co-signature verification"
)]

mod common;

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use common::TempDirGuard;
use serde_json::json;
use workspace_controller::check::run_check;
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::gate::{
    AuthorityGateRequest, CodeGateRequest, CodeGateResponse, GateRuleResult, KernelGateClient,
    KernelGateError, PARTITION_COSIGN_ATTESTATION_FENCE, PrGatePipeline, PublishResponse,
    compute_s2_policy_digest, partition_cosign_signing_bytes, sha256_prefixed_hex,
};
use workspace_controller::git::{
    BoardIssue, CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot, GitAdapter,
    GitError, GitSha, PullRequestMetadata, StatusContext, TreeFileEntry,
};
use workspace_controller::kernel_transport::encode_lowercase_hex;
use workspace_model::declarations::TreeSide;
use workspace_model::enterprise::{
    validate_enterprise_binding_value, validate_kernel_generated_value,
};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn load_nordwerk_base_files() -> (String, String, Vec<(String, String)>) {
    let dir = repo_root().join("fixtures").join("nordwerk");
    let inst = fs::read_to_string(dir.join("installation.yaml")).unwrap();
    let tomb = fs::read_to_string(dir.join("tombstones.yaml")).unwrap();
    let mut streams = Vec::new();
    for entry in fs::read_dir(dir.join("streams")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let body = fs::read_to_string(entry.path()).unwrap();
            streams.push((name, body));
        }
    }
    streams.sort_by(|a, b| a.0.cmp(&b.0));
    (inst, tomb, streams)
}

struct Ed25519Signer {
    key_id: String,
    kp: Ed25519KeyPair,
}

impl Ed25519Signer {
    fn generate(key_id: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self {
            key_id: key_id.to_owned(),
            kp,
        }
    }

    fn public_key_hex(&self) -> String {
        encode_lowercase_hex(self.kp.public_key().as_ref())
    }

    fn sign_hex(&self, message: &[u8]) -> String {
        let sig = self.kp.sign(message);
        encode_lowercase_hex(sig.as_ref())
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture builder parametrizes all S2 B3A and dynamic unit axes"
)]
fn build_s2_enterprise_yaml(
    br_key1: &Ed25519Signer,
    br_key2: &Ed25519Signer,
    jav_key1: &Ed25519Signer,
    br_bucket: &str,
    br_extra_fields: &str,
    br_min_signatures: usize,
    extra_units: &str,
    extra_templates: &str,
    extra_accounts: &str,
) -> String {
    format!(
        r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist:
      stream: versand
  units:
    - id: alle
      parent: null
      kind: static
      privileged_root: true
    - id: betriebsrat
      parent: alle
      kind: static
      bucket: B3A_ElectedStatutory
      statutory_partition: betriebsrat
    - id: sbv
      parent: alle
      kind: static
      bucket: B3A_ElectedStatutory
      statutory_partition: sbv
    - id: jav
      parent: alle
      kind: static
      bucket: B3A_ElectedStatutory
      statutory_partition: jav
    - id: projekte
      parent: alle
      kind: static
      dynamic_children_allowed: true{extra_units}
  statutoryPartitions:
    betriebsrat:
      bucket: B3A_ElectedStatutory
      min_signatures: {br_min_signatures}
      cosign_keys:
        - id: "{br_kid1}"
          scheme: ed25519
          public: "{br_pk1}"
        - id: "{br_kid2}"
          scheme: ed25519
          public: "{br_pk2}"
    sbv:
      bucket: B3A_ElectedStatutory
      min_signatures: 1
      cosign_keys:
        - id: "{br_kid1}"
          scheme: ed25519
          public: "{br_pk1}"
    jav:
      bucket: B3A_ElectedStatutory
      min_signatures: 1
      cosign_keys:
        - id: "{jav_kid1}"
          scheme: ed25519
          public: "{jav_pk1}"{extra_templates}
  roles:
    stewards:
      stream: versand
      bucket: B2_Discretionary
    betriebsrat:
      stream: versand
      bucket: {br_bucket}
      statutory_partition: betriebsrat
      delegable: false
      deleg_mode: "None"
      max_deleg_days: 0
      exempt_from_longest_term: true
      min_holders: 1{br_extra_fields}
    sbv:
      stream: versand
      bucket: B3A_ElectedStatutory
      statutory_partition: sbv
      delegable: false
      deleg_mode: "None"
      max_deleg_days: 0
      exempt_from_longest_term: true
      min_holders: 1
    jav:
      stream: versand
      bucket: B3A_ElectedStatutory
      statutory_partition: jav
      delegable: false
      deleg_mode: "None"
      max_deleg_days: 0
      exempt_from_longest_term: true
      min_holders: 1
  accounts:
    - id: "sub-alice-001"
      forge: "alice-forge"
      memberships:
        - role: stewards
          unit: projekte
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-101"
    - id: "sub-br-001"
      forge: "br-chair"
      memberships:
        - role: betriebsrat
          unit: betriebsrat
          from: "2026-01-01"
          until: "2030-01-01"
          record: "BR-WAHL-2026"{extra_accounts}
  longestTerm: 365
"#,
        br_kid1 = br_key1.key_id,
        br_pk1 = br_key1.public_key_hex(),
        br_kid2 = br_key2.key_id,
        br_pk2 = br_key2.public_key_hex(),
        jav_kid1 = jav_key1.key_id,
        jav_pk1 = jav_key1.public_key_hex(),
    )
}

fn build_s2_kernel_generated_yaml(
    br_key1: &Ed25519Signer,
    br_key2: &Ed25519Signer,
    jav_key1: &Ed25519Signer,
    br_bucket: &str,
    extra_rows: &str,
    extra_accounts: &str,
) -> String {
    format!(
        r#"declarations:
  authority:
    accounts:
      - forge: "alice-forge"
        id: "sub-alice-001"
        memberships:
          - from: "2026-01-01"
            record: "E-101"
            subject: "group:/nordwerk/versand/stewards"
            until: "2027-01-01"
      - forge: "br-chair"
        id: "sub-br-001"
        memberships:
          - from: "2026-01-01"
            record: "BR-WAHL-2026"
            subject: "group:/nordwerk/versand/betriebsrat"
            until: "2030-01-01"{extra_accounts}
    capabilities:
      - id: "vertragsfrist"
        run: "group:/nordwerk/versand/stewards"
    role_specs:
      betriebsrat:
        bucket: "{br_bucket}"
        deleg_mode: "None"
        delegable: false
        exempt_from_longest_term: true
        max_deleg_days: 0
        min_holders: 1
        statutory_partition: "betriebsrat"
      jav:
        bucket: "B3A_ElectedStatutory"
        deleg_mode: "None"
        delegable: false
        exempt_from_longest_term: true
        max_deleg_days: 0
        min_holders: 1
        statutory_partition: "jav"
      sbv:
        bucket: "B3A_ElectedStatutory"
        deleg_mode: "None"
        delegable: false
        exempt_from_longest_term: true
        max_deleg_days: 0
        min_holders: 1
        statutory_partition: "sbv"
      stewards:
        bucket: "B2_Discretionary"
    rows:
      - action: "decide"
        capability: "vertragsfrist"
        class: 2
        object_type: "contract"
        row_rule: "r1"
        state: "open"
        subject: "group:/nordwerk/versand/stewards"
        way: "direct"{extra_rows}
    statutory_partitions:
      betriebsrat:
        bucket: "B3A_ElectedStatutory"
        cosign_keys:
          - id: "{br_kid1}"
            public: "{br_pk1}"
            scheme: "ed25519"
          - id: "{br_kid2}"
            public: "{br_pk2}"
            scheme: "ed25519"
        min_signatures: 2
      jav:
        bucket: "B3A_ElectedStatutory"
        cosign_keys:
          - id: "{jav_kid1}"
            public: "{jav_pk1}"
            scheme: "ed25519"
        min_signatures: 1
    units:
      - id: "alle"
        kind: "static"
        privileged_root: true
      - bucket: "B3A_ElectedStatutory"
        id: "betriebsrat"
        kind: "static"
        parent: "alle"
        statutory_partition: "betriebsrat"
      - bucket: "B3A_ElectedStatutory"
        id: "sbv"
        kind: "static"
        parent: "alle"
        statutory_partition: "sbv"
      - bucket: "B3A_ElectedStatutory"
        id: "jav"
        kind: "static"
        parent: "alle"
        statutory_partition: "jav"
      - dynamic_children_allowed: true
        id: "projekte"
        kind: "static"
        parent: "alle"
  calls:
    - call: "project"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
  capabilities:
    - name: "vertragsfrist"
      version: "7.0.0"
      carrier: "dispatch/1"
      table:
        runData: null
  flow:
    classes: [public, normal, vertraulich, streng-vertraulich]
    model: "normal"
  rule_sets:
    - name: "vertragsfrist"
      verlaengerungsdauer: null
streams:
  reads:
    - "vertragsfrist"
"#,
        br_kid1 = br_key1.key_id,
        br_pk1 = br_key1.public_key_hex(),
        br_kid2 = br_key2.key_id,
        br_pk2 = br_key2.public_key_hex(),
        jav_kid1 = jav_key1.key_id,
        jav_pk1 = jav_key1.public_key_hex(),
    )
}

fn s2_digest_for_yaml(enterprise_yaml: &str, kernel_yaml: Option<&str>) -> String {
    let (ent_val, ent_spans) = parse_strict_yaml_with_spans(enterprise_yaml).unwrap();
    let (ent_opt, ent_findings) = validate_enterprise_binding_value(
        "nordwerk",
        &ent_val,
        &ent_spans,
        "enterprise/nordwerk.yaml",
        TreeSide::Head,
    );
    assert!(
        ent_findings.is_empty(),
        "test enterprise YAML must be schema-valid, got {ent_findings:?}"
    );
    let ent = ent_opt.expect("valid test enterprise YAML");
    let auth_bytes = kernel_yaml.map(|raw| {
        let (k_val, k_spans) = parse_strict_yaml_with_spans(raw).unwrap();
        let (k_opt, k_findings) = validate_kernel_generated_value(
            &k_val,
            &k_spans,
            "kernel/enterprise.generated.yaml",
            TreeSide::Head,
        );
        assert!(
            k_findings.is_empty(),
            "test kernel generated YAML must be schema-valid, got {k_findings:?}"
        );
        k_opt
            .expect("valid test kernel generated YAML")
            .authority_canonical_bytes
    });
    compute_s2_policy_digest(Some(ent.canonical_bytes.as_slice()), auth_bytes.as_deref())
}

fn make_cosign_pr_body(
    factory: &str,
    partition: &str,
    before: &str,
    after: &str,
    expires_at: u64,
    signers: &[&Ed25519Signer],
) -> String {
    let msg = partition_cosign_signing_bytes(factory, partition, before, after, expires_at)
        .expect("valid cosign signing bytes");
    let sigs: Vec<_> = signers
        .iter()
        .map(|signer| {
            json!({
                "key": signer.key_id,
                "sig": signer.sign_hex(&msg),
            })
        })
        .collect();
    let block = json!({
        "partition": partition,
        "before": before,
        "after": after,
        "expires_at": expires_at,
        "signatures": sigs,
    });
    format!(
        "Statutory partition change\n\n```{PARTITION_COSIGN_ATTESTATION_FENCE}\n{}\n```\n",
        serde_json::to_string_pretty(&block).unwrap()
    )
}

fn build_snapshot(
    inst: &str,
    tomb: &str,
    streams: &[(String, String)],
    enterprise_yaml: &str,
    kernel_yaml: Option<&str>,
) -> DeclarationTreeSnapshot {
    let mut snap = DeclarationTreeSnapshot::from_files(
        Some(inst.to_owned()),
        Some(tomb.to_owned()),
        streams.iter().cloned(),
    );
    snap.root_entries
        .push(TreeFileEntry::directory("enterprise"));
    snap.enterprise_entries.push(TreeFileEntry::regular_utf8(
        "nordwerk.yaml",
        enterprise_yaml,
    ));
    if let Some(k) = kernel_yaml {
        snap.root_entries.push(TreeFileEntry::directory("kernel"));
        snap.kernel_entries
            .push(TreeFileEntry::regular_utf8("enterprise.generated.yaml", k));
    }
    snap
}

fn write_tree_to_dir(
    root: &Path,
    inst: &str,
    tomb: &str,
    streams: &[(String, String)],
    enterprise_yaml: &str,
    kernel_yaml: Option<&str>,
) {
    fs::create_dir_all(root.join("streams")).unwrap();
    fs::create_dir_all(root.join("enterprise")).unwrap();
    fs::write(root.join("installation.yaml"), inst).unwrap();
    fs::write(root.join("tombstones.yaml"), tomb).unwrap();
    for (name, body) in streams {
        fs::write(root.join("streams").join(name), body).unwrap();
    }
    fs::write(
        root.join("enterprise").join("nordwerk.yaml"),
        enterprise_yaml,
    )
    .unwrap();
    if let Some(k) = kernel_yaml {
        fs::create_dir_all(root.join("kernel")).unwrap();
        fs::write(root.join("kernel").join("enterprise.generated.yaml"), k).unwrap();
    }
}

#[derive(Clone)]
struct InMemoryGit {
    status_ctx: StatusContext,
    repo: String,
    base_sha: GitSha,
    head_sha: GitSha,
    base_tree: DeclarationTreeSnapshot,
    head_tree: DeclarationTreeSnapshot,
    bodies: Arc<Mutex<VecDeque<Option<String>>>>,
    default_body: Option<String>,
    statuses: Arc<Mutex<Vec<CommitStatusWrite>>>,
}

impl InMemoryGit {
    fn new(
        base_tree: DeclarationTreeSnapshot,
        head_tree: DeclarationTreeSnapshot,
        body: Option<String>,
    ) -> Self {
        Self {
            status_ctx: StatusContext::parse("workspace").unwrap(),
            repo: "https://git.nordwerk.example.org/org/declarations.git".to_owned(),
            base_sha: GitSha::parse("1111111111111111111111111111111111111111", "base_sha")
                .unwrap(),
            head_sha: GitSha::parse("2222222222222222222222222222222222222222", "head_sha")
                .unwrap(),
            base_tree,
            head_tree,
            bodies: Arc::new(Mutex::new(VecDeque::new())),
            default_body: body,
            statuses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_body_sequence(self, seq: Vec<Option<String>>) -> Self {
        *self.bodies.lock().unwrap() = VecDeque::from(seq);
        self
    }

    fn recorded_statuses(&self) -> Vec<CommitStatusWrite> {
        self.statuses.lock().unwrap().clone()
    }
}

impl GitAdapter for InMemoryGit {
    fn status_context(&self) -> &StatusContext {
        &self.status_ctx
    }

    fn declaration_repo(&self) -> &str {
        &self.repo
    }

    async fn fetch_pull_request_metadata(
        &self,
        pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        let body = self
            .bodies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.default_body.clone());
        Ok(PullRequestMetadata {
            pr_number,
            repository: self.repo.clone(),
            base_branch: "main".to_owned(),
            base_sha: self.base_sha.clone(),
            head_sha: self.head_sha.clone(),
            merge_base: Some(self.base_sha.clone()),
            body,
        })
    }

    async fn fetch_pull_request_trees(
        &self,
        _base_sha: &GitSha,
        _head_sha: &GitSha,
    ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
        Ok((self.base_tree.clone(), self.head_tree.clone()))
    }

    async fn list_open_pull_requests_for_base(
        &self,
        _base_branch: &str,
    ) -> Result<Vec<u64>, GitError> {
        Ok(vec![42])
    }

    async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
        Ok(vec![42])
    }

    async fn fetch_board_issue(
        &self,
        _repo: &str,
        _number: u64,
    ) -> Result<Option<BoardIssue>, GitError> {
        Ok(None)
    }

    async fn publish_commit_status(
        &self,
        _sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> Result<(), GitError> {
        self.statuses.lock().unwrap().push(status.clone());
        Ok(())
    }
}

#[derive(Clone, Default)]
struct RecordingKernelGate {
    code_calls: Arc<Mutex<usize>>,
    publish_calls: Arc<Mutex<usize>>,
    authority_calls: Arc<Mutex<usize>>,
}

impl RecordingKernelGate {
    fn total_calls(&self) -> usize {
        *self.code_calls.lock().unwrap()
            + *self.publish_calls.lock().unwrap()
            + *self.authority_calls.lock().unwrap()
    }
}

impl KernelGateClient for RecordingKernelGate {
    async fn evaluate_code_gate(
        &self,
        _request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        *self.code_calls.lock().unwrap() += 1;
        Ok(CodeGateResponse {
            open: true,
            class: 1,
            results: vec![GateRuleResult {
                rule: "code".to_owned(),
                outcome: "pass".to_owned(),
                message: "ok".to_owned(),
            }],
            chain: "nordwerk".to_owned(),
            chain_seq: 1,
            key: sha256_prefixed_hex(b"code"),
            digest: sha256_prefixed_hex(b"code-digest"),
            sig: "c2ln".to_owned(),
        })
    }

    async fn publish_blob(&self, raw_bytes: &[u8]) -> Result<PublishResponse, KernelGateError> {
        *self.publish_calls.lock().unwrap() += 1;
        Ok(PublishResponse {
            digest: sha256_prefixed_hex(raw_bytes),
        })
    }

    async fn evaluate_authority_gate(
        &self,
        _request: &AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        *self.authority_calls.lock().unwrap() += 1;
        Ok(CodeGateResponse {
            open: true,
            class: 2,
            results: vec![GateRuleResult {
                rule: "authority".to_owned(),
                outcome: "pass".to_owned(),
                message: "ok".to_owned(),
            }],
            chain: "nordwerk".to_owned(),
            chain_seq: 2,
            key: sha256_prefixed_hex(b"authority"),
            digest: sha256_prefixed_hex(b"authority-digest"),
            sig: "c2ln".to_owned(),
        })
    }
}

fn future_expiry_ms() -> u64 {
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    now_ms + 3_600_000
}

#[tokio::test]
async fn b3a_betriebsrat_rebucketing_to_b2_without_cosign_fails_closed_in_check_and_pipeline() {
    let (inst, tomb, streams) = load_nordwerk_base_files();
    let br_k1 = Ed25519Signer::generate("br-2026-1");
    let br_k2 = Ed25519Signer::generate("br-2026-2");
    let jav_k1 = Ed25519Signer::generate("jav-2026-1");

    let base_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let base_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B3A_ElectedStatutory", "", "");

    // Attack PR: re-buckets `betriebsrat` from B3A_ElectedStatutory to B2_Discretionary
    // with NO partition co-signature attestation.
    let head_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B2_Discretionary",
        "",
        2,
        "",
        "",
        "",
    );
    let head_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B2_Discretionary", "", "");

    // 1. Offline CLI `workspace-controller check` MUST fail closed.
    let tmp = TempDirGuard::new("b3a-rebucket-check");
    let base_dir = tmp.path().join("base");
    let head_dir = tmp.path().join("head");
    write_tree_to_dir(
        &base_dir,
        &inst,
        &tomb,
        &streams,
        &base_ent,
        Some(&base_kernel),
    );
    write_tree_to_dir(
        &head_dir,
        &inst,
        &tomb,
        &streams,
        &head_ent,
        Some(&head_kernel),
    );
    let report = run_check(&CheckArgs {
        base: base_dir,
        head: head_dir,
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })
    .unwrap();
    assert!(
        !report.is_ok(),
        "rebucketing betriebsrat to B2 must fail check"
    );
    let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(
        codes.contains(&"b3a-partition-cosign-required"),
        "expected b3a-partition-cosign-required, got {codes:?}"
    );
    assert!(
        codes.contains(&"b3a-canonical-role-bucket-invalid"),
        "expected b3a-canonical-role-bucket-invalid, got {codes:?}"
    );

    // 2. Live `PrGatePipeline` MUST fail closed BEFORE calling kernel publish/gate.
    let base_snap = build_snapshot(&inst, &tomb, &streams, &base_ent, Some(&base_kernel));
    let head_snap = build_snapshot(&inst, &tomb, &streams, &head_ent, Some(&head_kernel));
    let git = InMemoryGit::new(base_snap.clone(), head_snap.clone(), None);
    let kernel = RecordingKernelGate::default();
    let pipeline = PrGatePipeline::new(git.clone(), kernel.clone());

    let outcome = pipeline.evaluate_pull_request(42).await.unwrap();
    assert!(!outcome.check_report.is_ok());
    assert_eq!(outcome.gate_status, CommitStatusState::Failure);
    assert!(!outcome.gate_open);
    assert_eq!(
        kernel.total_calls(),
        0,
        "controller must refuse un-cosigned B3A rebucketing BEFORE any kernel call"
    );
    let statuses = git.recorded_statuses();
    assert!(
        statuses
            .iter()
            .any(|s| s.context == "workspace/check" && s.state == CommitStatusState::Failure)
    );
    assert!(
        statuses
            .iter()
            .any(|s| s.context == "workspace/gate" && s.state == CommitStatusState::Failure)
    );

    // 3. Even WITH a valid merge-base 2-of-2 partition co-signature, canonical `betriebsrat`
    //    can NEVER be rebucketed out of `B3A_ElectedStatutory` (`b3a-canonical-role-bucket-invalid`).
    let before = s2_digest_for_yaml(&base_ent, Some(&base_kernel));
    let after = s2_digest_for_yaml(&head_ent, Some(&head_kernel));
    let signed_body = make_cosign_pr_body(
        "nordwerk",
        "betriebsrat",
        &before,
        &after,
        future_expiry_ms(),
        &[&br_k1, &br_k2],
    );
    let git_signed = InMemoryGit::new(base_snap, head_snap, Some(signed_body));
    let kernel_signed = RecordingKernelGate::default();
    let pipeline_signed = PrGatePipeline::new(git_signed, kernel_signed.clone());
    let signed_outcome = pipeline_signed.evaluate_pull_request(42).await.unwrap();
    assert!(!signed_outcome.check_report.is_ok());
    assert_eq!(signed_outcome.gate_status, CommitStatusState::Failure);
    assert!(!signed_outcome.gate_open);
    assert_eq!(
        kernel_signed.total_calls(),
        0,
        "canonical betriebsrat must never leave B3A even with partition co-signature"
    );
}

#[tokio::test]
async fn b3a_all_canonical_roles_and_mutation_vectors_fail_closed_without_cosign() {
    let (inst, tomb, streams) = load_nordwerk_base_files();
    let br_k1 = Ed25519Signer::generate("br-2026-1");
    let br_k2 = Ed25519Signer::generate("br-2026-2");
    let jav_k1 = Ed25519Signer::generate("jav-2026-1");
    let attacker = Ed25519Signer::generate("attacker-1");

    let base_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let base_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B3A_ElectedStatutory", "", "");
    let base_snap = build_snapshot(&inst, &tomb, &streams, &base_ent, Some(&base_kernel));

    let vectors: Vec<(&str, String, String)> = vec![
        (
            "weaken-betriebsrat-delegable-true",
            base_ent.replace(
                "      bucket: B3A_ElectedStatutory\n      statutory_partition: betriebsrat\n      delegable: false",
                "      bucket: B3A_ElectedStatutory\n      statutory_partition: betriebsrat\n      delegable: true",
            ),
            base_kernel.clone(),
        ),
        (
            "weaken-betriebsrat-exempt-false",
            base_ent.replace(
                "      max_deleg_days: 0\n      exempt_from_longest_term: true\n      min_holders: 1\n    sbv:",
                "      max_deleg_days: 0\n      exempt_from_longest_term: false\n      min_holders: 1\n    sbv:",
            ),
            base_kernel.clone(),
        ),
        (
            "weaken-sbv-min-holders-zero",
            base_ent.replace(
                "    sbv:\n      stream: versand\n      bucket: B3A_ElectedStatutory\n      statutory_partition: sbv\n      delegable: false\n      deleg_mode: \"None\"\n      max_deleg_days: 0\n      exempt_from_longest_term: true\n      min_holders: 1",
                "    sbv:\n      stream: versand\n      bucket: B3A_ElectedStatutory\n      statutory_partition: sbv\n      delegable: false\n      deleg_mode: \"None\"\n      max_deleg_days: 0\n      exempt_from_longest_term: true\n      min_holders: 0",
            ),
            base_kernel.clone(),
        ),
        (
            "strip-sbv-bucket",
            base_ent.replace(
                "    sbv:\n      stream: versand\n      bucket: B3A_ElectedStatutory\n      statutory_partition: sbv\n      delegable: false\n      deleg_mode: \"None\"\n      max_deleg_days: 0\n      exempt_from_longest_term: true\n      min_holders: 1",
                "    sbv:\n      stream: versand",
            ),
            base_kernel.clone(),
        ),
        (
            "remove-jav-role",
            base_ent.replace(
                "    jav:\n      stream: versand\n      bucket: B3A_ElectedStatutory\n      statutory_partition: jav\n      delegable: false\n      deleg_mode: \"None\"\n      max_deleg_days: 0\n      exempt_from_longest_term: true\n      min_holders: 1\n",
                "",
            ),
            base_kernel.clone(),
        ),
        (
            "mutate-betriebsrat-cosign-keys-without-cosign",
            base_ent.replace(&br_k2.public_key_hex(), &attacker.public_key_hex()),
            base_kernel.clone(),
        ),
        (
            "mutate-enterprise-accounts-b3a-membership-without-cosign",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                "",
                "",
                r#"
    - id: "sub-br-002"
      forge: "br-deputy"
      memberships:
        - role: betriebsrat
          unit: betriebsrat
          from: "2026-01-01"
          until: "2030-01-01"
          record: "BR-WAHL-2026""#,
            ),
            base_kernel.clone(),
        ),
        (
            "mutate-authority-b3a-membership-without-cosign",
            base_ent.clone(),
            build_s2_kernel_generated_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                r#"
      - forge: "br-deputy"
        id: "sub-br-002"
        memberships:
          - from: "2026-01-01"
            record: "BR-WAHL-2026"
            subject: "group:/nordwerk/versand/betriebsrat"
            until: "2030-01-01""#,
            ),
        ),
        (
            "authority-role-specs-rebucket-betriebsrat-to-b2",
            base_ent.clone(),
            build_s2_kernel_generated_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B2_Discretionary",
                "",
                "",
            ),
        ),
    ];

    for (label, head_ent, head_kernel) in vectors {
        let head_snap = build_snapshot(&inst, &tomb, &streams, &head_ent, Some(&head_kernel));
        let git = InMemoryGit::new(base_snap.clone(), head_snap, None);
        let kernel = RecordingKernelGate::default();
        let pipeline = PrGatePipeline::new(git, kernel.clone());
        let outcome = pipeline.evaluate_pull_request(42).await.unwrap();
        assert!(
            !outcome.check_report.is_ok(),
            "{label} must fail check closed"
        );
        assert_eq!(
            outcome.gate_status,
            CommitStatusState::Failure,
            "{label} must fail gate closed"
        );
        assert_eq!(
            kernel.total_calls(),
            0,
            "{label} must never invoke kernel publish/gate"
        );
    }
}

#[tokio::test]
async fn b3a_partition_cosign_crypto_security_matrix_and_toctou() {
    let (inst, tomb, streams) = load_nordwerk_base_files();
    let br_k1 = Ed25519Signer::generate("br-2026-1");
    let br_k2 = Ed25519Signer::generate("br-2026-2");
    let br_k3 = Ed25519Signer::generate("br-2026-3");
    let jav_k1 = Ed25519Signer::generate("jav-2026-1");
    let attacker = Ed25519Signer::generate("br-2026-1"); // Same key id as base, different key!

    let base_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let base_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B3A_ElectedStatutory", "", "");

    // Legitimate B3A change: adding a second elected Betriebsrat member (requires base 2-of-2 co-sign).
    let head_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        r#"
    - id: "sub-br-002"
      forge: "br-deputy"
      memberships:
        - role: betriebsrat
          unit: betriebsrat
          from: "2026-01-01"
          until: "2030-01-01"
          record: "BR-WAHL-2026""#,
    );
    let head_kernel = build_s2_kernel_generated_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        r#"
      - forge: "br-deputy"
        id: "sub-br-002"
        memberships:
          - from: "2026-01-01"
            record: "BR-WAHL-2026"
            subject: "group:/nordwerk/versand/betriebsrat"
            until: "2030-01-01""#,
    );

    let before = s2_digest_for_yaml(&base_ent, Some(&base_kernel));
    let after = s2_digest_for_yaml(&head_ent, Some(&head_kernel));
    let base_snap = build_snapshot(&inst, &tomb, &streams, &base_ent, Some(&base_kernel));
    let head_snap = build_snapshot(&inst, &tomb, &streams, &head_ent, Some(&head_kernel));
    let exp = future_expiry_ms();

    // 1. Head-injected attacker key (attacker replaces base cosign_keys in HEAD and signs with own key):
    //    MUST verify strictly against BASE keys and fail closed!
    let attacker_head_ent = build_s2_enterprise_yaml(
        &attacker,
        &br_k3,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let attacker_after = s2_digest_for_yaml(&attacker_head_ent, Some(&base_kernel));
    let attacker_body = make_cosign_pr_body(
        "nordwerk",
        "betriebsrat",
        &before,
        &attacker_after,
        exp,
        &[&attacker, &br_k3],
    );
    let attacker_head_snap = build_snapshot(
        &inst,
        &tomb,
        &streams,
        &attacker_head_ent,
        Some(&base_kernel),
    );
    let git_atk = InMemoryGit::new(base_snap.clone(), attacker_head_snap, Some(attacker_body));
    let kernel_atk = RecordingKernelGate::default();
    let res_atk = PrGatePipeline::new(git_atk, kernel_atk.clone())
        .evaluate_pull_request(42)
        .await
        .unwrap();
    assert!(!res_atk.check_report.is_ok());
    assert_eq!(res_atk.gate_status, CommitStatusState::Failure);
    assert_eq!(kernel_atk.total_calls(), 0);

    // 2. Cryptographic failure matrix on the legitimate head change:
    let bad_bodies: Vec<(&str, String)> = vec![
        (
            "insufficient-quorum-1-of-2",
            make_cosign_pr_body("nordwerk", "betriebsrat", &before, &after, exp, &[&br_k1]),
        ),
        (
            "duplicate-same-key-id",
            make_cosign_pr_body(
                "nordwerk",
                "betriebsrat",
                &before,
                &after,
                exp,
                &[&br_k1, &br_k1],
            ),
        ),
        (
            "wrong-partition-jav-signs-for-betriebsrat",
            make_cosign_pr_body("nordwerk", "jav", &before, &after, exp, &[&jav_k1]),
        ),
        (
            "expired-attestation",
            make_cosign_pr_body(
                "nordwerk",
                "betriebsrat",
                &before,
                &after,
                1_000,
                &[&br_k1, &br_k2],
            ),
        ),
        (
            "after-digest-mismatch",
            make_cosign_pr_body(
                "nordwerk",
                "betriebsrat",
                &before,
                &sha256_prefixed_hex(b"tampered"),
                exp,
                &[&br_k1, &br_k2],
            ),
        ),
        (
            "forged-signature-bytes",
            make_cosign_pr_body(
                "nordwerk",
                "betriebsrat",
                &before,
                &after,
                exp,
                &[&attacker, &br_k2],
            ),
        ),
    ];

    for (label, body) in bad_bodies {
        let git = InMemoryGit::new(base_snap.clone(), head_snap.clone(), Some(body));
        let kernel = RecordingKernelGate::default();
        let outcome = PrGatePipeline::new(git, kernel.clone())
            .evaluate_pull_request(42)
            .await
            .unwrap();
        assert!(
            !outcome.check_report.is_ok(),
            "{label} must fail check closed"
        );
        assert_eq!(
            outcome.gate_status,
            CommitStatusState::Failure,
            "{label} must fail gate closed"
        );
        assert_eq!(
            kernel.total_calls(),
            0,
            "{label} must make zero kernel calls"
        );
    }

    // 3. TOCTOU race: valid co-signed body on Step 1 metadata read, then edited to empty body
    //    before Step 9 re-check -> pipeline MUST NOT publish `success`!
    let valid_body = make_cosign_pr_body(
        "nordwerk",
        "betriebsrat",
        &before,
        &after,
        exp,
        &[&br_k1, &br_k2],
    );
    let git_toctou = InMemoryGit::new(base_snap, head_snap, None)
        .with_body_sequence(vec![Some(valid_body), None]);
    let kernel_toctou = RecordingKernelGate::default();
    let outcome_toctou = PrGatePipeline::new(git_toctou.clone(), kernel_toctou)
        .evaluate_pull_request(42)
        .await
        .unwrap();
    assert_ne!(
        outcome_toctou.gate_status,
        CommitStatusState::Success,
        "TOCTOU body mutation must never open gate"
    );
    assert!(
        !git_toctou
            .recorded_statuses()
            .iter()
            .any(|s| s.context == "workspace/gate" && s.state == CommitStatusState::Success),
        "workspace/gate must never record success after TOCTOU body strip"
    );
}

#[tokio::test]
async fn b3a_legitimate_cosigned_pr_with_quorum_passes_pipeline_and_opens_gate() {
    let (inst, tomb, streams) = load_nordwerk_base_files();
    let br_k1 = Ed25519Signer::generate("br-2026-1");
    let br_k2 = Ed25519Signer::generate("br-2026-2");
    let br_k3 = Ed25519Signer::generate("br-2026-3");
    let jav_k1 = Ed25519Signer::generate("jav-2026-1");

    let base_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let base_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B3A_ElectedStatutory", "", "");

    // Legitimate rotation of br_k2 -> br_k3 + adding a deputy member, co-signed by BASE keys br_k1 + br_k2!
    let head_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k3,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        r#"
    - id: "sub-br-002"
      forge: "br-deputy"
      memberships:
        - role: betriebsrat
          unit: betriebsrat
          from: "2026-01-01"
          until: "2030-01-01"
          record: "BR-WAHL-2026""#,
    );
    let head_kernel = build_s2_kernel_generated_yaml(
        &br_k1,
        &br_k3,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        r#"
      - forge: "br-deputy"
        id: "sub-br-002"
        memberships:
          - from: "2026-01-01"
            record: "BR-WAHL-2026"
            subject: "group:/nordwerk/versand/betriebsrat"
            until: "2030-01-01""#,
    );

    let before = s2_digest_for_yaml(&base_ent, Some(&base_kernel));
    let after = s2_digest_for_yaml(&head_ent, Some(&head_kernel));
    let body = make_cosign_pr_body(
        "nordwerk",
        "betriebsrat",
        &before,
        &after,
        future_expiry_ms(),
        &[&br_k1, &br_k2],
    );

    let base_snap = build_snapshot(&inst, &tomb, &streams, &base_ent, Some(&base_kernel));
    let head_snap = build_snapshot(&inst, &tomb, &streams, &head_ent, Some(&head_kernel));
    let git = InMemoryGit::new(base_snap, head_snap, Some(body));
    let kernel = RecordingKernelGate::default();
    let outcome = PrGatePipeline::new(git, kernel.clone())
        .evaluate_pull_request(42)
        .await
        .unwrap();

    assert!(
        outcome.check_report.is_ok(),
        "co-signed B3A PR must pass check, got findings: {:?}",
        outcome.check_report.findings
    );
    assert_eq!(outcome.gate_status, CommitStatusState::Success);
    assert!(outcome.gate_open);
    assert!(
        *kernel.authority_calls.lock().unwrap() >= 1,
        "co-signed B3A authority PR must proceed to kernel authority gate"
    );
}

#[tokio::test]
async fn sf8_dynamic_project_units_forbidden_under_b3a_and_b4_but_allowed_under_static_subtree() {
    let (inst, tomb, streams) = load_nordwerk_base_files();
    let br_k1 = Ed25519Signer::generate("br-2026-1");
    let br_k2 = Ed25519Signer::generate("br-2026-2");
    let jav_k1 = Ed25519Signer::generate("jav-2026-1");

    let base_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        "",
        "",
        "",
    );
    let base_kernel =
        build_s2_kernel_generated_yaml(&br_k1, &br_k2, &jav_k1, "B3A_ElectedStatutory", "", "");
    let base_snap = build_snapshot(&inst, &tomb, &streams, &base_ent, Some(&base_kernel));

    let forbidden_cases: Vec<(&str, String, String, &str)> = vec![
        (
            "project-unit-directly-under-betriebsrat",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                r#"
    - id: proj-br-01
      parent: betriebsrat
      kind: project"#,
                "",
                "",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b3a",
        ),
        (
            "project-unit-nested-under-sbv",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                r#"
    - id: sbv-sub
      parent: sbv
      kind: static
    - id: proj-sbv-nested
      parent: sbv-sub
      kind: project"#,
                "",
                "",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b3a",
        ),
        (
            "dynamic-children-allowed-on-jav",
            base_ent.replace(
                "    - id: jav\n      parent: alle\n      kind: static\n      bucket: B3A_ElectedStatutory\n      statutory_partition: jav",
                "    - id: jav\n      parent: alle\n      kind: static\n      bucket: B3A_ElectedStatutory\n      statutory_partition: jav\n      dynamic_children_allowed: true",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b3a",
        ),
        (
            "dynamic-template-under-betriebsrat",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                "",
                r#"
  dynamicUnitTemplates:
    - id: br-project
      parent_unit: betriebsrat
      kind: project"#,
                "",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b3a",
        ),
        (
            "project-unit-directly-under-alle-root",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                r#"
    - id: proj-root-01
      parent: alle
      kind: project"#,
                "",
                "",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b4",
        ),
        (
            "dynamic-children-allowed-on-alle-root",
            base_ent.replace(
                "    - id: alle\n      parent: null\n      kind: static\n      privileged_root: true",
                "    - id: alle\n      parent: null\n      kind: static\n      privileged_root: true\n      dynamic_children_allowed: true",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b4",
        ),
        (
            "dynamic-template-under-b4-unit",
            build_s2_enterprise_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                "",
                2,
                r#"
    - id: tier0-ops
      parent: alle
      kind: static
      bucket: B4_Tier0ControlPlane"#,
                r#"
  dynamicUnitTemplates:
    - id: t0-project
      parent_unit: tier0-ops
      kind: project"#,
                "",
            ),
            base_kernel.clone(),
            "dynamic-unit-forbidden-under-b4",
        ),
        (
            "authority-admin-unit-create-row-under-betriebsrat",
            base_ent.clone(),
            build_s2_kernel_generated_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                r#"
      - action: "AdminUnitCreate"
        capability: "vertragsfrist"
        class: 2
        object_type: "unit"
        row_rule: "r-unit"
        state: "open"
        subject: "group:/nordwerk/versand/stewards"
        target_unit: "betriebsrat"
        way: "direct""#,
                "",
            ),
            "dynamic-unit-forbidden-under-b3a",
        ),
        (
            "authority-admin-unit-create-row-under-alle",
            base_ent.clone(),
            build_s2_kernel_generated_yaml(
                &br_k1,
                &br_k2,
                &jav_k1,
                "B3A_ElectedStatutory",
                r#"
      - action: "AdminUnitCreate"
        capability: "vertragsfrist"
        class: 2
        object_type: "unit"
        row_rule: "r-unit"
        state: "open"
        subject: "group:/nordwerk/versand/stewards"
        target_unit: "alle"
        way: "direct""#,
                "",
            ),
            "dynamic-unit-forbidden-under-b4",
        ),
    ];

    for (label, head_ent, head_kernel, expected_code) in forbidden_cases {
        let tmp = TempDirGuard::new("sf8-dyn-unit");
        let base_dir = tmp.path().join("base");
        let head_dir = tmp.path().join("head");
        write_tree_to_dir(
            &base_dir,
            &inst,
            &tomb,
            &streams,
            &base_ent,
            Some(&base_kernel),
        );
        write_tree_to_dir(
            &head_dir,
            &inst,
            &tomb,
            &streams,
            &head_ent,
            Some(&head_kernel),
        );
        let report = run_check(&CheckArgs {
            base: base_dir,
            head: head_dir,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert!(!report.is_ok(), "{label} must fail check");
        let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(
            codes.contains(&expected_code),
            "{label}: expected {expected_code}, got {codes:?}"
        );

        let head_snap = build_snapshot(&inst, &tomb, &streams, &head_ent, Some(&head_kernel));
        let git = InMemoryGit::new(base_snap.clone(), head_snap, None);
        let kernel = RecordingKernelGate::default();
        let outcome = PrGatePipeline::new(git, kernel.clone())
            .evaluate_pull_request(42)
            .await
            .unwrap();
        assert!(!outcome.check_report.is_ok(), "{label}");
        assert_eq!(outcome.gate_status, CommitStatusState::Failure, "{label}");
        assert_eq!(kernel.total_calls(), 0, "{label}");
    }

    // Positive: dynamic project unit + template under static subtree `projekte` (child of `alle`) PASSES!
    let good_head_ent = build_s2_enterprise_yaml(
        &br_k1,
        &br_k2,
        &jav_k1,
        "B3A_ElectedStatutory",
        "",
        2,
        r#"
    - id: proj-2026-01
      parent: projekte
      kind: project"#,
        r#"
  dynamicUnitTemplates:
    - id: standard-project
      parent_unit: projekte
      kind: project"#,
        "",
    );
    let good_snap = build_snapshot(&inst, &tomb, &streams, &good_head_ent, Some(&base_kernel));
    let git_good = InMemoryGit::new(base_snap, good_snap, None);
    let kernel_good = RecordingKernelGate::default();
    let outcome_good = PrGatePipeline::new(git_good, kernel_good)
        .evaluate_pull_request(42)
        .await
        .unwrap();
    assert!(
        outcome_good.check_report.is_ok(),
        "dynamic project unit under non-B3A/non-B4 static subtree `projekte` must pass, got {:?}",
        outcome_good.check_report.findings
    );
    assert_eq!(outcome_good.gate_status, CommitStatusState::Success);
    assert!(outcome_good.gate_open);
}
