//! Feature: WS-ENT-2
//!
//! Offline W2 enterprise/kernel-values slot verification (`SPEC.md` §8.4):
//! 1. RFC 8785 canonical JSON byte-for-byte parity against checked-in `nexus_v2` test vectors
//!    (`fixtures/kernel-contract/rfc8785/`), all 19 negative error codes, 3 fixed record digests,
//!    and realistic `declarations.authority` payloads.
//! 2. Schema-driven `fixtures/kernel-contract/kernel-values.schema.json` parity proving every
//!    non-enterprise top-level chart/infrastructure key (plus `installationCalls` and installation-
//!    owned/chart-owned/ungated `declarations.*` keys) is refused fail-closed, while preserving
//!    forward-compatibility for optional account fields (`#206`, `#210`, `#211`).
//! 3. Full `workspace-controller check` + `validate_declaration_trees` parity admit/refuse matrix
//!    across two disjoint invented vocabularies (`nordwerk` and `suedlicht`, W7): standalone
//!    refusal, unknown root entries, exact YAML `null` rules, case-insensitive `spiffe://` refusal
//!    across every subject field, unique `accounts[].forge`, `declarations.calls` allow-list,
//!    `declarations.flow` equality, `carrier: "dispatch/1"` & no `module`, adapter SPIFFE/host:port
//!    checks, `786,423`/`786,424` canonical authority size boundary, cross-file Stream/tombstone/
//!    `usesKernel` checks, and `AuthorityGateRequest` wire contract (zero `author` field).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "offline W2 enterprise/kernel-values slot integration tests"
)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use workspace_controller::check::{CheckReport, CheckStatus, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::gate::{
    AuthorityChangeBody, AuthorityGateRequest, GATE_KIND_AUTHORITY, encode_standard_base64,
    sha256_prefixed_hex, validate_declaration_trees,
};
use workspace_controller::git::{
    AdapterDirSnapshot, DeclarationTreeSnapshot, TreeEntryContent, TreeEntryKind, TreeFileEntry,
};
use workspace_model::canonical::{
    CanonicalJsonError, EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL, MAX_CANONICAL_AUTHORITY_BYTES,
    canonical_json_bytes, parse_canonical_json,
};
use workspace_model::declarations::TreeSide;
use workspace_model::enterprise::{
    ALLOWED_CAPABILITY_CALLS, ALLOWED_FACTORY_CALLS, ALLOWED_KERNEL_GENERATED_DECLARATION_KEYS,
    ALLOWED_KERNEL_GENERATED_TOP_LEVEL_KEYS, KERNEL_GENERATED_REPO_PATH,
    validate_enterprise_binding_value, validate_kernel_generated_value,
};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;
use workspace_model::validate::ValidationOptions;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

fn kernel_contract_dir() -> PathBuf {
    fixtures_dir().join("kernel-contract")
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_decl_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for file in ["installation.yaml", "tombstones.yaml"] {
        if src.join(file).exists() {
            fs::copy(src.join(file), dst.join(file)).unwrap();
        }
    }
    let streams_src = src.join("streams");
    if streams_src.is_dir() {
        let streams_dst = dst.join("streams");
        fs::create_dir_all(&streams_dst).unwrap();
        for entry in fs::read_dir(&streams_src).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                fs::copy(entry.path(), streams_dst.join(entry.file_name())).unwrap();
            }
        }
    }
}

struct W2Fixture {
    root: PathBuf,
    base: PathBuf,
    head: PathBuf,
}

impl W2Fixture {
    fn from_vocab(vocab: &str) -> Self {
        let root = temp_dir(&format!("ws-ent-2-{vocab}"));
        let base = root.join("base");
        let head = root.join("head");
        let src = fixtures_dir().join(vocab);
        copy_decl_tree(&src, &base);
        copy_decl_tree(&src, &head);
        Self { root, base, head }
    }

    fn write_base(&self, rel: &str, content: &str) {
        let p = self.base.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn write_head(&self, rel: &str, content: &str) {
        let p = self.head.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn run_offline(&self) -> CheckReport {
        run_check(&CheckArgs {
            base: self.base.clone(),
            head: self.head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap()
    }

    /// Reads the exact filesystem layout of `base` and `head` into `DeclarationTreeSnapshot` and
    /// verifies 1-to-1 finding parity between offline `run_check` and webhook
    /// `validate_declaration_trees` (`SPEC.md` §8.4).
    fn run_with_webhook_parity(&self) -> CheckReport {
        let offline = self.run_offline();
        let base_snap = snapshot_from_dir(&self.base);
        let head_snap = snapshot_from_dir(&self.head);
        let (webhook, _) =
            validate_declaration_trees(&base_snap, &head_snap, &ValidationOptions::default());
        assert_eq!(
            offline, webhook,
            "offline check and webhook PrGatePipeline diverged!\noffline: {offline:#?}\nwebhook: {webhook:#?}"
        );
        offline
    }
}

impl Drop for W2Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn dir_entry_to_tree_entry_bounded(path: &Path, name: String, max_bytes: u64) -> TreeFileEntry {
    let meta = fs::symlink_metadata(path).unwrap();
    if meta.file_type().is_symlink() {
        return TreeFileEntry {
            name,
            kind: TreeEntryKind::Symlink,
            content: TreeEntryContent::None,
        };
    }
    if meta.file_type().is_dir() {
        return TreeFileEntry::directory(name);
    }
    match fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => TreeFileEntry::regular_utf8_with_limit(name, text, max_bytes),
            Err(_) => TreeFileEntry {
                name,
                kind: TreeEntryKind::File,
                content: TreeEntryContent::InvalidUtf8,
            },
        },
        Err(_) => TreeFileEntry {
            name,
            kind: TreeEntryKind::File,
            content: TreeEntryContent::None,
        },
    }
}

fn dir_entry_to_tree_entry(path: &Path, name: String) -> TreeFileEntry {
    dir_entry_to_tree_entry_bounded(
        path,
        name,
        workspace_controller::check::MAX_DECLARATION_FILE_BYTES,
    )
}

fn snapshot_from_dir(dir: &Path) -> DeclarationTreeSnapshot {
    let mut snap = DeclarationTreeSnapshot::default();
    let mut children: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.file_type().is_symlink() {
            snap.root_entries.push(TreeFileEntry {
                name,
                kind: TreeEntryKind::Symlink,
                content: TreeEntryContent::None,
            });
            continue;
        }
        if meta.file_type().is_dir() {
            snap.root_entries.push(TreeFileEntry::directory(&name));
            if name == "adapters" {
                let mut sub: Vec<_> = fs::read_dir(&path).unwrap().map(|e| e.unwrap()).collect();
                sub.sort_by_key(|e| e.file_name());
                for sub_e in sub {
                    let sub_name = sub_e.file_name().to_string_lossy().into_owned();
                    let sub_path = sub_e.path();
                    let entry = dir_entry_to_tree_entry(&sub_path, sub_name);
                    let mut ad_children = Vec::new();
                    if entry.kind == TreeEntryKind::Directory {
                        let mut grand: Vec<_> = fs::read_dir(&sub_path)
                            .unwrap()
                            .map(|e| e.unwrap())
                            .collect();
                        grand.sort_by_key(|e| e.file_name());
                        for g in grand {
                            let g_name = g.file_name().to_string_lossy().into_owned();
                            ad_children.push(dir_entry_to_tree_entry(&g.path(), g_name));
                        }
                    }
                    snap.adapters_entries.push(AdapterDirSnapshot {
                        entry,
                        children: ad_children,
                    });
                }
                continue;
            }
            let target_vec = match name.as_str() {
                "streams" => Some(&mut snap.streams_entries),
                "enterprise" => Some(&mut snap.enterprise_entries),
                "kernel" => Some(&mut snap.kernel_entries),
                _ => None,
            };
            if let Some(vec) = target_vec {
                let is_kernel_dir = name == "kernel";
                let mut sub: Vec<_> = fs::read_dir(&path).unwrap().map(|e| e.unwrap()).collect();
                sub.sort_by_key(|e| e.file_name());
                for sub_e in sub {
                    let sub_name = sub_e.file_name().to_string_lossy().into_owned();
                    let limit = if is_kernel_dir
                        && sub_name == workspace_model::enterprise::KERNEL_GENERATED_FILENAME
                    {
                        workspace_controller::check::MAX_KERNEL_GENERATED_FILE_BYTES
                    } else {
                        workspace_controller::check::MAX_DECLARATION_FILE_BYTES
                    };
                    vec.push(dir_entry_to_tree_entry_bounded(
                        &sub_e.path(),
                        sub_name,
                        limit,
                    ));
                }
            }
        } else {
            snap.root_entries.push(dir_entry_to_tree_entry(&path, name));
        }
    }
    snap
}

fn assert_has_code(report: &CheckReport, expected_code: &str) {
    assert_eq!(
        report.status,
        CheckStatus::Failed,
        "expected failure with code `{expected_code}`, but check passed!"
    );
    assert!(
        report.findings.iter().any(|f| f.code == expected_code),
        "expected finding `{expected_code}`, got {:?}",
        report.findings
    );
}

fn valid_nordwerk_enterprise_yaml() -> &'static str {
    r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist:
      stream: versand
  roles:
    stewards:
      stream: versand
    auditor:
      stream: werkstatt
  accounts:
    - id: "sub-alice-001"
      forge: "alice-forge"
      person: "Alice Example"
      memberships:
        - role: stewards
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-101"
    - id: "sub-bob-002"
      forge: "bob-forge"
      memberships:
        - role: auditor
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-102"
  longestTerm: 365
  principles:
    principles: []
  emergency:
    - "sub-emergency-001"
  adapters:
    registry-adapter:
      at: "adapter.adapter-registry-adapter.svc:8443"
      path: "adapter/registry-adapter"
"#
}

fn valid_nordwerk_enterprise_yaml_no_adapters() -> &'static str {
    r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist:
      stream: versand
  roles:
    stewards:
      stream: versand
    auditor:
      stream: werkstatt
  accounts:
    - id: "sub-alice-001"
      forge: "alice-forge"
      person: "Alice Example"
      memberships:
        - role: stewards
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-101"
  longestTerm: 365
  principles:
    principles: []
  emergency:
    - "sub-emergency-001"
"#
}

fn valid_nordwerk_kernel_generated_yaml() -> &'static str {
    r#"declarations:
  adapters:
    registry-adapter:
      at: "adapter.adapter-registry-adapter.svc:8443"
      id: "spiffe://trust.nordwerk.example.org/adapter/registry-adapter"
  authority:
    accounts:
      - forge: "alice-forge"
        id: "sub-alice-001"
        memberships:
          - from: "2026-01-01"
            record: "rec-1"
            subject: "group:/nordwerk/versand/stewards"
            until: "2027-01-01"
          - from: "2026-01-01"
            record: "rec-1"
            subject: "/nordwerk/versand/stewards"
            until: "2027-01-01"
          - from: "2026-01-01"
            record: "rec-1"
            subject: "bearbeitung:vertragsfrist"
            until: "2027-01-01"
        person: "Alice Example"
      - forge: "bob-forge"
        id: "sub-bob-002"
        memberships:
          - from: "2026-01-01"
            record: "rec-2"
            subject: "group:/nordwerk/werkstatt/auditor"
            until: "2027-01-01"
          - from: "2026-01-01"
            record: "rec-2"
            subject: "/nordwerk/werkstatt/auditor"
            until: "2027-01-01"
          - from: "2026-01-01"
            record: "rec-2"
            subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb"
            until: "2027-01-01"
    capabilities:
      - id: "vertragsfrist"
        run: "group:/nordwerk/versand/stewards"
        edges: []
        accepts: []
        results: []
    exceptions: []
    groups:
      - group: "group:/nordwerk/versand/stewards"
        subject: "bearbeitung:vertragsfrist"
    limits:
      - action: "approve"
        amount: 1000
        currency: "EUR"
        subject: "group:/nordwerk/versand/stewards"
    longest_term: 365
    rows:
      - action: "decide"
        capability: "vertragsfrist"
        class: 2
        object_type: "contract"
        row_rule: "r1"
        state: "open"
        subject: "group:/nordwerk/versand/stewards"
        way: "direct"
  bindings:
    - name: "registry-binding"
      system: "registry-system"
      level: 0
      backends:
        - level: 0
          adapter: "registry-adapter"
      types:
        - type: "contract"
          class: 0
          acts:
            - action: "write-contract"
              idempotency: "natural-key"
              input:
                type: "object"
                properties:
                  optionalNote:
                    default: null
      failure:
        timeout: 5000
        retry:
          max: 0
      contract: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  calls:
    - call: "project"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "fold"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "records"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "release-history"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "stop"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "pause"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "resume"
      capability: "vertragsfrist"
      object_type: ""
      subject: "group:/nordwerk/versand/stewards"
    - call: "holds"
      capability: ""
      object_type: "nordwerk"
      subject: "group:/nordwerk/versand/stewards"
    - call: "signals"
      capability: ""
      object_type: "nordwerk"
      subject: "group:/nordwerk/versand/stewards"
    - call: "stream-open"
      capability: ""
      object_type: "nordwerk"
      subject: "group:/nordwerk/versand/stewards"
    - call: "mode"
      capability: ""
      object_type: "nordwerk"
      subject: "group:/nordwerk/versand/stewards"
    - call: "budgets"
      capability: ""
      object_type: "nordwerk"
      subject: "group:/nordwerk/versand/stewards"
      tasks:
        - "c-vertragsfrist"
    - call: "project"
      capability: "vertragsfrist"
      object_type: ""
      subject: "bearbeitung:vertragsfrist"
    - call: "records"
      capability: "vertragsfrist"
      object_type: ""
      subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb"
    - call: "holds"
      capability: ""
      object_type: "nordwerk"
      subject: "bearbeitung:vertragsfrist"
  capabilities:
    - name: "vertragsfrist"
      version: "7.0.0"
      attempts: 3
      carrier: "dispatch/1"
      consent:
        roles:
          - "/nordwerk/versand/stewards"
        window: 3600000
      declaration:
        states:
          review:
            enum:
              - null
              - "approved"
          entscheidung:
            kind: "ask"
            roles:
              - "/nordwerk/werkstatt/auditor"
      table:
        instruction: null
        runData: null
        next:
          - is: null
        states:
          entscheidung:
            instruction:
              kind: "ask"
              roles:
                - "/nordwerk/werkstatt/auditor"
  flow:
    chain: "einstufung/{factory}/{id}"
    classes:
      - "public"
      - "normal"
      - "vertraulich"
      - "streng-vertraulich"
    model: "normal"
    types: {}
  four_eyes:
    - "vertragsfrist"
  rule_sets:
    - name: "vertragsfrist"
      version: "1.0.0"
      verlaengerungsdauer: null
  tables:
    "ex:Leistungsvereinbarung":
      table: "bestand.leistungsvereinbarung"
      columns:
        einheit: "text"
        fall: "text"
      context:
        lauf_einheit: "text"
        lauf_fall: "text"
        lauf_person: "text"
        person: "text"
  views:
    - view: "runs"
      over: "run"
      fields:
        - "chain"
        - "capability"
        - "version"
        - "stream"
        - "began"
        - "end"
      filters:
        - "capability"
        - "end"
streams:
  reads:
    - "vertragsfrist"
"#
}

fn valid_suedlicht_enterprise_yaml() -> &'static str {
    r#"schema: enterprise/v1
enterprise:
  capabilities:
    dispatch-check:
      stream: harbor-ops
  roles:
    operator:
      stream: harbor-ops
    observer:
      stream: lantern-dev
  accounts:
    - id: "sub-carol-01"
      forge: "carol-scm"
      memberships:
        - role: operator
          from: "2026-06-01"
          until: "2027-05-31"
          record: "E-201"
  longestTerm: 365
  adapters:
    ledger-adapter:
      at: "adapter.adapter-ledger-adapter.svc:9443"
      path: "adapter/ledger-adapter"
"#
}

fn valid_suedlicht_kernel_generated_yaml() -> &'static str {
    r#"declarations:
  adapters:
    ledger-adapter:
      at: "adapter.adapter-ledger-adapter.svc:9443"
      id: "spiffe://spiffe.suedlicht.example.net/adapter/ledger-adapter"
  authority:
    accounts:
      - forge: "carol-scm"
        id: "sub-carol-01"
        memberships:
          - from: "2026-06-01"
            record: "r-sl-1"
            subject: "group:/org/suedlicht/ws/harbor-ops/role/operator"
            until: "2027-06-01"
          - from: "2026-06-01"
            record: "r-sl-1"
            subject: "/org/suedlicht/ws/harbor-ops/role/operator"
            until: "2027-06-01"
    capabilities:
      - id: "dispatch-check"
        run: "group:/org/suedlicht/ws/harbor-ops/role/operator"
    rows:
      - action: "execute"
        capability: "dispatch-check"
        class: 1
        object_type: "order"
        row_rule: "sl-1"
        state: "ready"
        subject: "group:/org/suedlicht/ws/harbor-ops/role/operator"
        way: "direct"
  bindings:
    - name: "ledger-binding"
      system: "ledger-system"
      level: 0
      backends:
        - level: 0
          adapter: "ledger-adapter"
      types:
        - type: "order"
          class: 0
          read: true
      failure:
        timeout: 3000
        retry:
          max: 1
      contract: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  calls:
    - call: "project"
      capability: "dispatch-check"
      object_type: ""
      subject: "group:/org/suedlicht/ws/harbor-ops/role/operator"
    - call: "holds"
      capability: ""
      object_type: "suedlicht"
      subject: "group:/org/suedlicht/ws/harbor-ops/role/operator"
    - call: "budgets"
      capability: ""
      object_type: "suedlicht"
      subject: "group:/org/suedlicht/ws/harbor-ops/role/operator"
      tasks:
        - "c-dispatch-check"
  capabilities:
    - name: "dispatch-check"
      version: "1.0.0"
      carrier: "dispatch/1"
      consent:
        roles:
          - "/org/suedlicht/ws/harbor-ops/role/operator"
        window: 3600000
      table:
        runData: null
  flow:
    classes:
      - "open"
      - "internal"
      - "secret"
      - "top-secret"
    model: "internal"
  rule_sets:
    - name: "sl-rules"
      fallback: null
streams:
  reads:
    - "dispatch-check"
"#
}

// ---------------------------------------------------------------------------
// Test 1: Exact RFC 8785 Canonical JSON parity with checked-in `nexus_v2` vectors
// ---------------------------------------------------------------------------

#[test]
fn rfc8785_canonical_json_matches_nexus_v2_vectors_negative_codes_and_record_digests() {
    let vec_dir = kernel_contract_dir().join("rfc8785");

    for name in ["arrays", "french", "unicode", "weird"] {
        let input = fs::read(vec_dir.join("input").join(format!("{name}.json"))).unwrap();
        let expected = fs::read(vec_dir.join("output").join(format!("{name}.json"))).unwrap();
        let parsed = parse_canonical_json(&input).unwrap();
        let actual = canonical_json_bytes(&parsed).unwrap();
        assert_eq!(
            actual, expected,
            "RFC 8785 canonical JSON mismatch on vector `{name}`"
        );
    }

    // String member of `values` + ±2^53 boundary integers (matching `kernel-core/tests/canonical.rs`).
    let extra_ok: [(&[u8], &[u8]); 5] = [
        (
            r#""\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/""#.as_bytes(),
            r#""€$\u000f\nA'B\"\\\\\"/""#.as_bytes(),
        ),
        (b"0", b"0"),
        (b"-0", b"0"),
        (b"9007199254740992", b"9007199254740992"),
        (b"-9007199254740992", b"-9007199254740992"),
    ];
    for (input, expected) in extra_ok {
        let parsed = parse_canonical_json(input).unwrap();
        assert_eq!(canonical_json_bytes(&parsed).unwrap(), expected);
    }

    // All 19 negative vectors from `nexus_v2` `kernel-core/tests/canonical.rs`.
    let structures = fs::read(vec_dir.join("input/structures.json")).unwrap();
    let values = fs::read(vec_dir.join("input/values.json")).unwrap();
    let deep = "[".repeat(129);
    let negative_cases: [(&[u8], CanonicalJsonError, &str); 19] = [
        (
            &structures,
            CanonicalJsonError::Fraction,
            "json-number-fraction",
        ),
        (
            &values,
            CanonicalJsonError::Fraction,
            "json-number-fraction",
        ),
        (
            b"[4.50]",
            CanonicalJsonError::Fraction,
            "json-number-fraction",
        ),
        (
            b"1E30",
            CanonicalJsonError::Exponent,
            "json-number-exponent",
        ),
        (
            b"2e-3",
            CanonicalJsonError::Exponent,
            "json-number-exponent",
        ),
        (
            br#"{"a":1,"\u0061":2}"#,
            CanonicalJsonError::DuplicateKey,
            "json-duplicate-key",
        ),
        (
            b"9007199254740993",
            CanonicalJsonError::IntRange,
            "json-int-range",
        ),
        (
            b"295147905179352825856",
            CanonicalJsonError::IntRange,
            "json-int-range",
        ),
        (br#""\ud83d""#, CanonicalJsonError::Unicode, "json-unicode"),
        (b"\"\xff\"", CanonicalJsonError::Unicode, "json-unicode"),
        (b"[01]", CanonicalJsonError::Syntax, "json-syntax"),
        (b"1.", CanonicalJsonError::Syntax, "json-syntax"),
        (b"1.a", CanonicalJsonError::Syntax, "json-syntax"),
        (b"1e", CanonicalJsonError::Syntax, "json-syntax"),
        (b"1e+", CanonicalJsonError::Syntax, "json-syntax"),
        (b"1ex", CanonicalJsonError::Syntax, "json-syntax"),
        (
            b"10000000000000000.5",
            CanonicalJsonError::Fraction,
            "json-number-fraction",
        ),
        (
            b"10000000000000000e-5",
            CanonicalJsonError::Exponent,
            "json-number-exponent",
        ),
        (deep.as_bytes(), CanonicalJsonError::Depth, "json-depth"),
    ];
    for (input, expected_err, expected_code) in negative_cases {
        let err = parse_canonical_json(input).unwrap_err();
        assert_eq!(err, expected_err);
        assert_eq!(err.code(), expected_code);
    }

    // Three fixed fixture records and their SHA-256 digests from `kernel-core/tests/canonical.rs`.
    let record_fixtures: [(&str, &str, &str); 3] = [
        (
            r#"{
  "typ": "frage.gestellt", "typ_version": 1,
  "chain": "run/r-1", "chain_seq": 0, "key": "r-1/0",
  "data": {}, "refs": []
}"#,
            r#"{"chain":"run/r-1","chain_seq":0,"data":{},"key":"r-1/0","refs":[],"typ":"frage.gestellt","typ_version":1}"#,
            "sha256:1b13cb3525440ce39237fac520912d678b08835677390ea5b9eca6bb19959d53",
        ),
        (
            r#"{"key":"r-1/1","chain_seq":1,"chain":"run/r-1","typ":"frage.beantwortet","typ_version":1,
 "data":{"reason":"gepr\u00fcft:\n\"ja\" \u20ac","options":["ja","nein"],"open":false,"by":null}}"#,
            r#"{"chain":"run/r-1","chain_seq":1,"data":{"by":null,"open":false,"options":["ja","nein"],"reason":"geprüft:\n\"ja\" €"},"key":"r-1/1","typ":"frage.beantwortet","typ_version":1}"#,
            "sha256:5a0028aba4da0c45a18746e75761703bed49f4776d7828d30fa03790937df9d4",
        ),
        (
            r#"{"chain":"task/t-7","chain_seq":9007199254740992,"key":"r-2/3","typ":"usage","typ_version":2,
 "data":{"quantity":-12,"unit":"token","\ud83d\ude00":1,"\uff21":2},
 "refs":[{"key":"blob/1","bytes":4096,"sha256":"00ff"}]}"#,
            r#"{"chain":"task/t-7","chain_seq":9007199254740992,"data":{"quantity":-12,"unit":"token","😀":1,"Ａ":2},"key":"r-2/3","refs":[{"bytes":4096,"key":"blob/1","sha256":"00ff"}],"typ":"usage","typ_version":2}"#,
            "sha256:f3825404ec0bd6230f19508f06b7b84f6f7c5a87cef8ec8bf770f9f4ca07b839",
        ),
    ];
    for (written, expected_form, expected_sha) in record_fixtures {
        let bytes =
            canonical_json_bytes(&parse_canonical_json(written.as_bytes()).unwrap()).unwrap();
        assert_eq!(bytes, expected_form.as_bytes());
        assert_eq!(sha256_prefixed_hex(&bytes), expected_sha);
    }

    // Bootstrap empty authority canonical form.
    let empty_auth = json!({"rows": [], "capabilities": []});
    assert_eq!(
        canonical_json_bytes(&empty_auth).unwrap(),
        EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL
    );

    // RFC 4648 §10 padded base64 test vectors (used by `POST /v1/publish`).
    for (raw, b64) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode_standard_base64(raw.as_bytes()), b64);
    }
}

// ---------------------------------------------------------------------------
// Test 2: Schema-driven `kernel-values.schema.json` forbidden-key & ceiling parity
// ---------------------------------------------------------------------------

#[test]
fn kernel_values_schema_driven_forbidden_keys_and_publish_ceiling_stay_in_lockstep() {
    let schema_raw =
        fs::read_to_string(kernel_contract_dir().join("kernel-values.schema.json")).unwrap();
    let schema: Value = serde_json::from_str(&schema_raw).unwrap();

    // Publish ceiling in `values.schema.json` MUST equal `MAX_CANONICAL_AUTHORITY_BYTES`.
    let schema_max = schema["properties"]["declarations"]["properties"]["publish"]["properties"]
        ["max"]["maximum"]
        .as_u64()
        .unwrap();
    assert_eq!(
        usize::try_from(schema_max).unwrap(),
        MAX_CANONICAL_AUTHORITY_BYTES
    );

    // Every top-level property in `values.schema.json` outside `{declarations, streams}`, PLUS
    // `installationCalls` (nexus_v2#207), MUST be refused inside `kernel/enterprise.generated.yaml`.
    let allowed_top: BTreeSet<&str> = ALLOWED_KERNEL_GENERATED_TOP_LEVEL_KEYS
        .iter()
        .copied()
        .collect();
    let mut forbidden_top: BTreeSet<String> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| !allowed_top.contains(k.as_str()))
        .cloned()
        .collect();
    forbidden_top.insert("installationCalls".to_owned());
    forbidden_top.insert("unknownTopKey".to_owned());
    assert!(forbidden_top.len() >= 20);

    for key in &forbidden_top {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        let generated = format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n{key}: {{}}\n"
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, &generated);
        let report = fx.run_with_webhook_parity();
        assert_has_code(&report, "kernel-generated-forbidden-key");
    }

    // Every installation/chart/ungated/deferred `declarations.*` key (including schema-declared
    // `keys` and `publish`, plus `gate`, `svid`, `principles`, etc.) MUST be refused fail-closed.
    let allowed_decl: BTreeSet<&str> = ALLOWED_KERNEL_GENERATED_DECLARATION_KEYS
        .iter()
        .copied()
        .collect();
    let mut forbidden_decl: BTreeSet<String> = schema["properties"]["declarations"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| !allowed_decl.contains(k.as_str()))
        .cloned()
        .collect();
    for extra in [
        "gate",
        "svid",
        "views_key",
        "principles",
        "keys",
        "publish",
        "chains",
        "usage_kinds",
        "worker",
        "edge",
        "workloads",
        "key_service",
        "latch",
        "watch",
        "reservation_deadline",
        "origin",
        "spiffe_id",
        "forge",
        "obligations",
        "heal",
        "speculate",
        "windows",
        "installed",
    ] {
        forbidden_decl.insert(extra.to_owned());
    }

    for key in &forbidden_decl {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        let generated = format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  {key}: {{}}\n"
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, &generated);
        let report = fx.run_with_webhook_parity();
        assert_has_code(&report, "kernel-generated-forbidden-key");
    }
}

// ---------------------------------------------------------------------------
// Test 3: Positive matrix across BOTH disjoint vocabularies (`nordwerk` + `suedlicht`, W7)
// ---------------------------------------------------------------------------

fn inject_core_adapters_block(inst_yaml: &str, block: &str) -> String {
    let needle = "\n  entry:\n";
    assert!(
        inst_yaml.contains(needle),
        "expected `  entry:` anchor in installation.yaml"
    );
    inst_yaml.replacen(needle, &format!("\n{block}  entry:\n"), 1)
}

fn enable_w1_adapter_on_head(fx: &W2Fixture, vocab: &str, active: bool) {
    let inst = fs::read_to_string(fx.head.join("installation.yaml")).unwrap();
    let lifecycle = if active { "active" } else { "disabled" };
    let keys_json = r#"{"keys":[{"id":"node-1","scheme":"ed25519","public":"22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add","kinds":["gate","checkpoint"],"from":"1970-01-01T00:00:00Z"}]}"#;
    match vocab {
        "nordwerk" => {
            let block = "    adapters:\n      adapterChart: \"oci://registry.nordwerk.example.org/charts/adapter:0.1.0@sha256:1111111111111111111111111111111111111111111111111111111111111111\"\n      spiffeHelperImage: \"registry.nordwerk.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n      podSecurityVersion: \"v1.36\"\n      nodeSelector:\n        nw.example.org/pool: core-adapters\n      declared:\n        - name: registry-adapter\n          port: 8443\n";
            fx.write_head(
                "installation.yaml",
                &inject_core_adapters_block(&inst, block),
            );
            fx.write_head(
                "adapters/registry-adapter/adapter.yaml",
                &format!(
                    "schema: workspaces/v1\nadapter:\n  name: registry-adapter\n  kind: reference-pg\n  lifecycle: {lifecycle}\n  image: \"registry.nordwerk.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:3333333333333333333333333333333333333333333333333333333333333333\"\n  port: 8443\n  replicas: 1\n  resources:\n    requests:\n      cpu: 50m\n      memory: 64Mi\n      ephemeralStorage: 32Mi\n    limits:\n      cpu: 250m\n      memory: 256Mi\n      ephemeralStorage: 128Mi\n  schema: registry_state\n  databaseImage: \"registry.nordwerk.example.org/mirror/library/postgres:17.5-alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444\"\n  databaseTarget:\n    service: adapter-registry-adapter/postgres\n    port: 5432\n  databaseSecret:\n    name: registry-pg-creds\n    key: url\n    passwordKey: password\n  databaseTlsSecret:\n    name: registry-pg-tls\n  databaseCaConfigMap:\n    name: registry-pg-ca\n    key: ca.crt\n"
                ),
            );
            if active {
                fx.write_head(
                    "adapters/registry-adapter/binding.json",
                    r#"{"name":"registry-binding","system":"registry-system","level":0,"backends":[{"level":0,"adapter":"registry-adapter"}],"types":[{"type":"contract","class":0,"acts":[{"action":"write-contract","idempotency":"natural-key","input":{"type":"object","properties":{"optionalNote":{"default":null}}}}]}],"failure":{"timeout":5000,"retry":{"max":0}},"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#,
                );
                fx.write_head("adapters/registry-adapter/keys.json", keys_json);
            }
        }
        "suedlicht" => {
            let block = "    adapters:\n      adapterChart: \"oci://mirror.suedlicht.example.net/library/charts/adapter:0.1.0@sha256:1111111111111111111111111111111111111111111111111111111111111111\"\n      spiffeHelperImage: \"mirror.suedlicht.example.net/library/spiffe-helper:0.12.3@sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n      podSecurityVersion: \"v1.36\"\n      nodeSelector:\n        sl.example.net/tier: core-adapters\n      declared:\n        - name: ledger-adapter\n          port: 9443\n";
            fx.write_head(
                "installation.yaml",
                &inject_core_adapters_block(&inst, block),
            );
            fx.write_head(
                "adapters/ledger-adapter/adapter.yaml",
                &format!(
                    "schema: workspaces/v1\nadapter:\n  name: ledger-adapter\n  kind: reference-pg\n  lifecycle: {lifecycle}\n  image: \"mirror.suedlicht.example.net/library/reference-adapter:0.1.0@sha256:3333333333333333333333333333333333333333333333333333333333333333\"\n  port: 9443\n  replicas: 1\n  resources:\n    requests:\n      cpu: 50m\n      memory: 64Mi\n      ephemeralStorage: 32Mi\n    limits:\n      cpu: 250m\n      memory: 256Mi\n      ephemeralStorage: 128Mi\n  schema: ledger_state\n  databaseImage: \"mirror.suedlicht.example.net/library/postgres:17.5-alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444\"\n  databaseTarget:\n    service: adapter-ledger-adapter/postgres\n    port: 5432\n  databaseSecret:\n    name: ledger-pg-creds\n    key: url\n    passwordKey: password\n  databaseTlsSecret:\n    name: ledger-pg-tls\n  databaseCaConfigMap:\n    name: ledger-pg-ca\n    key: ca.crt\n"
                ),
            );
            if active {
                fx.write_head(
                    "adapters/ledger-adapter/binding.json",
                    r#"{"name":"ledger-binding","system":"ledger-system","level":0,"backends":[{"level":0,"adapter":"ledger-adapter"}],"types":[{"type":"order","class":0,"read":true}],"failure":{"timeout":3000,"retry":{"max":1}},"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#,
                );
                fx.write_head("adapters/ledger-adapter/keys.json", keys_json);
            }
        }
        other => panic!("unexpected vocab `{other}`"),
    }
}

#[test]
fn valid_enterprise_and_kernel_generated_slots_admit_across_disjoint_vocabularies() {
    // 1. Pre-`bind` state: `enterprise/<enterprise>.yaml` alone without `kernel/` (with matching
    //    disabled W1 adapter slot for its declared adapter) -> ADMITTED.
    for (vocab, ent_path, ent_yaml) in [
        (
            "nordwerk",
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        ),
        (
            "suedlicht",
            "enterprise/suedlicht-ops.yaml",
            valid_suedlicht_enterprise_yaml(),
        ),
    ] {
        let fx = W2Fixture::from_vocab(vocab);
        enable_w1_adapter_on_head(&fx, vocab, false);
        fx.write_head(ent_path, ent_yaml);
        let report = fx.run_with_webhook_parity();
        assert!(
            report.is_ok(),
            "pre-bind enterprise file failed for `{vocab}`: {:?}",
            report.findings
        );
    }

    // 2. Full state with carried `null`s in `rule_sets[]`, `capabilities[]`, `bindings[]` + unique
    //    `accounts[].forge` + installation-specific `groupScheme` + W1 active adapter -> ADMITTED.
    for (vocab, ent_path, ent_yaml, kern_yaml) in [
        (
            "nordwerk",
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
            valid_nordwerk_kernel_generated_yaml(),
        ),
        (
            "suedlicht",
            "enterprise/suedlicht-ops.yaml",
            valid_suedlicht_enterprise_yaml(),
            valid_suedlicht_kernel_generated_yaml(),
        ),
    ] {
        let fx = W2Fixture::from_vocab(vocab);
        enable_w1_adapter_on_head(&fx, vocab, true);
        fx.write_head(ent_path, ent_yaml);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, kern_yaml);
        let report = fx.run_with_webhook_parity();
        assert!(
            report.is_ok(),
            "full enterprise + kernel.generated failed for `{vocab}`: {:?}",
            report.findings
        );
    }

    // 3. Adding `installation.core` together with `enterprise/` + `kernel/` + `adapters/` in one PR -> ADMITTED.
    let fx = W2Fixture::from_vocab("standalone");
    // Copy full nordwerk tree onto head (adds `installation.core` + streams + enterprise + kernel).
    let _ = fs::remove_dir_all(&fx.head);
    copy_decl_tree(&fixtures_dir().join("nordwerk"), &fx.head);
    // Keep standalone streams absent only if tombstoned; instead use clean bootstrap base -> head.
    let _ = fs::remove_dir_all(&fx.base);
    fs::create_dir_all(&fx.base).unwrap();
    // Bootstrap requires active/sleeping streams only.
    let _ = fs::remove_file(fx.head.join("streams/abrechnung.yaml"));
    let _ = fs::remove_file(fx.head.join("streams/lagerplanung.yaml"));
    let _ = fs::remove_file(fx.head.join("streams/pruefstand.yaml"));
    enable_w1_adapter_on_head(&fx, "nordwerk", true);
    fx.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx.write_head(
        KERNEL_GENERATED_REPO_PATH,
        valid_nordwerk_kernel_generated_yaml(),
    );
    let report = fx.run_with_webhook_parity();
    assert!(
        report.is_ok(),
        "adding core + enterprise + kernel + adapters on head must pass: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Test 4: Standalone refusal, removing `core`, non-empty bootstrap `base`, root hygiene
// ---------------------------------------------------------------------------

#[test]
fn standalone_mode_and_root_hygiene_refuse_enterprise_kernel_and_unknown_entries() {
    // 1. Standalone (`installation.core` omitted) refuses `enterprise/` and `kernel/`.
    let fx_sa_ent = W2Fixture::from_vocab("standalone");
    fx_sa_ent.write_head(
        "enterprise/meridian-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles:\n    ops:\n      stream: atelier\n",
    );
    assert_has_code(
        &fx_sa_ent.run_with_webhook_parity(),
        "enterprise-slot-requires-core",
    );

    let fx_sa_kern = W2Fixture::from_vocab("standalone");
    fx_sa_kern.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n",
    );
    let rep_sa_kern = fx_sa_kern.run_with_webhook_parity();
    assert_has_code(&rep_sa_kern, "kernel-slot-requires-core");

    // 2. Removing `installation.core` on `head` while `enterprise/` remains -> REFUSED.
    let fx_drop_core = W2Fixture::from_vocab("nordwerk");
    fx_drop_core.write_base(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_drop_core.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    // Replace head installation.yaml with standalone installation (no `core`).
    fs::copy(
        fixtures_dir().join("standalone/installation.yaml"),
        fx_drop_core.head.join("installation.yaml"),
    )
    .unwrap();
    assert_has_code(
        &fx_drop_core.run_with_webhook_parity(),
        "enterprise-slot-requires-core",
    );

    // 3. `base` containing `enterprise/` without `installation.yaml` is NOT empty bootstrap!
    let fx_bad_base = W2Fixture::from_vocab("nordwerk");
    let _ = fs::remove_dir_all(&fx_bad_base.base);
    fs::create_dir_all(&fx_bad_base.base).unwrap();
    fx_bad_base.write_base(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    let rep_bad_base = fx_bad_base.run_with_webhook_parity();
    assert_has_code(&rep_bad_base, "missing-installation-file");
    assert_has_code(&rep_bad_base, "enterprise-slot-requires-core");

    // 4. Unknown root entries (`bff/`, `sources.json`, `README.md`) refused on BOTH standalone and
    //    kernel-enabled installations; `adapters/` is refused fail-closed without `core` /
    //    `core.adapters` (`SPEC.md` §8.5).
    for (vocab, expected_adapter_code) in [
        ("standalone", "adapters-slot-requires-core"),
        ("nordwerk", "adapters-slot-requires-core-adapters"),
    ] {
        let fx_ad = W2Fixture::from_vocab(vocab);
        fx_ad.write_head("adapters/bestand/binding.json", "{}\n");
        assert_has_code(&fx_ad.run_with_webhook_parity(), expected_adapter_code);

        for (rel, content) in [
            ("bff/rights.json", "{}\n"),
            ("sources.json", "{}\n"),
            ("README.md", "# stray\n"),
        ] {
            let fx = W2Fixture::from_vocab(vocab);
            fx.write_head(rel, content);
            assert_has_code(&fx.run_with_webhook_parity(), "unexpected-root-entry");
        }
        // Root dot-entries (`.github/workflows/ci.yaml`, `.gitignore`) remain admitted.
        let fx_dot = W2Fixture::from_vocab(vocab);
        fx_dot.write_head(".gitignore", "*.tmp\n");
        fx_dot.write_head(".github/CODEOWNERS", "* @owners\n");
        let rep_dot = fx_dot.run_with_webhook_parity();
        assert!(
            rep_dot.is_ok(),
            "root dot-entries must stay admitted on `{vocab}`: {:?}",
            rep_dot.findings
        );
    }

    // 5. `kernel/values.yaml`, empty `enterprise/` / `kernel/`, non-dir `enterprise`/`kernel`,
    //    multiple files in `enterprise/`, invalid filenames, dotfiles, subdirs, symlinks.
    let fx_kval = W2Fixture::from_vocab("nordwerk");
    fx_kval.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_kval.write_head("kernel/values.yaml", "image: foo\n");
    assert_has_code(
        &fx_kval.run_with_webhook_parity(),
        "unexpected-kernel-entry",
    );

    let fx_orphan_kern = W2Fixture::from_vocab("nordwerk");
    fx_orphan_kern.write_head(
        KERNEL_GENERATED_REPO_PATH,
        valid_nordwerk_kernel_generated_yaml(),
    );
    assert_has_code(
        &fx_orphan_kern.run_with_webhook_parity(),
        "kernel-generated-requires-enterprise",
    );

    let fx_empty_ent = W2Fixture::from_vocab("nordwerk");
    fs::create_dir_all(fx_empty_ent.head.join("enterprise")).unwrap();
    assert_has_code(
        &fx_empty_ent.run_with_webhook_parity(),
        "empty-enterprise-directory",
    );

    let fx_empty_kern = W2Fixture::from_vocab("nordwerk");
    fx_empty_kern.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fs::create_dir_all(fx_empty_kern.head.join("kernel")).unwrap();
    assert_has_code(
        &fx_empty_kern.run_with_webhook_parity(),
        "empty-kernel-directory",
    );

    let fx_multi_ent = W2Fixture::from_vocab("nordwerk");
    fx_multi_ent.write_head("enterprise/alpha.yaml", valid_nordwerk_enterprise_yaml());
    fx_multi_ent.write_head("enterprise/beta.yaml", valid_nordwerk_enterprise_yaml());
    assert_has_code(
        &fx_multi_ent.run_with_webhook_parity(),
        "multiple-enterprise-files",
    );

    let fx_bad_ent_name = W2Fixture::from_vocab("nordwerk");
    fx_bad_ent_name.write_head("enterprise/1bad.yaml", valid_nordwerk_enterprise_yaml());
    assert_has_code(
        &fx_bad_ent_name.run_with_webhook_parity(),
        "invalid-enterprise-filename",
    );

    let fx_ent_yml = W2Fixture::from_vocab("nordwerk");
    fx_ent_yml.write_head("enterprise/nordwerk.yml", valid_nordwerk_enterprise_yaml());
    assert_has_code(
        &fx_ent_yml.run_with_webhook_parity(),
        "invalid-enterprise-filename",
    );

    let fx_ent_file_root = W2Fixture::from_vocab("nordwerk");
    fx_ent_file_root.write_head("enterprise", "not a dir\n");
    assert_has_code(
        &fx_ent_file_root.run_with_webhook_parity(),
        "unexpected-enterprise-entry",
    );

    let fx_kern_file_root = W2Fixture::from_vocab("nordwerk");
    fx_kern_file_root.write_head("kernel", "not a dir\n");
    assert_has_code(
        &fx_kern_file_root.run_with_webhook_parity(),
        "unexpected-kernel-entry",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let fx_sym = W2Fixture::from_vocab("nordwerk");
        fs::create_dir_all(fx_sym.head.join("enterprise")).unwrap();
        symlink(
            "../installation.yaml",
            fx_sym.head.join("enterprise/link.yaml"),
        )
        .unwrap();
        assert_has_code(
            &fx_sym.run_with_webhook_parity(),
            "declaration-symlink-forbidden",
        );
    }
}

// ---------------------------------------------------------------------------
// Test 5: Exact YAML `null` rule, `spiffe://` exclusion, unique `forge`, size ceiling
// ---------------------------------------------------------------------------

#[test]
fn yaml_null_rules_spiffe_exclusion_unique_forge_and_authority_size_ceiling_enforced() {
    // 1. Forbidden YAML `null`s in Helm-merged maps, top-level/direct keys, and bare list elements.
    let bad_null_docs: &[&str] = &[
        "declarations: null\n",
        "declarations:\n  authority: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_sets: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  bindings: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_sets:\n    - null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  bindings:\n    - null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - subject: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  flow:\n    model: normal\n    classes: [public, normal, vertraulich, streng-vertraulich]\n    extra: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  adapters:\n    a:\n      at: \"a.svc:8443\"\n      id: \"spiffe://trust.nordwerk.example.org/adapters/a\"\n      extra: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\nstreams:\n  reads: null\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\nstreams:\n  reads:\n    - null\n",
    ];
    for (idx, doc) in bad_null_docs.iter().enumerate() {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        let rep = fx.run_with_webhook_parity();
        assert_has_code(&rep, "kernel-generated-null-forbidden");
        assert!(!rep.is_ok(), "null case #{idx} must fail");
    }

    // 2. Case-insensitive `spiffe://` refused across ALL `declarations.authority` subject fields.
    let spiffe_cases: &[&str] = &[
        "declarations:\n  authority:\n    capabilities:\n      - id: c1\n        run: \"spiffe://trust.nordwerk.example.org/stream/versand\"\n    rows: []\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - subject: \"SPIFFE://trust.nordwerk.example.org/stream/versand\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"SpIfFe://trust.nordwerk.example.org/user/a\"\n        memberships: []\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"sub-1\"\n        forge: \"SPIFFE://trust.nordwerk.example.org/user/a\"\n        memberships: []\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"sub-1\"\n        memberships:\n          - subject: \"spiffe://trust.nordwerk.example.org/stream/versand\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    groups:\n      - subject: \"SPIFFE://trust.nordwerk.example.org/stream/versand\"\n        group: \"group:/nordwerk/versand/stewards\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    groups:\n      - subject: \"sub-1\"\n        group: \"spiffe://trust.nordwerk.example.org/group/x\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    limits:\n      - subject: \"spiffe://trust.nordwerk.example.org/stream/versand\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    exceptions:\n      - subject: \"SpIfFe://trust.nordwerk.example.org/stream/versand\"\n        start: \"group:/nordwerk/versand/stewards\"\n",
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    exceptions:\n      - subject: \"group:/nordwerk/versand/stewards\"\n        start: \"SPIFFE://trust.nordwerk.example.org/stream/versand\"\n",
    ];
    for doc in spiffe_cases {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        assert_has_code(
            &fx.run_with_webhook_parity(),
            "authority-spiffe-subject-forbidden",
        );
    }

    // 3. Case-insensitive `spiffe://` refused in `enterprise.accounts[].{id, forge, person}` and `emergency[]`.
    for bad_ent in [
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: \"SPIFFE://trust.nordwerk.example.org/x\"\n      memberships: []\n",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: \"sub-1\"\n      forge: \"SpIfFe://trust.nordwerk.example.org/x\"\n      memberships: []\n",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: \"sub-1\"\n      person: \"spiffe://trust.nordwerk.example.org/x\"\n      memberships: []\n",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  emergency:\n    - \"spiffe://trust.nordwerk.example.org/x\"\n",
    ] {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head("enterprise/nordwerk-ent.yaml", bad_ent);
        assert_has_code(
            &fx.run_with_webhook_parity(),
            "enterprise-spiffe-subject-forbidden",
        );
    }

    // 4. Case-insensitive duplicate `accounts[].forge`, duplicate `accounts[].id`, reserved
    //    `forge:` account ID prefix, and whitespace-padded IDs/forges refused on BOTH
    //    `enterprise` and `declarations.authority` (`nexus_v2#207`).
    let fx_dup_ent = W2Fixture::from_vocab("nordwerk");
    fx_dup_ent.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: sub-1\n      forge: Shared-Login\n      memberships: []\n    - id: sub-2\n      forge: shared-login\n      memberships: []\n",
    );
    assert_has_code(
        &fx_dup_ent.run_with_webhook_parity(),
        "enterprise-duplicate-forge-login",
    );

    let fx_dup_ent_id = W2Fixture::from_vocab("nordwerk");
    fx_dup_ent_id.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: sub-dup\n      memberships: []\n    - id: sub-dup\n      memberships: []\n",
    );
    assert_has_code(
        &fx_dup_ent_id.run_with_webhook_parity(),
        "enterprise-duplicate-account-id",
    );

    let fx_reserved_ent_id = W2Fixture::from_vocab("nordwerk");
    fx_reserved_ent_id.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: \"FORGE:alice\"\n      memberships: []\n",
    );
    assert_has_code(
        &fx_reserved_ent_id.run_with_webhook_parity(),
        "enterprise-reserved-account-id",
    );

    let fx_ws_ent = W2Fixture::from_vocab("nordwerk");
    fx_ws_ent.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles: {}\n  accounts:\n    - id: sub-1\n      forge: \" alice \"\n      memberships: []\n",
    );
    assert_has_code(
        &fx_ws_ent.run_with_webhook_parity(),
        "schema-invalid-format",
    );

    let fx_dup_auth = W2Fixture::from_vocab("nordwerk");
    fx_dup_auth.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_dup_auth.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: sub-1\n        forge: Dup-Login\n        memberships: []\n      - id: sub-2\n        forge: dup-login\n        memberships: []\n",
    );
    assert_has_code(
        &fx_dup_auth.run_with_webhook_parity(),
        "authority-duplicate-forge-login",
    );

    let fx_dup_auth_id = W2Fixture::from_vocab("nordwerk");
    fx_dup_auth_id.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_dup_auth_id.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: sub-dup\n        memberships: []\n      - id: sub-dup\n        memberships: []\n",
    );
    assert_has_code(
        &fx_dup_auth_id.run_with_webhook_parity(),
        "authority-duplicate-account-id",
    );

    let fx_reserved_auth_id = W2Fixture::from_vocab("nordwerk");
    fx_reserved_auth_id.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_reserved_auth_id.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"forge:alice\"\n        memberships: []\n",
    );
    assert_has_code(
        &fx_reserved_auth_id.run_with_webhook_parity(),
        "authority-reserved-account-id",
    );

    let fx_person_spiffe_auth = W2Fixture::from_vocab("nordwerk");
    fx_person_spiffe_auth.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_person_spiffe_auth.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: sub-1\n        person: \"spiffe://trust.nordwerk.example.org/p\"\n        memberships: []\n",
    );
    assert_has_code(
        &fx_person_spiffe_auth.run_with_webhook_parity(),
        "authority-spiffe-subject-forbidden",
    );

    // 5. Missing explicit `capabilities` or `rows` in `declarations.authority` -> REFUSED.
    for missing in [
        "declarations:\n  authority:\n    rows: []\n",
        "declarations:\n  authority:\n    capabilities: []\n",
    ] {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, missing);
        assert_has_code(&fx.run_with_webhook_parity(), "schema-missing-field");
    }

    // 6. Exact canonical `declarations.authority` byte ceiling: 786,423 admitted, 786,424 refused!
    let base_prefix = r#"{"capabilities":[],"rows":[{"row_rule":""#;
    let base_suffix = r#"","subject":"bearbeitung:vertragsfrist"}]}"#;
    let exact_pad = MAX_CANONICAL_AUTHORITY_BYTES - base_prefix.len() - base_suffix.len();

    let fx_exact = W2Fixture::from_vocab("nordwerk");
    fx_exact.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml_no_adapters(),
    );
    fx_exact.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - row_rule: \"{}\"\n        subject: \"bearbeitung:vertragsfrist\"\n",
            "a".repeat(exact_pad)
        ),
    );
    let rep_exact = fx_exact.run_with_webhook_parity();
    assert!(
        rep_exact.is_ok(),
        "exact 786,423-byte authority must pass: {:?}",
        rep_exact.findings
    );

    let fx_over = W2Fixture::from_vocab("nordwerk");
    fx_over.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_over.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - row_rule: \"{}\"\n        subject: \"bearbeitung:vertragsfrist\"\n",
            "a".repeat(exact_pad + 1)
        ),
    );
    assert_has_code(&fx_over.run_with_webhook_parity(), "authority-too-large");
}

// ---------------------------------------------------------------------------
// Test 6: `capabilities`, `flow`, `calls`, `adapters`, and cross-file Stream/usesKernel checks
// ---------------------------------------------------------------------------

#[test]
fn capabilities_flow_calls_adapters_and_cross_file_stream_guards_fail_closed() {
    // 1. Confined `wasm-core/1` carrier contract (`SPEC.md` §8.4):
    //    - unknown carrier refused (`kernel-capability-invalid-carrier`)
    //    - `wasm-core/1` without `module` refused (`kernel-capability-module-missing`)
    //    - `wasm-core/1` with unconfined/traversal/nested/bad-ext `module` refused (`kernel-capability-module-invalid`)
    //    - `dispatch/1` with `module` refused (`kernel-capability-module-forbidden`)
    //    - `wasm-core/1` with strictly confined `/var/run/nexus/modules/<safe>.wasm` ADMITTED
    //    - top-level `modules` in Layer 1 refused (`kernel-generated-forbidden-key`)
    let fx_unknown_carrier = W2Fixture::from_vocab("nordwerk");
    fx_unknown_carrier.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_unknown_carrier.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      carrier: \"native/1\"\n",
    );
    assert_has_code(
        &fx_unknown_carrier.run_with_webhook_parity(),
        "kernel-capability-invalid-carrier",
    );

    let fx_wasm_missing = W2Fixture::from_vocab("nordwerk");
    fx_wasm_missing.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_wasm_missing.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      carrier: \"wasm-core/1\"\n",
    );
    assert_has_code(
        &fx_wasm_missing.run_with_webhook_parity(),
        "kernel-capability-module-missing",
    );

    for bad_mod in [
        "/etc/passwd",
        "/var/run/nexus/modules/../svid/svid_key.pem",
        "/var/run/nexus/modules/sub/cap-1.0.0.wasm",
        "/var/run/nexus/modules/a..b.wasm",
        "/var/run/nexus/modules/.hidden.wasm",
        "/var/run/nexus/modules/Cap-1.0.0.wasm",
        "/var/run/nexus/modules/cap-1.0.0.so",
        "/var/run/nexus/modules/.wasm",
        &format!("/var/run/nexus/modules/{}.wasm", "a".repeat(125)),
    ] {
        let fx_bad_wasm = W2Fixture::from_vocab("nordwerk");
        fx_bad_wasm.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx_bad_wasm.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      carrier: \"wasm-core/1\"\n      module: \"{bad_mod}\"\n"
            ),
        );
        assert_has_code(
            &fx_bad_wasm.run_with_webhook_parity(),
            "kernel-capability-module-invalid",
        );
    }

    let ent_no_adapters = "schema: enterprise/v1\nenterprise:\n  capabilities:\n    vertragsfrist:\n      stream: versand\n  roles:\n    stewards:\n      stream: versand\n";
    let fx_wasm_ok = W2Fixture::from_vocab("nordwerk");
    fx_wasm_ok.write_head("enterprise/nordwerk-ent.yaml", ent_no_adapters);
    fx_wasm_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      version: \"7.4.0\"\n      carrier: \"wasm-core/1\"\n      module: \"/var/run/nexus/modules/leistungsanfrage-7.4.0.wasm\"\n",
    );
    let rep_wasm_ok = fx_wasm_ok.run_with_webhook_parity();
    assert!(
        rep_wasm_ok.is_ok(),
        "confined wasm-core/1 module path must pass: {:?}",
        rep_wasm_ok.findings
    );

    let fx_top_modules = W2Fixture::from_vocab("nordwerk");
    fx_top_modules.write_head("enterprise/nordwerk-ent.yaml", ent_no_adapters);
    fx_top_modules.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "modules:\n  configMaps: [evil]\ndeclarations:\n  authority:\n    capabilities: []\n    rows: []\n",
    );
    assert_has_code(
        &fx_top_modules.run_with_webhook_parity(),
        "kernel-generated-forbidden-key",
    );

    let fx_mod = W2Fixture::from_vocab("nordwerk");
    fx_mod.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_mod.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      carrier: \"dispatch/1\"\n      module: \"/etc/passwd\"\n",
    );
    assert_has_code(
        &fx_mod.run_with_webhook_parity(),
        "kernel-capability-module-forbidden",
    );

    // 1b. Size bounds: `kernel/enterprise.generated.yaml` > 1 MiB (<= 4 MiB) is admitted across
    //     both offline check and webhook parity, while > 4 MiB fails closed (`declaration-too-large`)
    //     and hand-authored `enterprise/<name>.yaml` remains strictly capped at 1 MiB.
    let fx_large_kern = W2Fixture::from_vocab("nordwerk");
    fx_large_kern.write_head("enterprise/nordwerk-ent.yaml", ent_no_adapters);
    let padded_1_2_mib = format!(
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n# {}\n",
        "x".repeat(1_200_000)
    );
    fx_large_kern.write_head(KERNEL_GENERATED_REPO_PATH, &padded_1_2_mib);
    let rep_large_kern = fx_large_kern.run_with_webhook_parity();
    assert!(
        rep_large_kern.is_ok(),
        "1.2 MiB kernel/enterprise.generated.yaml must pass (<= 4 MiB): {:?}",
        rep_large_kern.findings
    );

    let fx_huge_kern = W2Fixture::from_vocab("nordwerk");
    fx_huge_kern.write_head("enterprise/nordwerk-ent.yaml", ent_no_adapters);
    let padded_4_1_mib = format!(
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n# {}\n",
        "x".repeat(4 * 1024 * 1024 + 64)
    );
    fx_huge_kern.write_head(KERNEL_GENERATED_REPO_PATH, &padded_4_1_mib);
    assert_has_code(
        &fx_huge_kern.run_with_webhook_parity(),
        "declaration-too-large",
    );

    let fx_huge_ent = W2Fixture::from_vocab("nordwerk");
    let padded_ent_1_1_mib = format!(
        "{}\n# {}\n",
        valid_nordwerk_enterprise_yaml(),
        "x".repeat(1024 * 1024 + 64)
    );
    fx_huge_ent.write_head("enterprise/nordwerk-ent.yaml", &padded_ent_1_1_mib);
    assert_has_code(
        &fx_huge_ent.run_with_webhook_parity(),
        "declaration-too-large",
    );

    // 2. `flow.model` and ordered `flow.classes` exact equality.
    let fx_model = W2Fixture::from_vocab("nordwerk");
    fx_model.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_model.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  flow:\n    model: \"vertraulich\"\n    classes: [public, normal, vertraulich, streng-vertraulich]\n",
    );
    assert_has_code(
        &fx_model.run_with_webhook_parity(),
        "kernel-flow-model-mismatch",
    );

    let fx_classes = W2Fixture::from_vocab("nordwerk");
    fx_classes.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_classes.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  flow:\n    model: \"normal\"\n    classes: [normal, public, vertraulich, streng-vertraulich]\n",
    );
    assert_has_code(
        &fx_classes.run_with_webhook_parity(),
        "kernel-flow-classes-mismatch",
    );

    // 3. `declarations.calls`: `tasks` field, `spiffe://` subject, foreign factory, unknown stream,
    //    and every forbidden built-in / installationCalls call (including Factory-scoped `stop`).
    let fx_tasks = W2Fixture::from_vocab("nordwerk");
    fx_tasks.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_tasks.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: \"group:/nordwerk/versand/stewards\"\n      call: \"project\"\n      capability: \"c1\"\n      object_type: \"\"\n      tasks: [\"betrieb/versand\"]\n",
    );
    assert_has_code(
        &fx_tasks.run_with_webhook_parity(),
        "kernel-call-forbidden-field",
    );

    let fx_call_spiffe = W2Fixture::from_vocab("nordwerk");
    fx_call_spiffe.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_call_spiffe.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: \"spiffe://trust.nordwerk.example.org/stream/versand\"\n      call: \"project\"\n      capability: \"c1\"\n      object_type: \"\"\n",
    );
    assert_has_code(
        &fx_call_spiffe.run_with_webhook_parity(),
        "kernel-call-spiffe-subject-forbidden",
    );

    let fx_call_foreign = W2Fixture::from_vocab("nordwerk");
    fx_call_foreign.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_call_foreign.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: \"group:/otherfac/versand/stewards\"\n      call: \"project\"\n      capability: \"c1\"\n      object_type: \"\"\n",
    );
    assert_has_code(
        &fx_call_foreign.run_with_webhook_parity(),
        "kernel-call-foreign-factory",
    );

    let fx_call_tomb = W2Fixture::from_vocab("nordwerk");
    fx_call_tomb.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_call_tomb.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: \"group:/nordwerk/alt-archiv/stewards\"\n      call: \"project\"\n      capability: \"c1\"\n      object_type: \"\"\n",
    );
    assert_has_code(
        &fx_call_tomb.run_with_webhook_parity(),
        "kernel-call-unknown-stream",
    );

    // Every forbidden call name + Factory-scoped `stop`.
    for (call, cap, ot) in [
        ("publish", "", ""),
        ("gate", "", "code"),
        ("usage-append", "", "nordwerk"),
        ("stream-quiesce", "", "nordwerk"),
        ("stream-resume", "", "nordwerk"),
        ("checkpoint", "", ""),
        ("checkpoint-proof", "", ""),
        ("archive", "", ""),
        ("set-mode", "", "nordwerk"),
        ("budget", "", "nordwerk"),
        ("unknown-factory-call", "", "nordwerk"),
        ("link", "c1", ""),
        ("release-propose", "", "pointer"),
        ("lift", "c1", ""),
        ("withdraw", "c1", ""),
        ("deliver", "c1", ""),
        ("authorize", "c1", ""),
        ("lease-acquire", "", "nordwerk"),
        ("flows", "", "nordwerk"),
        ("replay-export", "", "nordwerk"),
        ("decision-write", "", "nordwerk"),
        ("stop", "", "nordwerk"),
    ] {
        assert!(
            !(ALLOWED_CAPABILITY_CALLS.contains(&call) && !cap.is_empty() && ot.is_empty()),
            "test bug: {call}"
        );
        assert!(
            !(ALLOWED_FACTORY_CALLS.contains(&call) && cap.is_empty() && !ot.is_empty()),
            "test bug: {call}"
        );
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - subject: \"group:/nordwerk/versand/stewards\"\n      call: \"{call}\"\n      capability: \"{cap}\"\n      object_type: \"{ot}\"\n"
            ),
        );
        let rep = fx.run_with_webhook_parity();
        assert_has_code(&rep, "kernel-call-forbidden");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "kernel-call-forbidden" && f.message.contains(call)),
            "expected `kernel-call-forbidden` finding naming `{call}`, got {:?}",
            rep.findings
        );
    }

    // 4. Adapter SPIFFE path/ID & trust-domain checks.
    for bad_path in ["stream", "stream/versand/adapter"] {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            &format!(
                "schema: enterprise/v1\nenterprise:\n  capabilities: {{}}\n  roles: {{}}\n  adapters:\n    bad:\n      at: \"a.svc:8443\"\n      path: \"{bad_path}\"\n"
            ),
        );
        assert_has_code(
            &fx.run_with_webhook_parity(),
            "enterprise-adapter-stream-path-forbidden",
        );
    }

    for reserved_path in ["core/workspace-controller", "core/kernel"] {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            &format!(
                "schema: enterprise/v1\nenterprise:\n  capabilities: {{}}\n  roles: {{}}\n  adapters:\n    bad:\n      at: \"a.svc:8443\"\n      path: \"{reserved_path}\"\n"
            ),
        );
        assert_has_code(
            &fx.run_with_webhook_parity(),
            "enterprise-adapter-reserved-spiffe-path",
        );
    }

    let fx_ad_foreign = W2Fixture::from_vocab("nordwerk");
    fx_ad_foreign.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_ad_foreign.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  adapters:\n    bad:\n      at: \"a.svc:8443\"\n      id: \"spiffe://foreign.example.org/adapters/bad\"\n",
    );
    assert_has_code(
        &fx_ad_foreign.run_with_webhook_parity(),
        "kernel-adapter-foreign-trust-domain",
    );

    let fx_ad_stream = W2Fixture::from_vocab("nordwerk");
    fx_ad_stream.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_ad_stream.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  adapters:\n    bad:\n      at: \"a.svc:8443\"\n      id: \"spiffe://trust.nordwerk.example.org/stream/versand\"\n",
    );
    assert_has_code(
        &fx_ad_stream.run_with_webhook_parity(),
        "kernel-adapter-stream-path-forbidden",
    );

    let fx_ad_ctrl = W2Fixture::from_vocab("nordwerk");
    fx_ad_ctrl.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_ad_ctrl.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  adapters:\n    bad:\n      at: \"a.svc:8443\"\n      id: \"spiffe://trust.nordwerk.example.org/core/workspace-controller\"\n",
    );
    assert_has_code(
        &fx_ad_ctrl.run_with_webhook_parity(),
        "kernel-adapter-reserved-spiffe-id",
    );

    // 5. Cross-file Stream / `usesKernel` / tombstone checks.
    // `werkstatt` in `nordwerk` has `usesKernel: false` -> refused for `capabilities`, admitted for `roles`!
    let fx_no_kern = W2Fixture::from_vocab("nordwerk");
    fx_no_kern.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities:\n    cap1:\n      stream: werkstatt\n  roles:\n    auditor:\n      stream: werkstatt\n",
    );
    assert_has_code(
        &fx_no_kern.run_with_webhook_parity(),
        "enterprise-capability-stream-without-kernel",
    );

    // Deleting/tombstoning a detached Stream (`pruefstand`) still referenced by `enterprise.roles` -> REFUSED!
    let fx_del_stream = W2Fixture::from_vocab("nordwerk");
    fx_del_stream.write_base(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles:\n    legacy:\n      stream: pruefstand\n",
    );
    fx_del_stream.write_head(
        "enterprise/nordwerk-ent.yaml",
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles:\n    legacy:\n      stream: pruefstand\n",
    );
    fs::remove_file(fx_del_stream.head.join("streams/pruefstand.yaml")).unwrap();
    let old_tomb = fs::read_to_string(fx_del_stream.head.join("tombstones.yaml")).unwrap();
    fx_del_stream.write_head("tombstones.yaml", &format!("{old_tomb}  - pruefstand\n"));
    assert_has_code(
        &fx_del_stream.run_with_webhook_parity(),
        "enterprise-role-tombstoned-stream",
    );

    // Switching `usesKernel: true -> false` on `lagerplanung` (sleeping) while referenced by `enterprise.capabilities` -> REFUSED!
    let fx_drop_uk = W2Fixture::from_vocab("nordwerk");
    let ent_ref = "schema: enterprise/v1\nenterprise:\n  capabilities:\n    cap1:\n      stream: lagerplanung\n  roles: {}\n";
    fx_drop_uk.write_base("enterprise/nordwerk-ent.yaml", ent_ref);
    fx_drop_uk.write_head("enterprise/nordwerk-ent.yaml", ent_ref);
    let lp_yaml = fs::read_to_string(fx_drop_uk.head.join("streams/lagerplanung.yaml")).unwrap();
    fx_drop_uk.write_head(
        "streams/lagerplanung.yaml",
        &lp_yaml.replace("usesKernel: true", "usesKernel: false"),
    );
    assert_has_code(
        &fx_drop_uk.run_with_webhook_parity(),
        "enterprise-capability-stream-without-kernel",
    );
}

// ---------------------------------------------------------------------------
// Test 7: `AuthorityGateRequest` wire format (zero `author` field, exact request key)
// ---------------------------------------------------------------------------

#[test]
fn authority_gate_request_omits_author_preserves_repo_casing_and_matches_kernel_key_of() {
    let before = sha256_prefixed_hex(EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL);
    let after = sha256_prefixed_hex(
        br#"{"capabilities":[],"rows":[{"subject":"group:/nordwerk/versand/stewards"}]}"#,
    );
    let body = AuthorityChangeBody::from_declaration_repo(
        before.clone(),
        after.clone(),
        "https://git.nordwerk.example.org/Nordwerk-Org/Declarations.git",
        42,
        "a".repeat(40),
        "b".repeat(40),
    )
    .unwrap();
    let req = AuthorityGateRequest::new(
        "nordwerk",
        "nordwerk-eu",
        "betrieb",
        vec![KERNEL_GENERATED_REPO_PATH.to_owned()],
        body,
        1_760_000_000_123,
    );
    let val = serde_json::to_value(&req).unwrap();
    assert_eq!(val["kind"], GATE_KIND_AUTHORITY);
    assert_eq!(val["objects"], json!(["kernel/enterprise.generated.yaml"]));
    assert_eq!(val["body"]["repository"], "Nordwerk-Org/Declarations");
    assert_eq!(val["body"]["before"], before);
    assert_eq!(val["body"]["after"], after);
    assert!(
        !val["body"].as_object().unwrap().contains_key("author"),
        "SPEC.md §8.4 / nexus_v2#207: authority Gate body MUST carry zero `author` field"
    );
    assert!(
        !val.as_object().unwrap().contains_key("evidence"),
        "authority Gate wire request MUST omit `evidence`"
    );

    let caller = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let key = req.canonical_request_key(caller).unwrap();
    let manual = json!({
        "body": {
            "after": after,
            "base_sha": "a".repeat(40),
            "before": before,
            "head_sha": "b".repeat(40),
            "pull_request": 42,
            "repository": "Nordwerk-Org/Declarations"
        },
        "caller": caller,
        "evidence": {},
        "factory": "nordwerk",
        "kind": "authority",
        "objects": ["kernel/enterprise.generated.yaml"],
        "stream": "nordwerk-eu",
        "task": "betrieb",
        "time": 1_760_000_000_123u64
    });
    let expected = sha256_prefixed_hex(&canonical_json_bytes(&manual).unwrap());
    assert_eq!(key, expected);
}

// ---------------------------------------------------------------------------
// Test 8: `#115` — Stage-1 `harbor` generated shape (`nexus-enterprise@601e3afb`),
// `budgets` + capability `tasks`, and two-spelling role guards (`SPEC.md` §8.4)
// ---------------------------------------------------------------------------

fn build_harbor_stage1_fixture(with_adapter_slot: bool) -> W2Fixture {
    let root = temp_dir("ws-ent-2-harbor-115");
    let base = root.join("base");
    let head = root.join("head");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&head).unwrap();
    let fx = W2Fixture { root, base, head };

    let nordwerk_inst =
        fs::read_to_string(fixtures_dir().join("nordwerk/installation.yaml")).unwrap();
    let harbor_inst_base = nordwerk_inst
        .replace("nordwerk", "harbor")
        .replace("trust.harbor.example.org", "harbor.example")
        .replace("stream: versand", "stream: unternehmen")
        .replace(
            "    - streng-vertraulich\n",
            "    - streng-vertraulich\n    - besonders\n",
        );
    let adapter_block = "    adapters:\n      adapterChart: \"oci://registry.harbor.example.org/charts/adapter:0.1.0@sha256:1111111111111111111111111111111111111111111111111111111111111111\"\n      spiffeHelperImage: \"registry.harbor.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n      podSecurityVersion: \"v1.36\"\n      nodeSelector:\n        nw.example.org/pool: core-adapters\n      declared:\n        - name: bestand-adapter\n          port: 8443\n";
    let harbor_inst_head = if with_adapter_slot {
        inject_core_adapters_block(&harbor_inst_base, adapter_block)
    } else {
        harbor_inst_base.clone()
    };
    let harbor_stream = fs::read_to_string(fixtures_dir().join("nordwerk/streams/versand.yaml"))
        .unwrap()
        .replace("name: versand", "name: unternehmen");
    let harbor_tombstones = "schema: workspaces/v1\ntombstones:\n  - alt-lager\n";
    let harbor_enterprise_base = r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist: {stream: unternehmen}
    leistungsanfrage: {stream: unternehmen}
  roles:
    leistungsmanagement: {stream: unternehmen}
    vertragsverantwortung: {stream: unternehmen}
    factory-lead: {stream: unternehmen}
    lead: {stream: unternehmen}
    mitglied: {stream: unternehmen}
    prozessverantwortliche: {stream: unternehmen}
  accounts:
    - id: e4b7c1d2-5a3f-4c8e-9b6d-2f1a0c7e3b58
      memberships:
        - {role: leistungsmanagement, from: "2026-11-01", until: "2027-10-31", record: E-0}
        - {role: mitglied, from: "2026-11-01", until: "2027-10-31", record: E-0}
    - id: a9d3f6e0-1b2c-4d7a-8e5f-6c0b4a2d9e17
      memberships:
        - {role: vertragsverantwortung, from: "2026-11-01", until: "2027-10-31", record: E-0}
        - {role: mitglied, from: "2026-11-01", until: "2027-10-31", record: E-0}
    - id: c2e8a4b6-7d1f-4a3c-b9e0-5f6d2c8a1b43
      memberships:
        - {role: lead, from: "2026-11-01", until: "2027-10-31", record: E-0}
  longestTerm: 365
"#;

    fx.write_base("installation.yaml", &harbor_inst_base);
    fx.write_base("streams/unternehmen.yaml", &harbor_stream);
    fx.write_base("tombstones.yaml", harbor_tombstones);

    fx.write_head("installation.yaml", &harbor_inst_head);
    fx.write_head("streams/unternehmen.yaml", &harbor_stream);
    fx.write_head("tombstones.yaml", harbor_tombstones);

    if with_adapter_slot {
        let harbor_adapter = r#"schema: workspaces/v1
adapter:
  name: bestand-adapter
  kind: reference-pg
  lifecycle: active
  image: "registry.harbor.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:3333333333333333333333333333333333333333333333333333333333333333"
  port: 8443
  replicas: 1
  resources:
    requests:
      cpu: 50m
      memory: 64Mi
      ephemeralStorage: 64Mi
    limits:
      cpu: 250m
      memory: 256Mi
      ephemeralStorage: 256Mi
  schema: bestand
  databaseImage: "registry.harbor.example.org/mirror/library/postgres:17.5-alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444"
  databaseTarget:
    service: adapter-bestand-adapter/postgres
    port: 5432
  databaseSecret:
    name: bestand-adapter-db
    key: dsn
    passwordKey: password
  databaseTlsSecret:
    name: bestand-adapter-db-tls
  databaseCaConfigMap:
    name: bestand-adapter-db-ca
    key: ca.pem
"#;
        let harbor_binding_json = r#"{"name":"leistungsanfrage-bestand","system":"leistungsanfrage","level":0,"backends":[{"level":0,"adapter":"bestand-adapter"}],"types":[{"type":"ex:Leistungsvereinbarung","class":2,"read":true}],"failure":{"timeout":2000,"retry":{"max":1}},"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let harbor_keys_json = r#"{"keys":[{"id":"node-1","scheme":"ed25519","public":"22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add","kinds":["gate","checkpoint","report"],"from":"1970-01-01T00:00:00Z"}]}"#;
        fx.write_head("adapters/bestand-adapter/adapter.yaml", harbor_adapter);
        fx.write_head("adapters/bestand-adapter/binding.json", harbor_binding_json);
        fx.write_head("adapters/bestand-adapter/keys.json", harbor_keys_json);
        fx.write_head(
            "enterprise/nexus-enterprise.yaml",
            &format!(
                "{harbor_enterprise_base}  adapters:\n    bestand-adapter: {{at: \"adapter.adapter-bestand-adapter.svc:8443\", path: adapter/bestand-adapter}}\n"
            ),
        );
    } else {
        fx.write_head("enterprise/nexus-enterprise.yaml", harbor_enterprise_base);
    }
    fx
}

fn harbor_stage1_kernel_generated_yaml() -> &'static str {
    r#"declarations:
  adapters:
    bestand-adapter:
      at: "adapter.adapter-bestand-adapter.svc:8443"
      id: "spiffe://harbor.example/adapter/bestand-adapter"
  authority:
    accounts:
      - id: "e4b7c1d2-5a3f-4c8e-9b6d-2f1a0c7e3b58"
        memberships:
          - {from: "2026-11-01", record: "E-0", subject: "/harbor/unternehmen/leistungsmanagement", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "/harbor/unternehmen/mitglied", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "bearbeitung:leistungsanfrage", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "bearbeitung:vertragsfrist", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "group:/harbor/unternehmen/mitglied", until: "2027-10-31"}
      - id: "a9d3f6e0-1b2c-4d7a-8e5f-6c0b4a2d9e17"
        memberships:
          - {from: "2026-11-01", record: "E-0", subject: "/harbor/unternehmen/mitglied", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "/harbor/unternehmen/vertragsverantwortung", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "beteiligte:vertragsverantwortung", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "group:/harbor/unternehmen/mitglied", until: "2027-10-31"}
      - id: "c2e8a4b6-7d1f-4a3c-b9e0-5f6d2c8a1b43"
        memberships:
          - {from: "2026-11-01", record: "E-0", subject: "/harbor/unternehmen/lead", until: "2027-10-31"}
          - {from: "2026-11-01", record: "E-0", subject: "group:/harbor/unternehmen/lead", until: "2027-10-31"}
    capabilities:
      - id: "leistungsanfrage"
        run: "capability:leistungsanfrage"
        edges: []
        accepts: [{from: "vertragsfrist", action: "read", object_type: "ex:Leistungsvereinbarung"}]
        results: []
        class: 0
        class_bound: 2
      - id: "vertragsfrist"
        run: "capability:vertragsfrist"
        edges: [{to: "leistungsanfrage", state: "eintragen"}]
        accepts: []
        results: []
        class: 2
        class_bound: 2
    groups:
      - {group: "group:/harbor/unternehmen/leistungsmanagement", subject: "bearbeitung:leistungsanfrage"}
      - {group: "group:/harbor/unternehmen/leistungsmanagement", subject: "bearbeitung:vertragsfrist"}
      - {group: "group:/harbor/unternehmen/vertragsverantwortung", subject: "beteiligte:vertragsverantwortung"}
      - {group: "group:/harbor/unternehmen/vertragsverantwortung", subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb"}
    limits:
      - {action: "Approve", amount: 50000, currency: "EUR", subject: "group:/harbor/unternehmen/lead"}
      - {action: "Approve", amount: 10000, currency: "EUR", subject: "bearbeitung:vertragsfrist"}
    longest_term: 365
    rows:
      - {action: "StartCapability", capability: "vertragsfrist", class: 0, kind: "start", object_type: "ex:Ausfuehrung", row_rule: "", state: "start", subject: "bearbeitung:vertragsfrist", way: "passage"}
      - {action: "StartCapability", capability: "vertragsfrist", class: 0, kind: "start", object_type: "ex:Ausfuehrung", row_rule: "", state: "start", subject: "group:/harbor/unternehmen/lead", way: "passage"}
      - {action: "AnswerHold", capability: "vertragsfrist", class: 0, kind: "answer", object_type: "ex:Hold", row_rule: "", state: "entscheidung", subject: "beteiligte:vertragsverantwortung", way: "passage"}
      - {action: "AnswerHold", capability: "vertragsfrist", class: 0, kind: "answer", object_type: "ex:Hold", row_rule: "", state: "rueckfrage", subject: "person:vertragsfrist", way: "passage"}
      - {action: "read", capability: "vertragsfrist", class: 2, object_type: "ex:Leistungsvereinbarung", row_rule: "row.einheit in [\"fachbereich-betrieb\"]", state: "", subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb", way: "passage"}
      - {action: "read", capability: "vertragsfrist", class: 2, object_type: "ex:Leistungsvereinbarung", row_rule: "R", state: "", subject: "capability:vertragsfrist", way: "passage"}
  bindings:
    - name: "leistungsanfrage-bestand"
      system: "leistungsanfrage"
      level: 0
      backends: [{level: 0, adapter: "bestand-adapter"}]
      types: [{type: "ex:Leistungsvereinbarung", class: 2, read: true}]
      failure: {timeout: 2000, retry: {max: 1}}
      contract: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  calls:
    - {call: "project", capability: "vertragsfrist", object_type: "", subject: "bearbeitung:vertragsfrist"}
    - {call: "records", capability: "vertragsfrist", object_type: "", subject: "bearbeitung:vertragsfrist"}
    - {call: "holds", capability: "", object_type: "harbor", subject: "bearbeitung:vertragsfrist"}
    - {call: "signals", capability: "", object_type: "harbor", subject: "bearbeitung:vertragsfrist"}
    - {call: "project", capability: "vertragsfrist", object_type: "", subject: "beteiligte:vertragsverantwortung"}
    - {call: "records", capability: "vertragsfrist", object_type: "", subject: "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb"}
    - {call: "holds", capability: "", object_type: "harbor", subject: "beteiligte:vertragsverantwortung"}
    - {call: "signals", capability: "", object_type: "harbor", subject: "beteiligte:vertragsverantwortung"}
    - {call: "budgets", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/factory-lead", tasks: ["c-leistungsanfrage", "c-vertragsfrist"]}
    - {call: "budgets", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/lead", tasks: ["c-leistungsanfrage", "c-vertragsfrist"]}
    - {call: "holds", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/lead"}
    - {call: "signals", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/lead"}
    - {call: "stream-open", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/lead"}
    - {call: "mode", capability: "", object_type: "harbor", subject: "group:/harbor/unternehmen/lead"}
  capabilities:
    - name: "leistungsanfrage"
      version: "7.0.0"
      attempts: 3
      carrier: "dispatch/1"
      consent: {roles: [], window: 3600000}
      declaration: {states: {verlaengert: {kind: "end"}}}
      table: {states: {verlaengert: {instruction: null}}}
    - name: "vertragsfrist"
      version: "7.0.0"
      attempts: 3
      carrier: "dispatch/1"
      consent: {roles: ["/harbor/unternehmen/leistungsmanagement"], window: 3600000}
      declaration:
        states:
          entscheidung: {kind: "ask", roles: ["/harbor/unternehmen/vertragsverantwortung"]}
      table:
        states:
          entscheidung:
            instruction: {kind: "ask", roles: ["/harbor/unternehmen/vertragsverantwortung"]}
  flow:
    bindings: {leistungsanfrage-bestand: "vertraulich"}
    chain: "einstufung/{factory}/{id}"
    classes: ["public", "normal", "vertraulich", "streng-vertraulich", "besonders"]
    model: "normal"
    types: {"ex:Leistungsvereinbarung": {class: "vertraulich", person: false}}
  four_eyes: ["vertragsfrist"]
  rule_sets:
    - {name: "de/vertragsfrist/frist", version: "2.0.0", verlaengerungsdauer: null}
  tables:
    "ex:Leistungsvereinbarung":
      table: "bestand.leistungsvereinbarung"
      columns: {einheit: "text", fall: "text"}
      context: {lauf_einheit: "text", lauf_fall: "text", lauf_person: "text", person: "text"}
  views:
    - view: "runs"
      over: "run"
      fields: ["chain", "capability", "version", "stream", "began", "end"]
      filters: ["capability", "end"]
streams:
  reads: []
"#
}

#[test]
fn stage1_harbor_generated_shape_budgets_and_two_spelling_role_split_verified() {
    // 1. Hand-written representative stage-1 `harbor` shape modeled on `bind.py@601e3afb`
    //    (excluding chart-owned `declarations.svid` removed in `nexus-enterprise#37`) passes
    //    offline + webhook lockstep, including all lowered `rows`, `groups`, and `limits` forms.
    let fx_ok = build_harbor_stage1_fixture(true);
    fx_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        harbor_stage1_kernel_generated_yaml(),
    );
    let rep_ok = fx_ok.run_with_webhook_parity();
    assert!(
        rep_ok.is_ok(),
        "stage-1 harbor generated file must pass check: {:?}",
        rep_ok.findings
    );

    // 2. `declarations.svid` MUST remain strictly refused (`kernel-generated-forbidden-key`).
    let fx_svid = build_harbor_stage1_fixture(true);
    fx_svid.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &harbor_stage1_kernel_generated_yaml().replace(
            "  four_eyes:",
            "  svid: \"/var/run/nexus/svid\"\n  four_eyes:",
        ),
    );
    assert_has_code(
        &fx_svid.run_with_webhook_parity(),
        "kernel-generated-forbidden-key",
    );

    // 3. `budgets` guards: missing `tasks`, empty `tasks`, non-capability `tasks` (`betrieb`,
    //    `betrieb/{stream}`), capability-scoped `budgets`, and `bearbeitung:` subject on `budgets`
    //    are ALL refused fail-closed; singular `budget` with `tasks` is refused naming `budget`.
    for (call_yaml, expected_code, must_mention) in [
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\"}\n",
            "schema-missing-field",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: []}\n",
            "schema-empty-collection",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"betrieb\"]}\n",
            "kernel-call-invalid-task",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"betrieb/{stream}\"]}\n",
            "kernel-call-invalid-task",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"vertragsfrist\", object_type: \"\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-forbidden",
            Some("budgets"),
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"bearbeitung:vertragsfrist\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-invalid-subject",
            None,
        ),
        (
            "    - {call: \"budget\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-forbidden",
            Some("budget"),
        ),
        (
            "    - {call: \"set-mode\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\"}\n",
            "kernel-call-forbidden",
            Some("set-mode"),
        ),
        (
            "    - {call: \"unknown-factory-call\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\"}\n",
            "kernel-call-forbidden",
            Some("unknown-factory-call"),
        ),
        // Bare path subject and disallowed row-subject call in `declarations.calls`.
        (
            "    - {call: \"holds\", capability: \"\", object_type: \"harbor\", subject: \"/harbor/unternehmen/lead\"}\n",
            "kernel-call-invalid-subject",
            None,
        ),
        (
            "    - {call: \"fold\", capability: \"vertragsfrist\", object_type: \"\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "kernel-call-invalid-subject",
            None,
        ),
        (
            "    - {call: \"mode\", capability: \"\", object_type: \"harbor\", subject: \"beteiligte:vertragsverantwortung\"}\n",
            "kernel-call-invalid-subject",
            None,
        ),
        (
            "    - {call: \"stream-open\", capability: \"\", object_type: \"harbor\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "kernel-call-invalid-subject",
            None,
        ),
        (
            "    - {call: \"signals\", capability: \"\", object_type: \"other\", subject: \"beteiligte:vertragsverantwortung\"}\n",
            "kernel-call-foreign-factory",
            None,
        ),
        (
            "    - {call: \"signals\", capability: \"vertragsfrist\", object_type: \"\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "kernel-call-forbidden",
            Some("signals"),
        ),
        (
            "    - {call: \"holds\", capability: \"\", object_type: \"other\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "kernel-call-foreign-factory",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"vertragsfrist\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-forbidden",
            Some("budgets"),
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-{stream}\"]}\n",
            "kernel-call-invalid-task",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\", \"c-vertragsfrist\"]}\n",
            "schema-invalid-format",
            None,
        ),
        (
            "    - {capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-forbidden-field",
            None,
        ),
        (
            "    - {call: \"holds\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: [\"c-vertragsfrist\"]}\n",
            "kernel-call-forbidden-field",
            None,
        ),
        (
            "    - {call: \"budgets\", capability: \"\", object_type: \"harbor\", subject: \"group:/harbor/unternehmen/lead\", tasks: \"c-vertragsfrist\"}\n",
            "schema-invalid-type",
            None,
        ),
    ] {
        let fx = build_harbor_stage1_fixture(false);
        fx.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n{call_yaml}"
            ),
        );
        let rep = fx.run_with_webhook_parity();
        assert_has_code(&rep, expected_code);
        if let Some(needle) = must_mention {
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.code == expected_code && f.message.contains(needle)),
                "expected `{expected_code}` finding mentioning `{needle}`, got {:?}",
                rep.findings
            );
        }
    }

    // 4. Invalid subjects in `authority.accounts[].memberships[]` (foreign factory, unknown /
    //    tombstoned stream, malformed path, bare role, `spiffe://`) are refused fail-closed.
    for (bad_subj, expected_code) in [
        (
            "/other/unternehmen/lead",
            "authority-membership-foreign-factory",
        ),
        (
            "group:/other/unternehmen/lead",
            "authority-membership-foreign-factory",
        ),
        ("/harbor/ghost/lead", "authority-membership-unknown-stream"),
        (
            "/harbor/alt-lager/lead",
            "authority-membership-unknown-stream",
        ),
        ("/only/two", "authority-membership-invalid-subject"),
        (
            "vertragsverantwortung",
            "authority-membership-invalid-subject",
        ),
        (
            "spiffe://harbor.example/stream/unternehmen",
            "authority-spiffe-subject-forbidden",
        ),
        (
            "/harbor/unternehmen/BadRole",
            "authority-membership-invalid-role",
        ),
        (
            "group:/harbor/unternehmen/BadRole",
            "authority-membership-invalid-role",
        ),
    ] {
        let fx = build_harbor_stage1_fixture(false);
        fx.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"sub-1\"\n        memberships:\n          - {{from: \"2026-11-01\", until: \"2027-10-31\", record: \"E-0\", subject: \"{bad_subj}\"}}\n"
            ),
        );
        assert_has_code(&fx.run_with_webhook_parity(), expected_code);
    }

    // 5. Invalid roles in `capabilities[].consent.roles[]` and `ask` `roles[]` (both `declaration`
    //    and `table` instruction): `group:` prefix, foreign factory, unknown/tombstoned stream,
    //    bare role, and `spiffe://` are ALL refused fail-closed.
    for (cap_yaml, expected_code) in [
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"group:/harbor/unternehmen/leistungsmanagement\"], window: 3600000}\n",
            "kernel-capability-invalid-role",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"/other/unternehmen/leistungsmanagement\"], window: 3600000}\n",
            "kernel-capability-foreign-factory",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"/harbor/alt-lager/leistungsmanagement\"], window: 3600000}\n",
            "kernel-capability-unknown-stream",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"spiffe://harbor.example/stream/unternehmen\"], window: 3600000}\n",
            "kernel-capability-spiffe-role-forbidden",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      declaration: {states: {entscheidung: {kind: \"ask\", roles: [\"vertragsverantwortung\"]}}}\n",
            "kernel-capability-invalid-role",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      table: {states: {entscheidung: {instruction: {kind: \"ask\", roles: [\"group:/harbor/unternehmen/vertragsverantwortung\"]}}}}\n",
            "kernel-capability-invalid-role",
        ),
        (
            "    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      table: {states: {entscheidung: {instruction: {kind: \"ask\", roles: [\"/harbor/ghost/vertragsverantwortung\"]}}}}\n",
            "kernel-capability-unknown-stream",
        ),
    ] {
        let fx = build_harbor_stage1_fixture(false);
        fx.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n{cap_yaml}"
            ),
        );
        assert_has_code(&fx.run_with_webhook_parity(), expected_code);
    }

    // 6. Deep YAML `null`s and kernel-contract shape violations in `views`, `four_eyes`, `tables`,
    //    `capabilities[]` `ask`/`consent`, and leading-slashless `groupScheme` are refused.
    for (doc, expected_code) in [
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"], filters: null}\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  four_eyes:\n    - null\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {fall: null}\n      context: {person: \"text\"}\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"accounts\", fields: [\"chain\"]}\n",
            "schema-invalid-const",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\", \"chain\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"unknown\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"], filters: [\"end\", \"end\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"]}\n    - {view: \"runs\", over: \"run\", fields: [\"began\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"], extra: \"x\"}\n",
            "schema-unknown-field",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {fall: \"text\"}\n",
            "schema-missing-field",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {}\n      context: {person: \"text\"}\n",
            "schema-empty-collection",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {fall: \"text\"}\n      context: {}\n",
            "schema-empty-collection",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"unqualified\"\n      columns: {fall: \"text\"}\n      context: {person: \"text\"}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {fall: \"int\"}\n      context: {person: \"text\"}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables:\n    \"ex:Leistungsvereinbarung\":\n      table: \"bestand.leistungsvereinbarung\"\n      columns: {fall: \"text\"}\n      context: {person: \"bigint\"}\n",
            "schema-invalid-const",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: null\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      declaration: {states: {entscheidung: {kind: \"ask\"}}}\n",
            "schema-missing-field",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      declaration: {states: {entscheidung: {kind: \"ask\", roles: []}}}\n",
            "schema-empty-collection",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      declaration: {states: {entscheidung: {kind: \"ask\", roles: [\"/harbor/unternehmen/lead\", \"/harbor/unternehmen/lead\"]}}}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [null], window: 3600000}\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"sub-1\"\n        memberships:\n          - {from: \"2026-11-01\", until: \"2027-10-31\", record: \"E-0\", subject: \"group:group:/harbor/unternehmen/lead\"}\n",
            "authority-membership-invalid-subject",
        ),
        // Fix 1 (`views` `k:Name` parity) and non-sequence / non-mapping type guards.
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs list\", over: \"run\", fields: [\"chain\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"läufe\", over: \"run\", fields: [\"chain\"]}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views: \"runs\"\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: \"chain\"}\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"], filters: \"end\"}\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  four_eyes: \"vertragsfrist\"\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  tables: [\"ex:Leistungsvereinbarung\"]\n",
            "schema-invalid-type",
        ),
        // Fix 2 (`authority.rows`, `groups`, `limits` subject enforcement: bare path, foreign
        // factory, unknown/tombstoned stream, invalid role, and non-row group member refused).
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - {action: \"StartCapability\", capability: \"vertragsfrist\", class: 0, object_type: \"ex:Ausfuehrung\", row_rule: \"\", state: \"start\", subject: \"/harbor/unternehmen/lead\", way: \"passage\"}\n",
            "authority-row-invalid-subject",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - {action: \"StartCapability\", capability: \"vertragsfrist\", class: 0, object_type: \"ex:Ausfuehrung\", row_rule: \"\", state: \"start\", subject: \"group:/other/unternehmen/lead\", way: \"passage\"}\n",
            "authority-row-foreign-factory",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - {action: \"StartCapability\", capability: \"vertragsfrist\", class: 0, object_type: \"ex:Ausfuehrung\", row_rule: \"\", state: \"start\", subject: \"group:/harbor/alt-lager/lead\", way: \"passage\"}\n",
            "authority-row-unknown-stream",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - {action: \"StartCapability\", capability: \"vertragsfrist\", class: 0, object_type: \"ex:Ausfuehrung\", row_rule: \"\", state: \"start\", subject: \"group:/harbor/unternehmen/BadRole\", way: \"passage\"}\n",
            "authority-row-invalid-role",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    groups:\n      - {group: \"/harbor/unternehmen/lead\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "authority-group-invalid-target",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    groups:\n      - {group: \"group:/other/unternehmen/lead\", subject: \"bearbeitung:vertragsfrist\"}\n",
            "authority-group-foreign-factory",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    groups:\n      - {group: \"group:/harbor/unternehmen/lead\", subject: \"/harbor/unternehmen/lead\"}\n",
            "authority-group-invalid-subject",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    limits:\n      - {action: \"Approve\", amount: 1000, currency: \"EUR\", subject: \"/harbor/unternehmen/lead\"}\n",
            "authority-limit-invalid-subject",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    limits:\n      - {action: \"Approve\", amount: 1000, currency: \"EUR\", subject: \"group:/other/unternehmen/lead\"}\n",
            "authority-limit-foreign-factory",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    limits:\n      - {action: \"Approve\", amount: 1000, currency: \"EUR\", subject: \"group:/harbor/ghost/lead\"}\n",
            "authority-limit-unknown-stream",
        ),
    ] {
        let fx = build_harbor_stage1_fixture(false);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        assert_has_code(&fx.run_with_webhook_parity(), expected_code);
    }

    // 6b. `views[].view` exceeding 200-byte `k:Name` limit is refused fail-closed (`200` passes).
    let fx_view_200 = build_harbor_stage1_fixture(false);
    fx_view_200.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {{view: \"{}\", over: \"run\", fields: [\"chain\"]}}\n",
            "a".repeat(200)
        ),
    );
    let rep_view_200 = fx_view_200.run_with_webhook_parity();
    assert!(
        rep_view_200.is_ok(),
        "200-char k:Name view must pass: {:?}",
        rep_view_200.findings
    );
    let fx_view_201 = build_harbor_stage1_fixture(false);
    fx_view_201.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {{view: \"{}\", over: \"run\", fields: [\"chain\"]}}\n",
            "a".repeat(201)
        ),
    );
    assert_has_code(
        &fx_view_201.run_with_webhook_parity(),
        "schema-invalid-format",
    );

    // 7. Leading-slashless `groupScheme` (`{factory}/{stream}/{role}`): valid path and `group:`
    //    memberships pass, while `GROUP:...` in consent/memberships is refused directly.
    let fx_slashless = build_harbor_stage1_fixture(false);
    for side_file in [
        fx_slashless.base.join("installation.yaml"),
        fx_slashless.head.join("installation.yaml"),
    ] {
        let text = fs::read_to_string(&side_file).unwrap();
        fs::write(
            &side_file,
            text.replace(
                "groupScheme: /{factory}/{stream}/{role}",
                "groupScheme: \"{factory}/{stream}/{role}\"",
            ),
        )
        .unwrap();
    }
    fx_slashless.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"sub-1\"\n        memberships:\n          - {from: \"2026-11-01\", until: \"2027-10-31\", record: \"E-0\", subject: \"harbor/unternehmen/lead\"}\n          - {from: \"2026-11-01\", until: \"2027-10-31\", record: \"E-0\", subject: \"group:harbor/unternehmen/lead\"}\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"harbor/unternehmen/lead\"], window: 3600000}\n",
    );
    let rep_slashless = fx_slashless.run_with_webhook_parity();
    assert!(
        rep_slashless.is_ok(),
        "leading-slashless groupScheme must pass valid two-spelling roles: {:?}",
        rep_slashless.findings
    );

    fx_slashless.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: vertragsfrist\n      carrier: \"dispatch/1\"\n      consent: {roles: [\"GROUP:harbor/unternehmen/lead\"], window: 3600000}\n",
    );
    assert_has_code(
        &fx_slashless.run_with_webhook_parity(),
        "kernel-capability-invalid-role",
    );
}

#[test]
fn real_harbor_bind_output_be04939_passes_and_new_runs_guards_fail_closed() {
    // 1. Real `bind` output for `harbor` at `nexus-enterprise` `main` commit
    //    `be04939992f7a400909ebdce46bd48821f8fc6e2` passes BOTH offline `run_check` and webhook
    //    `validate_declaration_trees` parity with zero findings (empty bootstrap base -> head
    //    AND steady-state base == head).
    let fixture_tree =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/harbor-be04939/tree");
    let empty_base = temp_dir("harbor-be04939-empty-base");
    for (label, base_dir) in [("bootstrap", &empty_base), ("steady", &fixture_tree)] {
        let offline = run_check(&CheckArgs {
            base: base_dir.clone(),
            head: fixture_tree.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        let base_snap = snapshot_from_dir(base_dir);
        let head_snap = snapshot_from_dir(&fixture_tree);
        let (webhook, _) =
            validate_declaration_trees(&base_snap, &head_snap, &ValidationOptions::default());
        assert_eq!(
            offline, webhook,
            "offline/webhook parity diverged ({label})"
        );
        assert!(
            offline.is_ok(),
            "real harbor be04939 bind fixture must pass ({label}): {:?}",
            offline.findings
        );
    }
    let _ = fs::remove_dir_all(&empty_base);

    // 2. Positive `declarations.new_runs`: valid multi-version capability and single-version
    //    capability with matching declared version both pass offline + webhook parity.
    let fx_ok = build_harbor_stage1_fixture(false);
    fx_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n    - {name: \"leistungsanfrage\", version: \"7.1.0\", carrier: \"dispatch/1\"}\n    - {name: \"vertragsfrist\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    leistungsanfrage: \"7.1.0\"\n    vertragsfrist: \"7.0.0\"\n",
    );
    let rep_ok = fx_ok.run_with_webhook_parity();
    assert!(
        rep_ok.is_ok(),
        "valid declarations.new_runs must pass: {:?}",
        rep_ok.findings
    );

    // 3. Negative `declarations.new_runs` matrix matching `nexus_v2@84a131fe` `config.rs:1114-1127`:
    //    null, deep null, non-mapping, whitespace key/value, unknown capability, undeclared
    //    version, and multi-version capability omitted from `new_runs` are all refused.
    for (doc, expected_code) in [
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  new_runs: null\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    leistungsanfrage: null\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  new_runs: [\"leistungsanfrage\"]\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    \" leistungsanfrage\": \"7.0.0\"\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    leistungsanfrage: \" 7.0.0 \"\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    unknown-cap: \"1.0.0\"\n",
            "kernel-new-runs-unknown-capability",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n  new_runs:\n    leistungsanfrage: \"9.9.9\"\n",
            "kernel-new-runs-unknown-version",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n    - {name: \"leistungsanfrage\", version: \"7.1.0\", carrier: \"dispatch/1\"}\n",
            "kernel-new-runs-missing-capability",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n    - {name: \"leistungsanfrage\", version: \"7.1.0\", carrier: \"dispatch/1\"}\n  new_runs: {}\n",
            "kernel-new-runs-missing-capability",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n",
            "kernel-capability-duplicate-version",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: 7, carrier: \"dispatch/1\"}\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {carrier: \"dispatch/1\"}\n",
            "schema-missing-field",
        ),
    ] {
        let fx = build_harbor_stage1_fixture(false);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        assert_has_code(&fx.run_with_webhook_parity(), expected_code);
    }

    // Coexisting `new_runs: null` and multi-version capability surfaces BOTH diagnostics.
    let fx_both = build_harbor_stage1_fixture(false);
    fx_both.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: \"leistungsanfrage\", version: \"7.0.0\", carrier: \"dispatch/1\"}\n    - {name: \"leistungsanfrage\", version: \"7.1.0\", carrier: \"dispatch/1\"}\n  new_runs: null\n",
    );
    let rep_both = fx_both.run_with_webhook_parity();
    assert_has_code(&rep_both, "kernel-generated-null-forbidden");
    assert_has_code(&rep_both, "kernel-new-runs-missing-capability");
}

// ---------------------------------------------------------------------------
// Test 12: Kernel 0.2.2 (`84a131fe`) Wave-1 enterprise declarations (`rule_signatures`,
// `duties`, `inbound` + `call: inbound`, `authority.units` + `<role>@<unit>` subjects)
// ---------------------------------------------------------------------------

#[test]
fn kernel_022_wave1_declarations_units_duties_inbound_and_rule_signatures() {
    // 1. Positive matrix: full Wave-1 `declarations` shape emitted by `bind.py` passes offline +
    //    webhook parity (`authority.units`, `accounts[].units`, unit-scoped `<role>@<unit>`
    //    memberships/rows, `rule_signatures` DSSE v1, `duties`, `inbound` + `call: inbound`,
    //    and `einheiten: text[]` in `tables.context`).
    let fx_ok = W2Fixture::from_vocab("nordwerk");
    fx_ok.write_head(
        "enterprise/nordwerk-ent.yaml",
        concat!(
            "schema: enterprise/v1\n",
            "enterprise:\n",
            "  capabilities:\n",
            "    invoicing:\n",
            "      stream: versand\n",
            "  roles:\n",
            "    lead:\n",
            "      stream: versand\n",
            "  units:\n",
            "    - id: org-root\n",
            "    - id: dept-north\n",
            "      parent: org-root\n",
            "  longestTerm: 365\n",
            "  accounts:\n",
            "    - id: acct-1\n",
            "      forge: reviewer-one\n",
            "      units:\n",
            "        - dept-north\n",
            "      memberships:\n",
            "        - role: lead\n",
            "          unit: dept-north\n",
            "          from: \"2026-01-01\"\n",
            "          until: \"2026-12-31\"\n",
            "          record: \"rec-1\"\n",
        ),
    );
    fx_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        concat!(
            "declarations:\n",
            "  authority:\n",
            "    capabilities: []\n",
            "    rows:\n",
            "      - subject: \"group:/nordwerk/versand/lead@dept-north\"\n",
            "        capability: \"invoicing\"\n",
            "        state: \"review\"\n",
            "        action: \"approve\"\n",
            "        object_type: \"invoice\"\n",
            "        row_rule: \"true\"\n",
            "        way: \"direct\"\n",
            "        class: 2\n",
            "    units:\n",
            "      - id: \"org-root\"\n",
            "      - id: \"dept-north\"\n",
            "        parent: \"org-root\"\n",
            "        attributes:\n",
            "          region: \"north\"\n",
            "          tags: [\"core\", \"ops\"]\n",
            "    longest_term: 365\n",
            "    accounts:\n",
            "      - id: \"acct-1\"\n",
            "        forge: \"reviewer-one\"\n",
            "        units: [\"dept-north\"]\n",
            "        memberships:\n",
            "          - subject: \"group:/nordwerk/versand/lead\"\n",
            "            from: \"2026-01-01\"\n",
            "            until: \"2026-12-31\"\n",
            "            record: \"rec-1\"\n",
            "          - subject: \"group:/nordwerk/versand/lead@dept-north\"\n",
            "            from: \"2026-01-01\"\n",
            "            until: \"2026-12-31\"\n",
            "            record: \"rec-1\"\n",
            "          - subject: \"/nordwerk/versand/lead\"\n",
            "            from: \"2026-01-01\"\n",
            "            until: \"2026-12-31\"\n",
            "            record: \"rec-1\"\n",
            "          - subject: \"/nordwerk/versand/lead@dept-north\"\n",
            "            from: \"2026-01-01\"\n",
            "            until: \"2026-12-31\"\n",
            "            record: \"rec-1\"\n",
            "          - subject: \"bearbeitung:invoicing@dept-north\"\n",
            "            from: \"2026-01-01\"\n",
            "            until: \"2026-12-31\"\n",
            "            record: \"rec-1\"\n",
            "  rule_signatures:\n",
            "    - payloadType: \"application/vnd.in-toto+json\"\n",
            "      payload: \"eyJ0ZXN0IjoxfQ==\"\n",
            "      signatures:\n",
            "        - keyid: \"rule-key-1\"\n",
            "          sig: \"QUFBQQ==\"\n",
            "  duties:\n",
            "    InvoiceApprove: [\"vier-augen\"]\n",
            "    InvoiceReadPerson: [\"datenschutz.fachdaten-person\"]\n",
            "  inbound:\n",
            "    chain: \"eingang/{id}\"\n",
            "    task: \"betrieb\"\n",
            "  questions:\n",
            "    chain: \"entscheidung/{factory}/{question}\"\n",
            "    factory: \"nordwerk\"\n",
            "    min_holders: 3\n",
            "    cuts: \"schnitt/{factory}/{capability}/{state}\"\n",
            "    released:\n",
            "      - declaration:\n",
            "          kind: \"DecisionQuestion\"\n",
            "          name: \"invoice-route\"\n",
            "          version: \"1.0.0\"\n",
            "        cases:\n",
            "          - id: \"case-1\"\n",
            "  calls:\n",
            "    - subject: \"bearbeitung:invoicing\"\n",
            "      call: \"inbound\"\n",
            "      capability: \"\"\n",
            "      object_type: \"invoice-binding\"\n",
            "    - subject: \"group:/nordwerk/versand/lead@dept-north\"\n",
            "      call: \"project\"\n",
            "      capability: \"invoicing\"\n",
            "      object_type: \"\"\n",
            "  tables:\n",
            "    invoice:\n",
            "      table: \"public.invoices\"\n",
            "      columns:\n",
            "        einheit: \"text\"\n",
            "      context:\n",
            "        person: \"text\"\n",
            "        einheiten: \"text[]\"\n",
        ),
    );
    let rep_ok = fx_ok.run_with_webhook_parity();
    assert!(
        rep_ok.is_ok(),
        "kernel 0.2.2 Wave-1 generated file must pass check: {:?}",
        rep_ok.findings
    );

    // 2. Negative matrix: fail-closed validation for malformed rule_signatures, duties, inbound,
    //    call: inbound, unit IDs, and 0.2.2 chart scheduling keys.
    for (doc, expected_code) in [
        // Wrong DSSE payloadType
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/json\"\n      payload: \"eyJ0ZXN0IjoxfQ==\"\n      signatures:\n        - {keyid: \"k1\", sig: \"QUFBQQ==\"}\n",
            "schema-invalid-const",
        ),
        // Non-base64 DSSE payload
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/vnd.in-toto+json\"\n      payload: \"not-base64!\"\n      signatures:\n        - {keyid: \"k1\", sig: \"QUFBQQ==\"}\n",
            "schema-invalid-format",
        ),
        // Empty DSSE signatures
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/vnd.in-toto+json\"\n      payload: \"eyJ0ZXN0IjoxfQ==\"\n      signatures: []\n",
            "schema-empty-collection",
        ),
        // Unknown duty
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  duties:\n    InvoiceApprove: [\"unknown-duty\"]\n",
            "schema-invalid-format",
        ),
        // Duplicate duty
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  duties:\n    InvoiceApprove: [\"vier-augen\", \"vier-augen\"]\n",
            "schema-invalid-format",
        ),
        // inbound.chain missing {id}
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  inbound:\n    chain: \"eingang/static\"\n    task: \"betrieb\"\n",
            "schema-invalid-format",
        ),
        // inbound.chain with extra placeholder
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  inbound:\n    chain: \"eingang/{factory}/{id}\"\n    task: \"betrieb\"\n",
            "schema-invalid-format",
        ),
        // call: inbound without declarations.inbound
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"bearbeitung:invoicing\", call: \"inbound\", capability: \"\", object_type: \"invoice-binding\"}\n",
            "kernel-inbound-missing-config",
        ),
        // call: inbound with group: subject refused
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  inbound:\n    chain: \"eingang/{id}\"\n    task: \"betrieb\"\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"inbound\", capability: \"\", object_type: \"invoice-binding\"}\n",
            "kernel-call-invalid-subject",
        ),
        // Malformed unit ID in membership subject
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"acct-1\"\n        memberships:\n          - {subject: \"/nordwerk/versand/lead@-bad\", from: \"2026-01-01\", until: \"2026-12-31\", record: \"r1\"}\n",
            "authority-membership-invalid-subject",
        ),
        // SPIFFE URI inside authority.units[].id refused with authority-spiffe-subject-forbidden
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n      - id: \"spiffe://nordwerk.example.org/unit\"\n",
            "authority-spiffe-subject-forbidden",
        ),
        // Top-level scheduling key from kernel chart 0.2.2 (#248) refused in enterprise overlay
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\nnodeSelector:\n  role: hacked\n",
            "kernel-generated-forbidden-key",
        ),
        // Non-canonical base64 trailing bits in DSSE payload and signature (`dsse.rs:110-113`)
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/vnd.in-toto+json\"\n      payload: \"AB==\"\n      signatures:\n        - {keyid: \"k1\", sig: \"QUFBQQ==\"}\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/vnd.in-toto+json\"\n      payload: \"eyJ0ZXN0IjoxfQ==\"\n      signatures:\n        - {keyid: \"k1\", sig: \"AAB=\"}\n",
            "schema-invalid-format",
        ),
        // Duplicate keyid inside one DSSE envelope (`dsse.rs:148-163`)
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  rule_signatures:\n    - payloadType: \"application/vnd.in-toto+json\"\n      payload: \"eyJ0ZXN0IjoxfQ==\"\n      signatures:\n        - {keyid: \"k1\", sig: \"QUFBQQ==\"}\n        - {keyid: \"k1\", sig: \"QUFBQQ==\"}\n",
            "schema-duplicate-entry",
        ),
        // Unit-scoped calls[] subject with invalid unit suffix (`@-bad` and `@a@b`)
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead@-bad\", call: \"project\", capability: \"invoicing\", object_type: \"\"}\n",
            "kernel-call-invalid-subject",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead@a@b\", call: \"project\", capability: \"invoicing\", object_type: \"\"}\n",
            "kernel-call-invalid-subject",
        ),
        // Duplicate account unit in declarations.authority.accounts[].units[]
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"acct-1\"\n        units: [\"dept-north\", \"dept-north\"]\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        // Duplicate unit id in declarations.authority.units[]
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n      - id: \"org-root\"\n      - id: \"org-root\"\n",
            "authority-duplicate-unit",
        ),
        // Unknown parent unit in declarations.authority.units[]
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n      - id: \"dept-north\"\n        parent: \"missing-root\"\n",
            "authority-unknown-unit",
        ),
        // Self-parent cycle in declarations.authority.units[]
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n      - id: \"dept-north\"\n        parent: \"dept-north\"\n",
            "authority-unit-cycle",
        ),
        // 2-node cycle in declarations.authority.units[]
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n      - id: \"unit-a\"\n        parent: \"unit-b\"\n      - id: \"unit-b\"\n        parent: \"unit-a\"\n",
            "authority-unit-cycle",
        ),
        // declarations.questions negative matrix (`nexus_v2` `config.rs:1579-1656`)
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"other-factory\"\n    min_holders: 3\n    released: []\n",
            "kernel-questions-foreign-factory",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    released: []\n    extra: 1\n",
            "schema-unknown-field",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/static\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    released: []\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 0\n    released: []\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    cuts: \"schnitt/{factory}/{capability}\"\n    released: []\n",
            "schema-invalid-format",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    released:\n      - declaration: {kind: \"OtherKind\"}\n        cases: []\n",
            "schema-invalid-const",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    released:\n      - declaration: {kind: \"DecisionQuestion\"}\n        cases: [\"not-an-object\"]\n",
            "schema-invalid-type",
        ),
        (
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  questions:\n    chain: \"entscheidung/{factory}/{question}\"\n    factory: \"nordwerk\"\n    min_holders: 3\n    cuts: null\n    released: []\n",
            "kernel-generated-null-forbidden",
        ),
    ] {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head(
            "enterprise/nordwerk-ent.yaml",
            valid_nordwerk_enterprise_yaml(),
        );
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        assert_has_code(&fx.run_with_webhook_parity(), expected_code);
    }

    // Duplicate account unit in enterprise/<enterprise>.yaml (`installation-binding.schema.json:116`)
    let fx_dup_ent_unit = W2Fixture::from_vocab("nordwerk");
    fx_dup_ent_unit.write_head(
        "enterprise/nordwerk-ent.yaml",
        concat!(
            "schema: enterprise/v1\n",
            "enterprise:\n",
            "  capabilities:\n",
            "    invoicing:\n",
            "      stream: versand\n",
            "  roles:\n",
            "    lead:\n",
            "      stream: versand\n",
            "  accounts:\n",
            "    - id: acct-1\n",
            "      units: [dept-north, dept-north]\n",
            "      memberships: []\n",
        ),
    );
    assert_has_code(
        &fx_dup_ent_unit.run_with_webhook_parity(),
        "schema-duplicate-entry",
    );
}

#[test]
fn stage2_object_views_view_calls_and_person_subjects_parity() {
    // Realistic Stage-2 enterprise.generated.yaml combining:
    // - N21a `over: "run"` + N21b `over: "object"` register (`objects-*`) & stock (`stock-*`, `stockOnly: true`) views
    // - `call: "view"` for `beteiligte:*` and `bearbeitung:*` subjects (no false foreign-factory;
    //   `group:*`/`person:*`/`spiffe://` and `stockOnly`-only views refused below)
    // - N11c `person:<cap>` 4-call pattern (`project`, `records`, `holds`, `signals`) for declared capability
    let fx_ok = W2Fixture::from_vocab("nordwerk");
    fx_ok.write_head(
        "enterprise/nordwerk-ent.yaml",
        concat!(
            "schema: enterprise/v1\n",
            "enterprise:\n",
            "  capabilities:\n",
            "    invoicing:\n",
            "      stream: versand\n",
            "    timekeeping:\n",
            "      stream: versand\n",
            "  roles:\n",
            "    lead:\n",
            "      stream: versand\n",
        ),
    );
    fx_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        concat!(
            "declarations:\n",
            "  authority:\n",
            "    capabilities: []\n",
            "    units:\n",
            "      - id: \"dept-north\"\n",
            "    rows:\n",
            "      - {kind: \"answer\", subject: \"person:invoicing\", capability: \"invoicing\", state: \"confirm\"}\n",
            "      - {kind: \"data\", subject: \"beteiligte:reviewer@dept-north\", capability: \"\", state: \"\", action: \"view\", object_type: \"ex:Contract\"}\n",
            "  capabilities:\n",
            "    - name: invoicing\n",
            "      version: \"1.0.0\"\n",
            "      carrier: \"wasm-core/1\"\n",
            "      module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"\n",
            "    - name: timekeeping\n",
            "      version: \"1.0.0\"\n",
            "      carrier: \"wasm-core/1\"\n",
            "      module: \"/var/run/nexus/modules/timekeeping-1.0.0.wasm\"\n",
            "  views:\n",
            "    - view: \"runs\"\n",
            "      over: \"run\"\n",
            "      fields: [\"chain\", \"capability\", \"version\", \"stream\", \"began\", \"end\"]\n",
            "      filters: [\"capability\", \"end\"]\n",
            "    - view: \"objects-contract\"\n",
            "      over: \"object\"\n",
            "      objectType: \"ex:Contract\"\n",
            "      binding: \"records\"\n",
            "      fields: [\"id\", \"title\", \"status\", \"von\", \"bis\"]\n",
            "      filters: [\"status\"]\n",
            "      temporal: \"bitemporal\"\n",
            "      aggregates: [\"count\"]\n",
            "    - view: \"stock-contract\"\n",
            "      over: \"object\"\n",
            "      objectType: \"ex:Contract\"\n",
            "      binding: \"records\"\n",
            "      fields: [\"id\", \"deadline\", \"von\", \"bis\"]\n",
            "      filters: [\"status\"]\n",
            "      temporal: \"bitemporal\"\n",
            "      aggregates: [\"count\"]\n",
            "      stockOnly: true\n",
            "    - view: \"objects-timesheet\"\n",
            "      over: \"object\"\n",
            "      objectType: \"ex:Timesheet\"\n",
            "      fields: [\"id\", \"hours\"]\n",
            "      temporal: \"none\"\n",
            "      stockOnly: false\n",
            "  calls:\n",
            "    - {subject: \"beteiligte:reviewer@dept-north\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n",
            "    - {subject: \"bearbeitung:invoicing\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n",
            "    - {subject: \"bearbeitung:timekeeping\", call: \"view\", capability: \"\", object_type: \"ex:Timesheet\"}\n",
            "    - {subject: \"person:invoicing\", call: \"project\", capability: \"invoicing\", object_type: \"\"}\n",
            "    - {subject: \"person:invoicing\", call: \"records\", capability: \"invoicing\", object_type: \"\"}\n",
            "    - {subject: \"person:invoicing\", call: \"holds\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"person:invoicing\", call: \"signals\", capability: \"\", object_type: \"nordwerk\"}\n",
        ),
    );
    let ok_res = fx_ok.run_with_webhook_parity();
    assert_eq!(
        ok_res.status,
        CheckStatus::Ok,
        "valid Stage-2 object views + call:view + person:<cap> must pass: {:?}",
        ok_res.findings
    );

    // Build oversized field/filter YAML snippets for boundary checks (>64 fields, >32 filters).
    let fields_65 = (0..65)
        .map(|i| format!("\"f{i}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let filters_33 = (0..33)
        .map(|i| format!("\"k{i}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let negative_cases: Vec<(&str, String, &str)> = vec![
        // Item 1: `over: "object"` fail-closed negative matrix + `over: "run"` strictness preserved.
        (
            "object-view-missing-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", fields: [\"id\"]}\n".to_owned(),
            "schema-missing-field",
        ),
        (
            "object-view-unknown-key",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], rogue: true}\n".to_owned(),
            "schema-unknown-field",
        ),
        (
            "object-view-spiffe-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"spiffe://nordwerk.example.org/x\", fields: [\"id\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-invalid-object-type-space",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:Bad Type\", fields: [\"id\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-spiffe-binding",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", binding: \"spiffe://nordwerk.example.org/b\", fields: [\"id\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-empty-fields",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: []}\n".to_owned(),
            "schema-empty-collection",
        ),
        (
            "object-view-duplicate-field",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\", \"id\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-65-fields",
            format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {{view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [{fields_65}]}}\n"
            ),
            "schema-invalid-format",
        ),
        (
            "object-view-invalid-field-space",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"bad field\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-33-filters",
            format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {{view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], filters: [{filters_33}]}}\n"
            ),
            "schema-invalid-format",
        ),
        (
            "object-view-duplicate-filter",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], filters: [\"status\", \"status\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-bad-temporal",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], temporal: \"unitemporal\"}\n".to_owned(),
            "schema-invalid-const",
        ),
        (
            "object-view-bad-aggregate",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], aggregates: [\"sum\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-duplicate-aggregate",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], aggregates: [\"count\", \"count\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        (
            "object-view-non-bool-stock-only",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], stockOnly: \"true\"}\n".to_owned(),
            "schema-invalid-type",
        ),
        (
            "object-view-null-stock-only",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-x\", over: \"object\", objectType: \"ex:X\", fields: [\"id\"], stockOnly: null}\n".to_owned(),
            "kernel-generated-null-forbidden",
        ),
        (
            "run-view-rejects-stock-only",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"chain\"], stockOnly: true}\n".to_owned(),
            "schema-unknown-field",
        ),
        (
            "run-view-rejects-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", objectType: \"ex:X\", fields: [\"chain\"]}\n".to_owned(),
            "schema-unknown-field",
        ),
        (
            "run-view-rejects-domain-field",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"runs\", over: \"run\", fields: [\"id\"]}\n".to_owned(),
            "schema-invalid-format",
        ),
        // Item 2: `call: "view"` fail-closed negative matrix.
        (
            "view-call-undeclared-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"ex:Undeclared\"}\n".to_owned(),
            "kernel-call-unknown-view-object-type",
        ),
        (
            "view-call-without-views-section",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n".to_owned(),
            "kernel-call-unknown-view-object-type",
        ),
        (
            "view-call-non-empty-capability",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"invoicing\", object_type: \"ex:Contract\"}\n".to_owned(),
            "kernel-call-forbidden",
        ),
        (
            "view-call-empty-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"\"}\n".to_owned(),
            "kernel-call-forbidden",
        ),
        (
            "view-call-spiffe-object-type",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"spiffe://nordwerk.example.org/x\"}\n".to_owned(),
            "kernel-call-forbidden",
        ),
        (
            "view-call-tasks-field-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"ex:Contract\", tasks: [\"c-invoicing\"]}\n".to_owned(),
            "kernel-call-forbidden-field",
        ),
        (
            "view-call-spiffe-subject-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"spiffe://nordwerk.example.org/scheduler/t\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n".to_owned(),
            "kernel-call-spiffe-subject-forbidden",
        ),
        (
            "view-call-person-subject-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"person:invoicing\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "view-call-group-subject-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"objects-contract\", over: \"object\", objectType: \"ex:Contract\", fields: [\"id\"]}\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"view\", capability: \"\", object_type: \"ex:Contract\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "view-call-stock-only-object-type-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  views:\n    - {view: \"stock-only-item\", over: \"object\", objectType: \"ex:StockOnly\", fields: [\"id\"], stockOnly: true}\n  calls:\n    - {subject: \"beteiligte:reviewer\", call: \"view\", capability: \"\", object_type: \"ex:StockOnly\"}\n".to_owned(),
            "kernel-call-stock-only-view-object-type",
        ),
        // Item 3: `person:<cap>` fail-closed negative matrix.
        (
            "person-subject-undeclared-in-kernel-capabilities",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:ghost\", call: \"holds\", capability: \"\", object_type: \"nordwerk\"}\n".to_owned(),
            "kernel-call-unknown-capability",
        ),
        (
            "person-subject-undeclared-in-enterprise-yaml",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: shadow-cap, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/shadow-cap-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:shadow-cap\", call: \"holds\", capability: \"\", object_type: \"nordwerk\"}\n".to_owned(),
            "kernel-call-unknown-capability",
        ),
        (
            "person-subject-capability-mismatch-on-project",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:invoicing\", call: \"project\", capability: \"other-cap\", object_type: \"\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "person-subject-unit-suffix-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:invoicing@dept-north\", call: \"holds\", capability: \"\", object_type: \"nordwerk\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "person-subject-forbidden-on-fold",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:invoicing\", call: \"fold\", capability: \"invoicing\", object_type: \"\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "person-subject-forbidden-on-budgets",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:invoicing\", call: \"budgets\", capability: \"\", object_type: \"nordwerk\", tasks: [\"c-invoicing\"]}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "person-subject-forbidden-on-inbound",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  inbound:\n    chain: \"eingang/{id}\"\n    task: \"betrieb\"\n  calls:\n    - {subject: \"person:invoicing\", call: \"inbound\", capability: \"\", object_type: \"b1\"}\n".to_owned(),
            "kernel-call-invalid-subject",
        ),
        (
            "person-subject-foreign-factory-on-holds",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:invoicing\", call: \"holds\", capability: \"\", object_type: \"other-factory\"}\n".to_owned(),
            "kernel-call-foreign-factory",
        ),
    ];

    let clean_ent_yaml = concat!(
        "schema: enterprise/v1\n",
        "enterprise:\n",
        "  capabilities:\n",
        "    invoicing:\n",
        "      stream: versand\n",
        "  roles:\n",
        "    lead:\n",
        "      stream: versand\n",
    );
    for (label, doc, expected_code) in negative_cases {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head("enterprise/nordwerk-ent.yaml", clean_ent_yaml);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, &doc);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Failed,
            "negative case `{label}` expected `{expected_code}`, but check passed!"
        );
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "negative case `{label}` expected `{expected_code}`, got {:?}",
            res.findings
        );
    }
}

#[test]
fn n11d_factory_staging_and_staging_read_calls_admit_and_fail_closed() {
    let clean_ent_yaml = concat!(
        "schema: enterprise/v1\n",
        "enterprise:\n",
        "  capabilities:\n",
        "    invoicing:\n",
        "      stream: versand\n",
        "  roles:\n",
        "    lead:\n",
        "      stream: versand\n",
    );

    // Positive: Factory-scoped (`capability: ""`, `object_type: <factory>`, zero `tasks`)
    // `staging` and `staging-read` admitted across `group:`, `bearbeitung:`, `beteiligte:`,
    // and `person:<declared-cap>` subjects.
    let fx_ok = W2Fixture::from_vocab("nordwerk");
    fx_ok.write_head("enterprise/nordwerk-ent.yaml", clean_ent_yaml);
    fx_ok.write_head(
        KERNEL_GENERATED_REPO_PATH,
        concat!(
            "declarations:\n",
            "  authority:\n",
            "    capabilities: []\n",
            "    units:\n",
            "      - id: \"dept-north\"\n",
            "    rows: []\n",
            "  capabilities:\n",
            "    - name: invoicing\n",
            "      version: \"1.0.0\"\n",
            "      carrier: \"wasm-core/1\"\n",
            "      module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"\n",
            "  calls:\n",
            "    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"bearbeitung:invoicing\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"bearbeitung:invoicing\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"beteiligte:reviewer@dept-north\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"beteiligte:reviewer@dept-north\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"person:invoicing\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "    - {subject: \"person:invoicing\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\"}\n",
        ),
    );
    let ok_res = fx_ok.run_with_webhook_parity();
    assert_eq!(
        ok_res.status,
        CheckStatus::Ok,
        "valid Factory-scoped N11d staging/staging-read calls must pass: {:?}",
        ok_res.findings
    );

    // Negative fail-closed matrix for `staging` and `staging-read`.
    let negative_cases: Vec<(&str, &str, &str)> = vec![
        (
            "staging-capability-scoped-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"invoicing\", object_type: \"\"}\n",
            "kernel-call-forbidden",
        ),
        (
            "staging-read-capability-scoped-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging-read\", capability: \"invoicing\", object_type: \"\"}\n",
            "kernel-call-forbidden",
        ),
        (
            "staging-unscoped-empty-object-type-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"\", object_type: \"\"}\n",
            "kernel-call-forbidden",
        ),
        (
            "staging-both-capability-and-object-type-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"invoicing\", object_type: \"nordwerk\"}\n",
            "kernel-call-forbidden",
        ),
        (
            "staging-foreign-factory-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"\", object_type: \"other-factory\"}\n",
            "kernel-call-foreign-factory",
        ),
        (
            "staging-read-foreign-factory-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"bearbeitung:invoicing\", call: \"staging-read\", capability: \"\", object_type: \"other-factory\"}\n",
            "kernel-call-foreign-factory",
        ),
        (
            "staging-tasks-field-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging\", capability: \"\", object_type: \"nordwerk\", tasks: [\"c-invoicing\"]}\n",
            "kernel-call-forbidden-field",
        ),
        (
            "staging-read-tasks-field-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"group:/nordwerk/versand/lead\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\", tasks: [\"c-invoicing\"]}\n",
            "kernel-call-forbidden-field",
        ),
        (
            "staging-spiffe-subject-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"spiffe://nordwerk.example.org/stream/versand\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "kernel-call-spiffe-subject-forbidden",
        ),
        (
            "staging-read-spiffe-subject-forbidden-ci",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"SPIFFE://nordwerk.example.org/stream/versand\", call: \"staging-read\", capability: \"\", object_type: \"nordwerk\"}\n",
            "kernel-call-spiffe-subject-forbidden",
        ),
        (
            "staging-person-undeclared-capability-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - {name: invoicing, version: \"1.0.0\", carrier: \"wasm-core/1\", module: \"/var/run/nexus/modules/invoicing-1.0.0.wasm\"}\n  calls:\n    - {subject: \"person:undeclared\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "kernel-call-unknown-capability",
        ),
        (
            "staging-bare-path-subject-forbidden",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  calls:\n    - {subject: \"/nordwerk/versand/lead\", call: \"staging\", capability: \"\", object_type: \"nordwerk\"}\n",
            "kernel-call-invalid-subject",
        ),
    ];

    for (label, doc, expected_code) in negative_cases {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head("enterprise/nordwerk-ent.yaml", clean_ent_yaml);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, doc);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Failed,
            "negative case `{label}` expected `{expected_code}`, but check passed!"
        );
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "negative case `{label}` expected `{expected_code}`, got {:?}",
            res.findings
        );
    }
}

#[test]
fn n63a_bitemporal_account_unit_assignments_admit_and_fail_closed() {
    // 1. Positive matrix (`nexus_v2@4b87c62` N63a + `nexus-enterprise@adcb126`):
    //    - Open-ended bitemporal assignment (`{unit, valid_from, recorded_from}`)
    //    - `valid_until: null` / `recorded_until: null` and `units[].parent: null` in
    //      `enterprise/<enterprise>.yaml` normalizing identically to omitted fields in
    //      `kernel/enterprise.generated.yaml`
    //    - Single-day inclusive window (`valid_from == valid_until`, `recorded_from == recorded_until`)
    //    - Sequential valid-time transfer on the same unit (`2026-01-01..=2026-06-30` + `2026-07-01..`)
    //    - Disjoint retroactive recording-time correction on the same valid window
    //    - Mixed legacy string on one unit + bitemporal window(s) on another unit
    let ent_ok_yaml = concat!(
        "schema: enterprise/v1\n",
        "enterprise:\n",
        "  capabilities:\n",
        "    invoicing:\n",
        "      stream: versand\n",
        "  roles:\n",
        "    lead:\n",
        "      stream: versand\n",
        "  units:\n",
        "    - id: org-root\n",
        "      parent: null\n",
        "      attributes:\n",
        "        region: \"DE-HH\"\n",
        "        note: \"line1\\nline2\\tindent\"\n",
        "        tags: [\"core\", \"ops\"]\n",
        "    - id: dept-north\n",
        "      parent: org-root\n",
        "    - id: dept-south\n",
        "      parent: org-root\n",
        "  longestTerm: 365\n",
        "  accounts:\n",
        "    - id: acct-open\n",
        "      forge: user-open\n",
        "      units:\n",
        "        - unit: dept-north\n",
        "          valid_from: \"2026-11-01\"\n",
        "          recorded_from: \"2026-11-30\"\n",
        "      memberships:\n",
        "        - role: lead\n",
        "          unit: dept-north\n",
        "          from: \"2026-11-01\"\n",
        "          until: \"2027-10-31\"\n",
        "          record: \"rec-1\"\n",
        "    - id: acct-bitemporal-rich\n",
        "      forge: user-rich\n",
        "      units:\n",
        "        - dept-south\n",
        "        - unit: dept-north\n",
        "          valid_from: \"2026-01-01\"\n",
        "          valid_until: \"2026-06-30\"\n",
        "          recorded_from: \"2026-01-01\"\n",
        "          recorded_until: \"2026-03-31\"\n",
        "        - unit: dept-north\n",
        "          valid_from: \"2026-01-01\"\n",
        "          valid_until: \"2026-06-30\"\n",
        "          recorded_from: \"2026-04-01\"\n",
        "          recorded_until: null\n",
        "        - unit: dept-north\n",
        "          valid_from: \"2026-07-01\"\n",
        "          valid_until: null\n",
        "          recorded_from: \"2026-07-01\"\n",
        "        - unit: org-root\n",
        "          valid_from: \"2026-05-15\"\n",
        "          valid_until: \"2026-05-15\"\n",
        "          recorded_from: \"2026-05-15\"\n",
        "          recorded_until: \"2026-05-15\"\n",
        "      memberships: []\n",
        "    - id: acct-legacy\n",
        "      forge: user-legacy\n",
        "      units:\n",
        "        - dept-south\n",
        "      memberships: []\n",
    );
    let kgen_ok_yaml = concat!(
        "declarations:\n",
        "  authority:\n",
        "    capabilities: []\n",
        "    rows: []\n",
        "    units:\n",
        "      - id: \"org-root\"\n",
        "      - id: \"dept-north\"\n",
        "        parent: \"org-root\"\n",
        "      - id: \"dept-south\"\n",
        "        parent: \"org-root\"\n",
        "    longest_term: 365\n",
        "    accounts:\n",
        "      - id: \"acct-open\"\n",
        "        forge: \"user-open\"\n",
        "        units:\n",
        "          - unit: \"dept-north\"\n",
        "            valid_from: \"2026-11-01\"\n",
        "            recorded_from: \"2026-11-30\"\n",
        "        memberships:\n",
        "          - subject: \"group:/nordwerk/versand/lead@dept-north\"\n",
        "            from: \"2026-11-01\"\n",
        "            until: \"2027-10-31\"\n",
        "            record: \"rec-1\"\n",
        "      - id: \"acct-bitemporal-rich\"\n",
        "        forge: \"user-rich\"\n",
        "        units:\n",
        "          - \"dept-south\"\n",
        "          - unit: \"dept-north\"\n",
        "            valid_from: \"2026-01-01\"\n",
        "            valid_until: \"2026-06-30\"\n",
        "            recorded_from: \"2026-01-01\"\n",
        "            recorded_until: \"2026-03-31\"\n",
        "          - unit: \"dept-north\"\n",
        "            valid_from: \"2026-01-01\"\n",
        "            valid_until: \"2026-06-30\"\n",
        "            recorded_from: \"2026-04-01\"\n",
        "          - unit: \"dept-north\"\n",
        "            valid_from: \"2026-07-01\"\n",
        "            recorded_from: \"2026-07-01\"\n",
        "          - unit: \"org-root\"\n",
        "            valid_from: \"2026-05-15\"\n",
        "            valid_until: \"2026-05-15\"\n",
        "            recorded_from: \"2026-05-15\"\n",
        "            recorded_until: \"2026-05-15\"\n",
        "        memberships: []\n",
        "      - id: \"acct-legacy\"\n",
        "        forge: \"user-legacy\"\n",
        "        units:\n",
        "          - \"dept-south\"\n",
        "        memberships: []\n",
    );

    let fx_ok = W2Fixture::from_vocab("nordwerk");
    fx_ok.write_head("enterprise/nordwerk-ent.yaml", ent_ok_yaml);
    fx_ok.write_head(KERNEL_GENERATED_REPO_PATH, kgen_ok_yaml);
    let ok_res = fx_ok.run_with_webhook_parity();
    assert_eq!(
        ok_res.status,
        CheckStatus::Ok,
        "valid N63a bitemporal unitAssignment declarations must pass check & webhook parity: {:?}",
        ok_res.findings
    );

    // Direct model parity check: `enterprise/<enterprise>.yaml` (with `null` open-ended bounds)
    // and lowered `kernel/enterprise.generated.yaml` (with omitted open-ended bounds) produce
    // identical normalized `AccountUnitAssignment` vectors and declared unit sets.
    let (ent_val, ent_spans) = parse_strict_yaml_with_spans(ent_ok_yaml).unwrap();
    let (ent_doc, ent_findings) = validate_enterprise_binding_value(
        "nordwerk-ent",
        &ent_val,
        &ent_spans,
        "enterprise/nordwerk-ent.yaml",
        TreeSide::Head,
    );
    assert!(ent_findings.is_empty(), "{ent_findings:?}");
    let ent_doc = ent_doc.unwrap();

    let (kgen_val, kgen_spans) = parse_strict_yaml_with_spans(kgen_ok_yaml).unwrap();
    let (kgen_doc, kgen_findings) = validate_kernel_generated_value(
        &kgen_val,
        &kgen_spans,
        KERNEL_GENERATED_REPO_PATH,
        TreeSide::Head,
    );
    assert!(kgen_findings.is_empty(), "{kgen_findings:?}");
    let kgen_doc = kgen_doc.unwrap();

    assert_eq!(ent_doc.declared_units, kgen_doc.authority_units);
    assert_eq!(
        ent_doc.accounts.len(),
        kgen_doc.authority_account_units.len()
    );
    for acc in &ent_doc.accounts {
        assert_eq!(
            kgen_doc.authority_account_units.get(&acc.id),
            Some(&acc.units),
            "account `{}` units must normalize identically across enterprise & kernel-generated",
            acc.id
        );
    }

    // 2. Negative fail-closed matrix for `declarations.authority.accounts[].units[]` (and closed account keys).
    let auth_negatives: Vec<(&str, &str, &str)> = vec![
        (
            "auth-unknown-key-in-unit-assignment",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\", extra: true}]\n        memberships: []\n",
            "schema-unknown-field",
        ),
        (
            "auth-unknown-key-on-account",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"a1\"\n        extra: \"nope\"\n        memberships: []\n",
            "schema-unknown-field",
        ),
        (
            "auth-missing-unit",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-missing-field",
        ),
        (
            "auth-missing-valid-from",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-missing-field",
        ),
        (
            "auth-missing-recorded-from",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-missing-field",
        ),
        (
            "auth-non-string-non-object-int",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [42]\n        memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "auth-non-string-non-object-array",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [[]]\n        memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "auth-null-parent-forbidden-in-kernel-generated",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"org-root\", parent: null}]\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "auth-null-valid-until-forbidden-in-kernel-generated",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", valid_until: null, recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "auth-null-recorded-until-forbidden-in-kernel-generated",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\", recorded_until: null}]\n        memberships: []\n",
            "kernel-generated-null-forbidden",
        ),
        (
            "auth-empty-unit-in-object",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-invalid-unit-id-in-object",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"-bad\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-spiffe-unit-in-object",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"SPIFFE://trust.nordwerk.example.org/u\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "authority-spiffe-subject-forbidden",
        ),
        (
            "auth-undeclared-unit-with-units-list",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"ghost-unit\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "authority-unknown-unit",
        ),
        (
            "auth-undeclared-unit-without-units-section",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "authority-unknown-unit",
        ),
        (
            "auth-bad-date-non-leap",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2025-02-29\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-bad-date-year-zero",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"0000-01-01\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-bad-date-timestamp",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01T00:00:00Z\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-inverted-valid-range",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-06-01\", valid_until: \"2026-05-31\", recorded_from: \"2026-01-01\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-inverted-recorded-range",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units: [{unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-06-01\", recorded_until: \"2026-05-31\"}]\n        memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "auth-overlap-interior",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", valid_until: \"2026-06-30\", recorded_from: \"2026-01-01\"}\n          - {unit: \"dept-north\", valid_from: \"2026-06-01\", valid_until: \"2026-12-31\", recorded_from: \"2026-05-01\"}\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "auth-overlap-valid-boundary-day",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", valid_until: \"2026-06-30\", recorded_from: \"2026-01-01\"}\n          - {unit: \"dept-north\", valid_from: \"2026-06-30\", valid_until: \"2026-12-31\", recorded_from: \"2026-07-01\"}\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "auth-overlap-recorded-boundary-day",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", valid_until: \"2026-12-31\", recorded_from: \"2026-01-01\", recorded_until: \"2026-03-31\"}\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", valid_until: \"2026-12-31\", recorded_from: \"2026-03-31\"}\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "auth-overlap-legacy-then-bitemporal",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - \"dept-north\"\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "auth-overlap-bitemporal-then-legacy",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}\n          - \"dept-north\"\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "auth-overlap-open-ended-and-later",
            "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units: [{id: \"dept-north\"}]\n    accounts:\n      - id: \"a1\"\n        units:\n          - {unit: \"dept-north\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}\n          - {unit: \"dept-north\", valid_from: \"2026-07-01\", recorded_from: \"2026-07-01\"}\n        memberships: []\n",
            "schema-duplicate-entry",
        ),
    ];

    for (label, kgen_doc_yaml, expected_code) in auth_negatives {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head("enterprise/nordwerk-ent.yaml", ent_ok_yaml);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, kgen_doc_yaml);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Failed,
            "negative authority case `{label}` expected `{expected_code}`, but check passed!"
        );
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "negative authority case `{label}` expected `{expected_code}`, got {:?}",
            res.findings
        );
    }

    // 3. Negative fail-closed matrix for `enterprise/<enterprise>.yaml` (`enterprise.units` & `enterprise.accounts[].units[]`).
    let ent_negatives: Vec<(&str, &str, &str)> = vec![
        (
            "ent-unknown-key-in-unit-assignment",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\", extra: 1}]\n      memberships: []\n",
            "schema-unknown-field",
        ),
        (
            "ent-missing-recorded-from",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\"}]\n      memberships: []\n",
            "schema-missing-field",
        ),
        (
            "ent-null-valid-from",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: null, recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "ent-null-recorded-from",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", recorded_from: null}]\n      memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "ent-non-string-non-object-bool",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [true]\n      memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "ent-spiffe-unit-in-object",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: \"spiffe://trust.nordwerk.example.org/u\", valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "enterprise-spiffe-subject-forbidden",
        ),
        (
            "ent-undeclared-unit-in-bitemporal",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: ghost-unit, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "enterprise-unknown-unit",
        ),
        (
            "ent-undeclared-unit-without-units-section",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "enterprise-unknown-unit",
        ),
        (
            "ent-undeclared-membership-unit",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      memberships: [{role: lead, unit: ghost-unit, from: \"2026-01-01\", until: \"2026-12-31\", record: \"r1\"}]\n",
            "enterprise-unknown-unit",
        ),
        (
            "ent-duplicate-declared-unit",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}, {id: dept-north}]\n",
            "enterprise-duplicate-unit",
        ),
        (
            "ent-unknown-parent-unit",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north, parent: missing-root}]\n",
            "enterprise-unknown-unit",
        ),
        (
            "ent-cycle-declared-unit",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: u1, parent: u2}, {id: u2, parent: u1}]\n",
            "enterprise-unit-cycle",
        ),
        (
            "ent-bad-valid-until-date",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", valid_until: \"2026-04-31\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "ent-inverted-valid-range",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-06-01\", valid_until: \"2026-05-31\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "ent-inverted-recorded-range",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", recorded_from: \"2026-06-01\", recorded_until: \"2026-05-31\"}]\n      memberships: []\n",
            "schema-invalid-format",
        ),
        (
            "ent-overlap-bitemporal-windows",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units:\n        - {unit: dept-north, valid_from: \"2026-01-01\", valid_until: \"2026-06-30\", recorded_from: \"2026-01-01\"}\n        - {unit: dept-north, valid_from: \"2026-06-30\", valid_until: \"2026-12-31\", recorded_from: \"2026-05-01\"}\n      memberships: []\n",
            "schema-duplicate-entry",
        ),
        (
            "ent-null-unit-field",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [{unit: null, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "ent-null-list-item-in-account-units",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units: [null]\n      memberships: []\n",
            "schema-invalid-type",
        ),
        (
            "ent-empty-units-array-with-account-reference",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: []\n  accounts:\n    - id: a1\n      units: [{unit: dept-north, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}]\n      memberships: []\n",
            "enterprise-unknown-unit",
        ),
        (
            "ent-malformed-units-map",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: {}\n",
            "schema-invalid-type",
        ),
        (
            "ent-unit-attr-nul-forbidden",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north, attributes: {region: \"bad\\u0000val\"}}]\n",
            "schema-invalid-format",
        ),
        (
            "ent-unit-attr-empty-forbidden",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north, attributes: {region: \"\"}}]\n",
            "schema-invalid-format",
        ),
        (
            "ent-unit-attr-null-forbidden",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north, attributes: {region: null}}]\n",
            "schema-invalid-type",
        ),
        (
            "ent-unit-attr-nested-map-forbidden",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north, attributes: {nested: {k: \"v\"}}}]\n",
            "schema-invalid-type",
        ),
        (
            "ent-overlap-legacy-and-bitemporal",
            "schema: enterprise/v1\nenterprise:\n  capabilities: {invoicing: {stream: versand}}\n  roles: {lead: {stream: versand}}\n  units: [{id: dept-north}]\n  accounts:\n    - id: a1\n      units:\n        - dept-north\n        - {unit: dept-north, valid_from: \"2026-01-01\", recorded_from: \"2026-01-01\"}\n      memberships: []\n",
            "schema-duplicate-entry",
        ),
    ];

    for (label, bad_ent_yaml, expected_code) in ent_negatives {
        let fx = W2Fixture::from_vocab("nordwerk");
        fx.write_head("enterprise/nordwerk-ent.yaml", bad_ent_yaml);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Failed,
            "negative enterprise case `{label}` expected `{expected_code}`, but check passed!"
        );
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "negative enterprise case `{label}` expected `{expected_code}`, got {:?}",
            res.findings
        );
    }

    // 4. Exact unit-tree `MAX_WORK` (`1 << 16` = 65,536 parent-walk steps) boundary parity with
    //    `nexus_v2@4b87c62` `kernel-core/src/authority.rs::build_unit_tree`:
    //    - 362-unit chain (65,341 steps) + 1 unit under `u194` (+195 steps) = 65,536 -> ADMITTED
    //    - 362-unit chain (65,341 steps) + 1 unit under `u195` (+196 steps) = 65,537 -> REFUSED
    let build_unit_chain = |count: usize, indent: &str, extra_parent: Option<&str>| -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        for i in 0..count {
            let _ = writeln!(out, "{indent}- id: \"u{i}\"");
            if i > 0 {
                let _ = writeln!(out, "{indent}  parent: \"u{}\"", i - 1);
            }
        }
        if let Some(parent) = extra_parent {
            let _ = writeln!(out, "{indent}- id: \"u-boundary\"");
            let _ = writeln!(out, "{indent}  parent: \"{parent}\"");
        }
        out
    };

    let ent_chain_exact_limit = format!(
        "schema: enterprise/v1\nenterprise:\n  capabilities: {{invoicing: {{stream: versand}}}}\n  roles: {{lead: {{stream: versand}}}}\n  units:\n{}",
        build_unit_chain(362, "    ", Some("u194"))
    );
    let kgen_chain_exact_limit = format!(
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n{}",
        build_unit_chain(362, "      ", Some("u194"))
    );
    let fx_chain_ok = W2Fixture::from_vocab("nordwerk");
    fx_chain_ok.write_head("enterprise/nordwerk-ent.yaml", &ent_chain_exact_limit);
    fx_chain_ok.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_chain_exact_limit);
    let chain_ok_res = fx_chain_ok.run_with_webhook_parity();
    assert_eq!(
        chain_ok_res.status,
        CheckStatus::Ok,
        "exact 65,536-step unit tree (== MAX_WORK) must pass: {:?}",
        chain_ok_res.findings
    );

    let ent_chain_over_limit = format!(
        "schema: enterprise/v1\nenterprise:\n  capabilities: {{invoicing: {{stream: versand}}}}\n  roles: {{lead: {{stream: versand}}}}\n  units:\n{}",
        build_unit_chain(362, "    ", Some("u195"))
    );
    let fx_ent_chain_over = W2Fixture::from_vocab("nordwerk");
    fx_ent_chain_over.write_head("enterprise/nordwerk-ent.yaml", &ent_chain_over_limit);
    assert_has_code(
        &fx_ent_chain_over.run_with_webhook_parity(),
        "enterprise-unit-tree-limit",
    );

    let kgen_chain_over_limit = format!(
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    units:\n{}",
        build_unit_chain(362, "      ", Some("u195"))
    );
    let fx_auth_chain_over = W2Fixture::from_vocab("nordwerk");
    fx_auth_chain_over.write_head("enterprise/nordwerk-ent.yaml", &ent_chain_exact_limit);
    fx_auth_chain_over.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_chain_over_limit);
    assert_has_code(
        &fx_auth_chain_over.run_with_webhook_parity(),
        "authority-unit-tree-limit",
    );
}

#[test]
fn kernel_generated_yaml_node_budget_scoped_strictly_to_4mib_kernel_slot() {
    use std::fmt::Write as _;

    let ent_minimal = "\
schema: enterprise/v1
enterprise:
  capabilities: {invoicing: {stream: versand}}
  roles: {lead: {stream: versand}}
";

    // 1. A valid <= 4 MiB indented-JSON `kernel/enterprise.generated.yaml` (matching `bind`'s
    //    `json.dumps(indent=1, sort_keys=True)` format — one outer YAML flow mapping, shaped like
    //    `tests/fixtures/harbor-be04939/tree/kernel/enterprise.generated.yaml`) with > 100,000
    //    YAML AST nodes (6,000 rule_sets objects x 21 nodes = 126,000+ nodes, > 1 MiB, < 4 MiB,
    //    > 100,000 quoted scalars and commas+colons) MUST pass both offline `check` and webhook
    //    `PrGatePipeline` parity with zero findings.
    let mut kgen_large_json = String::with_capacity(1_400_000);
    kgen_large_json.push_str(
        "{\n \"declarations\": {\n  \"authority\": {\n   \"capabilities\": [],\n   \"rows\": []\n  },\n  \"rule_sets\": [\n",
    );
    for idx in 0..6_000usize {
        if idx > 0 {
            kgen_large_json.push_str(",\n");
        }
        let _ = writeln!(kgen_large_json, "   {{");
        let _ = writeln!(kgen_large_json, "    \"id\": \"rs-{idx}\",");
        for field in 1..9 {
            let _ = writeln!(kgen_large_json, "    \"k{field}\": \"v{field}\",");
        }
        let _ = writeln!(kgen_large_json, "    \"optional\": null");
        kgen_large_json.push_str("   }");
    }
    kgen_large_json.push_str("\n  ]\n }\n}\n");
    assert!(kgen_large_json.len() > 1024 * 1024);
    assert!(kgen_large_json.len() < 4 * 1024 * 1024);

    let fx_ok_json = W2Fixture::from_vocab("nordwerk");
    fx_ok_json.write_head("enterprise/nordwerk-ent.yaml", ent_minimal);
    fx_ok_json.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_large_json);
    let ok_json_res = fx_ok_json.run_with_webhook_parity();
    assert_eq!(
        ok_json_res.status,
        CheckStatus::Ok,
        "valid >100k-node indented-JSON kernel/enterprise.generated.yaml must pass check & webhook parity: {:?}",
        ok_json_res.findings
    );

    // 2. Hand-authored <= 1 MiB declarations (e.g. `enterprise/<name>.yaml`) remain pinned to
    //    the 100,000-node DEFAULT budget and MUST fail closed above 100,000 nodes.
    let mut ent_over_100k = String::with_capacity(600_000);
    ent_over_100k.push_str(ent_minimal);
    ent_over_100k.push_str("  emergency:\n");
    for _ in 0..100_010usize {
        ent_over_100k.push_str("    - x\n");
    }
    assert!(ent_over_100k.len() < 1024 * 1024);

    let fx_ent_over = W2Fixture::from_vocab("nordwerk");
    fx_ent_over.write_head("enterprise/nordwerk-ent.yaml", &ent_over_100k);
    assert_has_code(
        &fx_ent_over.run_with_webhook_parity(),
        "yaml-node-limit-exceeded",
    );

    // 3. `kernel/enterprise.generated.yaml` above 500,000 YAML AST nodes (< 4 MiB) MUST fail
    //    closed on both offline `check` and webhook `PrGatePipeline`.
    let mut kgen_over_500k = String::with_capacity(3_000_000);
    kgen_over_500k.push_str("declarations:\n  rule_sets:\n");
    for _ in 0..500_010usize {
        kgen_over_500k.push_str("    - 0\n");
    }
    assert!(kgen_over_500k.len() < 4 * 1024 * 1024);

    let fx_kgen_over = W2Fixture::from_vocab("nordwerk");
    fx_kgen_over.write_head("enterprise/nordwerk-ent.yaml", ent_minimal);
    fx_kgen_over.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_over_500k);
    assert_has_code(
        &fx_kgen_over.run_with_webhook_parity(),
        "yaml-node-limit-exceeded",
    );

    // 4. Adversarial <= 4 MiB flow-sequence implicit-map bomb (`[a: 0,a: 0,...]`) and anchor bomb
    //    (`[&a &a ...]`) in `kernel/enterprise.generated.yaml` MUST fail closed in the `O(n)`
    //    pre-scan on both offline `check` and webhook `PrGatePipeline`.
    let mut kgen_flow_bomb = String::with_capacity(250_000);
    kgen_flow_bomb.push_str("declarations:\n  rule_sets: [");
    for idx in 0..33_350usize {
        if idx > 0 {
            kgen_flow_bomb.push(',');
        }
        kgen_flow_bomb.push_str("a: 0");
    }
    kgen_flow_bomb.push_str("]\n");
    assert!(kgen_flow_bomb.len() < 4 * 1024 * 1024);

    let fx_flow_bomb = W2Fixture::from_vocab("nordwerk");
    fx_flow_bomb.write_head("enterprise/nordwerk-ent.yaml", ent_minimal);
    fx_flow_bomb.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_flow_bomb);
    assert_has_code(
        &fx_flow_bomb.run_with_webhook_parity(),
        "yaml-node-limit-exceeded",
    );

    let kgen_anchor_bomb = format!(
        "declarations:\n  rule_sets: [{}]\n",
        "&a ".repeat(1_000_000)
    );
    assert!(kgen_anchor_bomb.len() < 4 * 1024 * 1024);

    let fx_anchor_bomb = W2Fixture::from_vocab("nordwerk");
    fx_anchor_bomb.write_head("enterprise/nordwerk-ent.yaml", ent_minimal);
    fx_anchor_bomb.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_anchor_bomb);
    assert_has_code(
        &fx_anchor_bomb.run_with_webhook_parity(),
        "yaml-node-limit-exceeded",
    );
}

#[test]
fn accounts_approval_keys_offline_and_webhook_parity_including_ed25519_curve_validation() {
    use ed25519_dalek::VerifyingKey;
    use workspace_controller::kernel_transport::encode_lowercase_hex;
    use workspace_model::adapter::is_known_weak_ed25519_point;

    const PUB_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const PUB_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    // Deterministically pick a 32-byte value that is non-zero and NOT one of the 8 known small-order
    // torsion points, yet fails `ed25519_dalek::VerifyingKey::from_bytes` (off-curve point).
    let off_curve_bytes = (2u8..=255)
        .map(|b| [b; 32])
        .find(|cand| !is_known_weak_ed25519_point(cand) && VerifyingKey::from_bytes(cand).is_err())
        .expect("must find deterministic off-curve 32-byte point");
    let off_curve_hex = encode_lowercase_hex(&off_curve_bytes);

    // 1. Valid Ed25519 approval_keys on BOTH `enterprise/<e>.yaml` and `kernel/enterprise.generated.yaml`
    //    pass BOTH offline `check` and webhook `PrGatePipeline` cleanly.
    let valid_ent = format!(
        r#"schema: enterprise/v1
enterprise:
  capabilities: {{}}
  roles: {{}}
  accounts:
    - id: "sub-alice"
      forge: "alice"
      person: "p-alice"
      approval_keys:
        - id: "yubikey-1"
          scheme: "ed25519"
          public: "{PUB_1}"
      memberships: []
    - id: "sub-bob"
      forge: "bob"
      person: "p-bob"
      approval_keys:
        - id: "yubikey-1"
          scheme: "ed25519"
          public: "{PUB_2}"
      memberships: []
"#
    );
    let valid_kgen = format!(
        r#"declarations:
  authority:
    capabilities: []
    rows: []
    accounts:
      - id: "sub-alice"
        forge: "alice"
        person: "p-alice"
        approval_keys:
          - id: "yubikey-1"
            scheme: "ed25519"
            public: "{PUB_1}"
        memberships: []
      - id: "sub-bob"
        forge: "bob"
        person: "p-bob"
        approval_keys:
          - id: "yubikey-1"
            scheme: "ed25519"
            public: "{PUB_2}"
        memberships: []
"#
    );
    let fx_ok = W2Fixture::from_vocab("nordwerk");
    fx_ok.write_head("enterprise/nordwerk-ent.yaml", &valid_ent);
    fx_ok.write_head(KERNEL_GENERATED_REPO_PATH, &valid_kgen);
    let rep_ok = fx_ok.run_with_webhook_parity();
    assert_eq!(
        rep_ok.status,
        CheckStatus::Ok,
        "valid approval_keys must pass: {:?}",
        rep_ok.findings
    );

    // 2. Off-curve Ed25519 key in `enterprise/<e>.yaml` fails closed via `ed25519-dalek`
    //    across BOTH offline `check` and webhook `PrGatePipeline`.
    let ent_off_curve = valid_ent.replace(PUB_1, &off_curve_hex);
    let fx_ent_off = W2Fixture::from_vocab("nordwerk");
    fx_ent_off.write_head("enterprise/nordwerk-ent.yaml", &ent_off_curve);
    fx_ent_off.write_head(KERNEL_GENERATED_REPO_PATH, &valid_kgen);
    assert_has_code(
        &fx_ent_off.run_with_webhook_parity(),
        "enterprise-approval-key-weak-public",
    );

    // 3. Off-curve Ed25519 key in `kernel/enterprise.generated.yaml` fails closed via `ed25519-dalek`
    //    across BOTH offline `check` and webhook `PrGatePipeline`.
    let kgen_off_curve = valid_kgen.replace(PUB_2, &off_curve_hex);
    let fx_kgen_off = W2Fixture::from_vocab("nordwerk");
    fx_kgen_off.write_head("enterprise/nordwerk-ent.yaml", &valid_ent);
    fx_kgen_off.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_off_curve);
    assert_has_code(
        &fx_kgen_off.run_with_webhook_parity(),
        "authority-approval-key-weak-public",
    );

    // 4. Missing `person` on keyed account fails closed across both paths.
    let kgen_no_person = format!(
        r#"declarations:
  authority:
    capabilities: []
    rows: []
    accounts:
      - id: "sub-alice"
        forge: "alice"
        approval_keys:
          - id: "yubikey-1"
            scheme: "ed25519"
            public: "{PUB_1}"
        memberships: []
"#
    );
    let fx_no_person = W2Fixture::from_vocab("nordwerk");
    fx_no_person.write_head("enterprise/nordwerk-ent.yaml", &valid_ent);
    fx_no_person.write_head(KERNEL_GENERATED_REPO_PATH, &kgen_no_person);
    assert_has_code(
        &fx_no_person.run_with_webhook_parity(),
        "authority-approval-key-missing-person",
    );
}
