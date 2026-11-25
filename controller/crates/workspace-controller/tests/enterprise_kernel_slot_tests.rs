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
use workspace_model::enterprise::{
    ALLOWED_CAPABILITY_CALLS, ALLOWED_FACTORY_CALLS, ALLOWED_KERNEL_GENERATED_DECLARATION_KEYS,
    ALLOWED_KERNEL_GENERATED_TOP_LEVEL_KEYS, KERNEL_GENERATED_REPO_PATH,
};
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

fn dir_entry_to_tree_entry(path: &Path, name: String) -> TreeFileEntry {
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
            Ok(text) => TreeFileEntry::regular_utf8(name, text),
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
                let mut sub: Vec<_> = fs::read_dir(&path).unwrap().map(|e| e.unwrap()).collect();
                sub.sort_by_key(|e| e.file_name());
                for sub_e in sub {
                    let sub_name = sub_e.file_name().to_string_lossy().into_owned();
                    vec.push(dir_entry_to_tree_entry(&sub_e.path(), sub_name));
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
        person: "Alice Example"
      - forge: "bob-forge"
        id: "sub-bob-002"
        memberships:
          - from: "2026-01-01"
            record: "rec-2"
            subject: "group:/nordwerk/werkstatt/auditor"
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
        subject: "sub-alice-001"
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
  capabilities:
    - name: "vertragsfrist"
      version: "7.0.0"
      attempts: 3
      carrier: "dispatch/1"
      declaration:
        states:
          review:
            enum:
              - null
              - "approved"
      table:
        instruction: null
        runData: null
        next:
          - is: null
  flow:
    chain: "einstufung/{factory}/{id}"
    classes:
      - "public"
      - "normal"
      - "vertraulich"
      - "streng-vertraulich"
    model: "normal"
    types: {}
  rule_sets:
    - name: "vertragsfrist"
      version: "1.0.0"
      verlaengerungsdauer: null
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
  capabilities:
    - name: "dispatch-check"
      version: "1.0.0"
      carrier: "dispatch/1"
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
        "four_eyes",
        "tables",
        "questions",
        "installed",
        "new_runs",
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
    let base_prefix = r#"{"capabilities":[],"rows":[{"subject":""#;
    let base_suffix = r#""}]}"#;
    let exact_pad = MAX_CANONICAL_AUTHORITY_BYTES - base_prefix.len() - base_suffix.len();

    let fx_exact = W2Fixture::from_vocab("nordwerk");
    fx_exact.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml_no_adapters(),
    );
    fx_exact.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &format!(
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - subject: \"{}\"\n",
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
            "declarations:\n  authority:\n    capabilities: []\n    rows:\n      - subject: \"{}\"\n",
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
    // 1. `carrier != "dispatch/1"` and `module` key refused.
    let fx_carrier = W2Fixture::from_vocab("nordwerk");
    fx_carrier.write_head(
        "enterprise/nordwerk-ent.yaml",
        valid_nordwerk_enterprise_yaml(),
    );
    fx_carrier.write_head(
        KERNEL_GENERATED_REPO_PATH,
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n  capabilities:\n    - name: c1\n      carrier: \"wasm-core/1\"\n",
    );
    assert_has_code(
        &fx_carrier.run_with_webhook_parity(),
        "kernel-capability-invalid-carrier",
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
        ("budgets", "", "nordwerk"),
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
        assert_has_code(&fx.run_with_webhook_parity(), "kernel-call-forbidden");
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
