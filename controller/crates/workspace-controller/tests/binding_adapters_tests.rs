//! Feature: WS-ENT-1
//!
//! Comprehensive offline W1 binding-adapter runtime placement verification (`SPEC.md` §8.5):
//! 1. Complete Bootstrap Steps 1–3 and Removal Steps 1–4 across two disjoint invented vocabularies
//!    (`nordwerk` and `suedlicht`, W7) with strict 1-to-1 parity between offline
//!    `workspace-controller check` and webhook `validate_declaration_trees`.
//! 2. Complete refusal matrix covering every W1 invariant:
//!    - `kind: gateway` refused fail-closed in `#104`;
//!    - `kind: reference-pg` refused on `level >= 1` in `binding.json` or `declarations.bindings[]`;
//!    - `databaseTarget` outside `adapter-<name>`, equal to `adapter-<name>/adapter`, or port `< 1024`;
//!    - `databaseSecret` (`key == passwordKey`), `databaseTlsSecret` (`name == databaseSecret.name`),
//!      `databaseCaConfigMap` (`adapter-config`, `adapter-spiffe-helper`, `reference-pg-init`, `kube-root-ca.crt`);
//!    - `installation.core.adapters.declared` 1-to-1 `{name, port}` parity;
//!    - `installation.core.adapters.nodeSelector` overlapping `pools.shared`/`pools.controlPlane` or
//!      colliding with a `pool: own` Stream;
//!    - `credentialGateway` guards (sharing `gatewayName`/`service` with `core.gateway`, lacking a
//!      conflicting shared label key when sharing `core.gateway`'s namespace, forbidden namespace,
//!      `spiffeId` under `/stream` or `/adapter` or foreign trust domain);
//!    - `/adapter` reserved SPIFFE path on `core.{kernelSpiffeId,controllerSpiffeId}` and `adapter-`
//!      prefix forbidden on installation system namespaces;
//!    - Bidirectional parity: orphan `binding.json`/`keys.json` or undeclared active `adapter.yaml`
//!      when `enterprise/` or `kernel/` is present, `declarations.bindings[]` canonical JSON parity;
//!    - `keys.json`: all 8 small-order weak Ed25519 points, `example-*` key ID, `until <= from`,
//!      `"until": null`, `> 256 KiB`, `> 64` keys, zero `gate` keys;
//!    - Standalone & missing-`core.adapters` fail-closed refusal and non-empty bootstrap `base`;
//!    - 2-level `adapters/` directory hygiene (empty `adapters/`, files/dotfiles/symlinks/submodules,
//!      invalid `<adapter>` name, missing `adapter.yaml`, unpaired `binding.json`/`keys.json`, subdirs).
//! 3. `PrGatePipeline` Gate object key emission (`"adapters/*/adapter.yaml"`,
//!    `"adapters/*/binding.json"`, `"adapters/*/keys.json"`, `stream = installation.name`,
//!    `task = "betrieb"`, zero concrete adapter names), 2-level `ForgejoGitAdapter` fetching, and
//!    live pre-gate deletion hook blocking while `ClusterSPIFFEID` or any pod remains (including
//!    when `head` simultaneously removes `installation.core.adapters`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "offline W1 binding-adapter integration tests"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use workspace_controller::check::{CheckReport, CheckStatus, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::gate::{
    AuthorityGateRequest, CodeGateRequest, CodeGateResponse, KernelGateClient, KernelGateError,
    PrGatePipeline, PreGateHook, PublishResponse, validate_declaration_trees,
};
use workspace_controller::git::{
    AdapterDirSnapshot, CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot,
    ForgejoConfig, ForgejoGitAdapter, GitAdapter, GitError, GitSha, PullRequestMetadata,
    StatusContext, TokenProvider, TreeEntryContent, TreeEntryKind, TreeFileEntry,
};
use workspace_controller::lifecycle::{
    AdapterPruneReport, DetachedPruneInspection, DetachedPruneInspector, DetachedPruneReporter,
    LifecycleError, LifecycleStreamDiscovery, LifecycleStreamSnapshot, ObjectRef,
};
use workspace_model::adapter::{
    ADAPTER_BINDING_GATE_OBJECT_KEY, ADAPTER_KEYS_GATE_OBJECT_KEY, ADAPTER_YAML_GATE_OBJECT_KEY,
    MAX_ADAPTER_KEYS_FILE_BYTES,
};
use workspace_model::domain::StreamName;
use workspace_model::enterprise::KERNEL_GENERATED_REPO_PATH;
use workspace_model::error::Redacted;
use workspace_model::validate::ValidationOptions;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const VALID_ED25519_PUB: &str = "22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add";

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

struct W1Fixture {
    root: PathBuf,
    base: PathBuf,
    head: PathBuf,
}

impl W1Fixture {
    fn from_vocab(vocab: &str) -> Self {
        let root = temp_dir(&format!("ws-ent-1-{vocab}"));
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

    fn write_both(&self, rel: &str, content: &str) {
        self.write_base(rel, content);
        self.write_head(rel, content);
    }

    fn run_with_webhook_parity(&self) -> CheckReport {
        let offline = run_check(&CheckArgs {
            base: self.base.clone(),
            head: self.head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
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

impl Drop for W1Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_has_code(report: &CheckReport, expected_code: &str) {
    assert_eq!(
        report.status,
        CheckStatus::Failed,
        "expected failure `{expected_code}`, but check passed!"
    );
    assert!(
        report.findings.iter().any(|f| f.code == expected_code),
        "expected finding `{expected_code}`, got {:?}",
        report.findings
    );
}

fn inject_core_adapters(inst_yaml: &str, block: &str) -> String {
    let needle = "\n  entry:\n";
    assert!(inst_yaml.contains(needle));
    inst_yaml.replacen(needle, &format!("\n{block}  entry:\n"), 1)
}

fn nordwerk_core_adapters_block(declared_yaml: &str, extra_yaml: &str) -> String {
    format!(
        "    adapters:\n\
         \x20     adapterChart: \"oci://registry.nordwerk.example.org/charts/adapter:0.1.0@sha256:1111111111111111111111111111111111111111111111111111111111111111\"\n\
         \x20     spiffeHelperImage: \"registry.nordwerk.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n\
         \x20     podSecurityVersion: \"v1.36\"\n\
         \x20     nodeSelector:\n\
         \x20       nw.example.org/pool: core-adapters\n\
         {declared_yaml}{extra_yaml}"
    )
}

fn suedlicht_core_adapters_block(declared_yaml: &str) -> String {
    format!(
        "    adapters:\n\
         \x20     adapterChart: \"oci://mirror.suedlicht.example.net/library/charts/adapter:0.2.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n\
         \x20     spiffeHelperImage: \"mirror.suedlicht.example.net/library/spiffe-helper:0.12.3@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n\
         \x20     podSecurityVersion: \"v1.35\"\n\
         \x20     nodeSelector:\n\
         \x20       sl.example.net/tier: core-adapters\n\
         {declared_yaml}"
    )
}

fn valid_nordwerk_adapter_yaml(name: &str, port: u16, lifecycle: &str) -> String {
    format!(
        "schema: workspaces/v1\n\
         adapter:\n\
         \x20 name: {name}\n\
         \x20 kind: reference-pg\n\
         \x20 lifecycle: {lifecycle}\n\
         \x20 image: \"registry.nordwerk.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:3333333333333333333333333333333333333333333333333333333333333333\"\n\
         \x20 port: {port}\n\
         \x20 replicas: 2\n\
         \x20 resources:\n\
         \x20   requests:\n\
         \x20     cpu: 50m\n\
         \x20     memory: 64Mi\n\
         \x20     ephemeralStorage: 32Mi\n\
         \x20   limits:\n\
         \x20     cpu: 250m\n\
         \x20     memory: 256Mi\n\
         \x20     ephemeralStorage: 128Mi\n\
         \x20 schema: bestand_state\n\
         \x20 databaseImage: \"registry.nordwerk.example.org/mirror/library/postgres:17.5-alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444\"\n\
         \x20 databaseTarget:\n\
         \x20   service: adapter-{name}/postgres\n\
         \x20   port: 5432\n\
         \x20 databaseSecret:\n\
         \x20   name: {name}-creds\n\
         \x20   key: url\n\
         \x20   passwordKey: password\n\
         \x20 databaseTlsSecret:\n\
         \x20   name: {name}-tls\n\
         \x20 databaseCaConfigMap:\n\
         \x20   name: {name}-ca\n\
         \x20   key: ca.crt\n"
    )
}

fn valid_suedlicht_adapter_yaml(name: &str, port: u16, lifecycle: &str) -> String {
    format!(
        "schema: workspaces/v1\n\
         adapter:\n\
         \x20 name: {name}\n\
         \x20 kind: reference-pg\n\
         \x20 lifecycle: {lifecycle}\n\
         \x20 image: \"mirror.suedlicht.example.net/library/reference-adapter:0.1.0@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"\n\
         \x20 port: {port}\n\
         \x20 replicas: 1\n\
         \x20 resources:\n\
         \x20   requests:\n\
         \x20     cpu: 50m\n\
         \x20     memory: 64Mi\n\
         \x20     ephemeralStorage: 32Mi\n\
         \x20   limits:\n\
         \x20     cpu: 250m\n\
         \x20     memory: 256Mi\n\
         \x20     ephemeralStorage: 128Mi\n\
         \x20 schema: ledger_state\n\
         \x20 databaseImage: \"mirror.suedlicht.example.net/library/postgres:17.5-alpine@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\"\n\
         \x20 databaseTarget:\n\
         \x20   service: adapter-{name}/postgres\n\
         \x20   port: 5432\n\
         \x20 databaseSecret:\n\
         \x20   name: {name}-creds\n\
         \x20   key: url\n\
         \x20   passwordKey: password\n\
         \x20 databaseTlsSecret:\n\
         \x20   name: {name}-tls\n\
         \x20 databaseCaConfigMap:\n\
         \x20   name: {name}-ca\n\
         \x20   key: ca.crt\n"
    )
}

fn valid_binding_json(adapter: &str, level: u8) -> String {
    format!(
        r#"{{"name":"{adapter}-binding","system":"{adapter}-sys","level":{level},"backends":[{{"level":{level},"adapter":"{adapter}"}}],"types":[{{"type":"entry","class":0,"read":true,"acts":[{{"action":"mutate","idempotency":"natural-key","input":{{"type":"object","properties":{{"note":{{"default":null}}}}}}}}]}}],"failure":{{"timeout":5000,"retry":{{"max":0}}}},"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}"#
    )
}

fn valid_keys_json(pub_hex: &str) -> String {
    format!(
        r#"{{"keys":[{{"id":"node-1","scheme":"ed25519","public":"{pub_hex}","kinds":["gate","checkpoint"],"from":"1970-01-01T00:00:00Z"}}]}}"#
    )
}

fn enterprise_yaml_for(stream: &str, adapter: Option<(&str, u16)>) -> String {
    let adapters_block = match adapter {
        Some((name, port)) => format!(
            "  adapters:\n    {name}:\n      at: \"adapter.adapter-{name}.svc:{port}\"\n      path: \"adapter/{name}\"\n"
        ),
        None => String::new(),
    };
    format!(
        "schema: enterprise/v1\n\
         enterprise:\n\
         \x20 capabilities: {{}}\n\
         \x20 roles:\n\
         \x20   ops:\n\
         \x20     stream: {stream}\n\
         {adapters_block}"
    )
}

fn kernel_generated_yaml_for(trust_domain: &str, adapter: Option<(&str, u16, u8)>) -> String {
    match adapter {
        Some((name, port, level)) => format!(
            "declarations:\n\
             \x20 adapters:\n\
             \x20   {name}:\n\
             \x20     at: \"adapter.adapter-{name}.svc:{port}\"\n\
             \x20     id: \"spiffe://{trust_domain}/adapter/{name}\"\n\
             \x20 authority:\n\
             \x20   capabilities: []\n\
             \x20   rows: []\n\
             \x20 bindings:\n\
             \x20   - name: \"{name}-binding\"\n\
             \x20     system: \"{name}-sys\"\n\
             \x20     level: {level}\n\
             \x20     backends:\n\
             \x20       - level: {level}\n\
             \x20         adapter: \"{name}\"\n\
             \x20     types:\n\
             \x20       - type: \"entry\"\n\
             \x20         class: 0\n\
             \x20         read: true\n\
             \x20         acts:\n\
             \x20           - action: \"mutate\"\n\
             \x20             idempotency: \"natural-key\"\n\
             \x20             input:\n\
             \x20               type: \"object\"\n\
             \x20               properties:\n\
             \x20                 note:\n\
             \x20                   default: null\n\
             \x20     failure:\n\
             \x20       timeout: 5000\n\
             \x20       retry:\n\
             \x20         max: 0\n\
             \x20     contract: \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n"
        ),
        None => "declarations:\n  authority:\n    capabilities: []\n    rows: []\n".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Test 1: Complete Bootstrap (Steps 1–3) & Removal (Steps 1–4) sequences across W7 vocabularies
// ---------------------------------------------------------------------------

#[test]
fn bootstrap_and_removal_sequences_pass_across_disjoint_vocabularies_with_webhook_parity() {
    for (vocab, stream, td, ad_name, ad_port) in [
        (
            "nordwerk",
            "versand",
            "trust.nordwerk.example.org",
            "bestand-pg",
            8443u16,
        ),
        (
            "suedlicht",
            "harbor-ops",
            "spiffe.suedlicht.example.net",
            "ledger-pg",
            9443u16,
        ),
    ] {
        let base_inst =
            fs::read_to_string(fixtures_dir().join(vocab).join("installation.yaml")).unwrap();
        let declared_block =
            format!("      declared:\n        - name: {ad_name}\n          port: {ad_port}\n");
        let empty_declared = "      declared: []\n";
        let inst_with_declared = if vocab == "nordwerk" {
            inject_core_adapters(
                &base_inst,
                &nordwerk_core_adapters_block(&declared_block, ""),
            )
        } else {
            inject_core_adapters(&base_inst, &suedlicht_core_adapters_block(&declared_block))
        };
        let inst_with_empty = if vocab == "nordwerk" {
            inject_core_adapters(
                &base_inst,
                &nordwerk_core_adapters_block(empty_declared, ""),
            )
        } else {
            inject_core_adapters(&base_inst, &suedlicht_core_adapters_block(empty_declared))
        };
        let ad_disabled = if vocab == "nordwerk" {
            valid_nordwerk_adapter_yaml(ad_name, ad_port, "disabled")
        } else {
            valid_suedlicht_adapter_yaml(ad_name, ad_port, "disabled")
        };
        let ad_active = if vocab == "nordwerk" {
            valid_nordwerk_adapter_yaml(ad_name, ad_port, "active")
        } else {
            valid_suedlicht_adapter_yaml(ad_name, ad_port, "active")
        };
        let bind_json = valid_binding_json(ad_name, 0);
        let keys_json = valid_keys_json(VALID_ED25519_PUB);
        let ent_no_ad = enterprise_yaml_for(stream, None);
        let ent_with_ad = enterprise_yaml_for(stream, Some((ad_name, ad_port)));
        let kern_no_ad = kernel_generated_yaml_for(td, None);
        let kern_with_ad = kernel_generated_yaml_for(td, Some((ad_name, ad_port, 0)));

        // Bootstrap Step 1: dark disabled slot (without binding.json/keys.json or enterprise.adapters)
        let fx1 = W1Fixture::from_vocab(vocab);
        fx1.write_base("enterprise/ent.yaml", &ent_no_ad);
        fx1.write_base(KERNEL_GENERATED_REPO_PATH, &kern_no_ad);
        fx1.write_head("installation.yaml", &inst_with_declared);
        fx1.write_head("enterprise/ent.yaml", &ent_no_ad);
        fx1.write_head(KERNEL_GENERATED_REPO_PATH, &kern_no_ad);
        fx1.write_head(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        let r1 = fx1.run_with_webhook_parity();
        assert!(
            r1.is_ok(),
            "Bootstrap Step 1 failed for `{vocab}`: {:?}",
            r1.findings
        );

        // Bootstrap Step 2: enterprise binding + kernel.generated + binding.json + keys.json while still disabled
        let fx2 = W1Fixture::from_vocab(vocab);
        fx2.write_both("installation.yaml", &inst_with_declared);
        fx2.write_both(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        fx2.write_base("enterprise/ent.yaml", &ent_no_ad);
        fx2.write_base(KERNEL_GENERATED_REPO_PATH, &kern_no_ad);
        fx2.write_head("enterprise/ent.yaml", &ent_with_ad);
        fx2.write_head(KERNEL_GENERATED_REPO_PATH, &kern_with_ad);
        fx2.write_head(&format!("adapters/{ad_name}/binding.json"), &bind_json);
        fx2.write_head(&format!("adapters/{ad_name}/keys.json"), &keys_json);
        let r2 = fx2.run_with_webhook_parity();
        assert!(
            r2.is_ok(),
            "Bootstrap Step 2 failed for `{vocab}`: {:?}",
            r2.findings
        );

        // Bootstrap Step 3: switch disabled -> active
        let fx3 = W1Fixture::from_vocab(vocab);
        fx3.write_both("installation.yaml", &inst_with_declared);
        fx3.write_both("enterprise/ent.yaml", &ent_with_ad);
        fx3.write_both(KERNEL_GENERATED_REPO_PATH, &kern_with_ad);
        fx3.write_both(&format!("adapters/{ad_name}/binding.json"), &bind_json);
        fx3.write_both(&format!("adapters/{ad_name}/keys.json"), &keys_json);
        fx3.write_base(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        fx3.write_head(&format!("adapters/{ad_name}/adapter.yaml"), &ad_active);
        let r3 = fx3.run_with_webhook_parity();
        assert!(
            r3.is_ok(),
            "Bootstrap Step 3 failed for `{vocab}`: {:?}",
            r3.findings
        );

        // Removal Step 1: active -> disabled (binding.json/keys.json + enterprise/kernel untouched)
        let fx_r1 = W1Fixture::from_vocab(vocab);
        fx_r1.write_both("installation.yaml", &inst_with_declared);
        fx_r1.write_both("enterprise/ent.yaml", &ent_with_ad);
        fx_r1.write_both(KERNEL_GENERATED_REPO_PATH, &kern_with_ad);
        fx_r1.write_both(&format!("adapters/{ad_name}/binding.json"), &bind_json);
        fx_r1.write_both(&format!("adapters/{ad_name}/keys.json"), &keys_json);
        fx_r1.write_base(&format!("adapters/{ad_name}/adapter.yaml"), &ad_active);
        fx_r1.write_head(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        let rr1 = fx_r1.run_with_webhook_parity();
        assert!(
            rr1.is_ok(),
            "Removal Step 1 failed for `{vocab}`: {:?}",
            rr1.findings
        );

        // Removal Step 2+3: unbind kernel/enterprise & remove binding.json/keys.json while disabled
        let fx_r2 = W1Fixture::from_vocab(vocab);
        fx_r2.write_both("installation.yaml", &inst_with_declared);
        fx_r2.write_both(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        fx_r2.write_base("enterprise/ent.yaml", &ent_with_ad);
        fx_r2.write_base(KERNEL_GENERATED_REPO_PATH, &kern_with_ad);
        fx_r2.write_base(&format!("adapters/{ad_name}/binding.json"), &bind_json);
        fx_r2.write_base(&format!("adapters/{ad_name}/keys.json"), &keys_json);
        fx_r2.write_head("enterprise/ent.yaml", &ent_no_ad);
        fx_r2.write_head(KERNEL_GENERATED_REPO_PATH, &kern_no_ad);
        let rr2 = fx_r2.run_with_webhook_parity();
        assert!(
            rr2.is_ok(),
            "Removal Step 2+3 failed for `{vocab}`: {:?}",
            rr2.findings
        );

        // Removal Step 4: delete disabled adapter slot & remove from declared[]
        let fx_r4 = W1Fixture::from_vocab(vocab);
        fx_r4.write_both("enterprise/ent.yaml", &ent_no_ad);
        fx_r4.write_both(KERNEL_GENERATED_REPO_PATH, &kern_no_ad);
        fx_r4.write_base("installation.yaml", &inst_with_declared);
        fx_r4.write_base(&format!("adapters/{ad_name}/adapter.yaml"), &ad_disabled);
        fx_r4.write_head("installation.yaml", &inst_with_empty);
        let rr4 = fx_r4.run_with_webhook_parity();
        assert!(
            rr4.is_ok(),
            "Removal Step 4 failed for `{vocab}`: {:?}",
            rr4.findings
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: Complete refusal matrix (`kind: gateway`, `level >= 1`, targets, secrets, parity, keys)
// ---------------------------------------------------------------------------

#[test]
fn w1_refusal_matrix_catches_every_spec_violation_with_webhook_parity() {
    let base_inst = fs::read_to_string(fixtures_dir().join("nordwerk/installation.yaml")).unwrap();
    let declared = "      declared:\n        - name: bestand-pg\n          port: 8443\n";
    let inst_ok = inject_core_adapters(&base_inst, &nordwerk_core_adapters_block(declared, ""));
    let ad_active = valid_nordwerk_adapter_yaml("bestand-pg", 8443, "active");
    let ad_disabled = valid_nordwerk_adapter_yaml("bestand-pg", 8443, "disabled");
    let bind_ok = valid_binding_json("bestand-pg", 0);
    let keys_ok = valid_keys_json(VALID_ED25519_PUB);
    let ent_ok = enterprise_yaml_for("versand", Some(("bestand-pg", 8443)));
    let kern_ok =
        kernel_generated_yaml_for("trust.nordwerk.example.org", Some(("bestand-pg", 8443, 0)));

    // 1. Undeclared `kind` refused fail-closed (`NW-1` #149).
    let fx_unk = W1Fixture::from_vocab("nordwerk");
    fx_unk.write_both("installation.yaml", &inst_ok);
    fx_unk.write_head(
        "adapters/bestand-pg/adapter.yaml",
        &ad_disabled.replace("kind: reference-pg", "kind: custom-unknown"),
    );
    assert_has_code(&fx_unk.run_with_webhook_parity(), "schema-invalid-enum");

    // 2. `kind: reference-pg` paired with `level >= 1` in binding.json AND declarations.bindings[] refused.
    let fx_lvl = W1Fixture::from_vocab("nordwerk");
    fx_lvl.write_both("installation.yaml", &inst_ok);
    fx_lvl.write_head("enterprise/ent.yaml", &ent_ok);
    fx_lvl.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &kernel_generated_yaml_for("trust.nordwerk.example.org", Some(("bestand-pg", 8443, 1))),
    );
    fx_lvl.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_lvl.write_head(
        "adapters/bestand-pg/binding.json",
        &valid_binding_json("bestand-pg", 1),
    );
    fx_lvl.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    assert_has_code(
        &fx_lvl.run_with_webhook_parity(),
        "reference-pg-requires-level-zero",
    );

    // 3. `databaseTarget` outside `adapter-<name>`, equal to `adapter-<name>/adapter`, or port < 1024.
    for (needle, repl, code) in [
        (
            "service: adapter-bestand-pg/postgres",
            "service: stream-versand/postgres",
            "adapter-database-target-foreign-namespace",
        ),
        (
            "service: adapter-bestand-pg/postgres",
            "service: adapter-bestand-pg/adapter",
            "adapter-database-service-collision",
        ),
        ("port: 5432", "port: 443", "schema-out-of-range"),
        (
            "passwordKey: password",
            "passwordKey: url",
            "adapter-database-secret-key-collision",
        ),
        (
            "name: bestand-pg-tls",
            "name: bestand-pg-creds",
            "adapter-database-tls-secret-collision",
        ),
        (
            "name: bestand-pg-ca",
            "name: adapter-config",
            "adapter-database-ca-configmap-collision",
        ),
        (
            "name: bestand-pg-ca",
            "name: reference-pg-init",
            "adapter-database-ca-configmap-collision",
        ),
        (
            "name: bestand-pg-ca",
            "name: kube-root-ca.crt",
            "adapter-database-ca-configmap-collision",
        ),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_both("installation.yaml", &inst_ok);
        fx.write_head(
            "adapters/bestand-pg/adapter.yaml",
            &ad_disabled.replace(needle, repl),
        );
        assert_has_code(&fx.run_with_webhook_parity(), code);
    }

    // 4. `declared[]` 1-to-1 `{name, port}` parity: port mismatch, undeclared dir, missing dir.
    let fx_port = W1Fixture::from_vocab("nordwerk");
    fx_port.write_both("installation.yaml", &inst_ok);
    fx_port.write_head(
        "adapters/bestand-pg/adapter.yaml",
        &valid_nordwerk_adapter_yaml("bestand-pg", 9443, "disabled"),
    );
    assert_has_code(
        &fx_port.run_with_webhook_parity(),
        "adapter-declared-port-mismatch",
    );

    let fx_extra = W1Fixture::from_vocab("nordwerk");
    fx_extra.write_both("installation.yaml", &inst_ok);
    fx_extra.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx_extra.write_head(
        "adapters/rogue-pg/adapter.yaml",
        &valid_nordwerk_adapter_yaml("rogue-pg", 8444, "disabled"),
    );
    assert_has_code(
        &fx_extra.run_with_webhook_parity(),
        "adapter-missing-from-installation-declared",
    );

    let fx_missing_dir = W1Fixture::from_vocab("nordwerk");
    fx_missing_dir.write_head("installation.yaml", &inst_ok);
    assert_has_code(
        &fx_missing_dir.run_with_webhook_parity(),
        "declared-adapter-missing-declaration",
    );

    // 5. `nodeSelector` overlapping `pools.shared` / `pools.controlPlane` or colliding with `pool: own` Stream.
    for (bad_sel, code) in [
        (
            "nw.example.org/pool: shared-workloads",
            "adapter-node-selector-overlaps-shared-pool",
        ),
        (
            "nw.example.org/pool: control-plane",
            "adapter-node-selector-overlaps-control-plane-pool",
        ),
        (
            "ws.nordwerk.example.org/pool: versand",
            "stream-own-pool-collides-with-adapter-pool",
        ),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        let bad_inst = inst_ok.replace("nw.example.org/pool: core-adapters", bad_sel);
        fx.write_head("installation.yaml", &bad_inst);
        fx.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
        assert_has_code(&fx.run_with_webhook_parity(), code);
    }

    // 6. `credentialGateway` guards + `/adapter` SPIFFE reservation + `adapter-` system namespace reservation.
    let cgw_same_svc = "      credentialGateway:\n        service: edge-gw/model-gateway\n        port: 9443\n        podSelector:\n          app.kubernetes.io/name: other-gw\n        gatewayName: other-gw\n";
    let fx_cgw1 = W1Fixture::from_vocab("nordwerk");
    fx_cgw1.write_head(
        "installation.yaml",
        &inject_core_adapters(
            &base_inst,
            &nordwerk_core_adapters_block(declared, cgw_same_svc),
        ),
    );
    fx_cgw1.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    assert_has_code(
        &fx_cgw1.run_with_webhook_parity(),
        "credential-gateway-service-collision",
    );

    let cgw_non_disjoint_pod = "      credentialGateway:\n        service: edge-gw/cred-gw\n        port: 9443\n        podSelector:\n          other-label: cred-gw\n        gatewayName: cred-gw\n";
    let fx_cgw2 = W1Fixture::from_vocab("nordwerk");
    fx_cgw2.write_head(
        "installation.yaml",
        &inject_core_adapters(
            &base_inst,
            &nordwerk_core_adapters_block(declared, cgw_non_disjoint_pod),
        ),
    );
    fx_cgw2.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    assert_has_code(
        &fx_cgw2.run_with_webhook_parity(),
        "credential-gateway-pod-selector-not-disjoint",
    );

    let fx_spiffe_ad = W1Fixture::from_vocab("nordwerk");
    fx_spiffe_ad.write_head(
        "installation.yaml",
        &base_inst.replace("/core/kernel", "/adapter/kernel"),
    );
    assert_has_code(
        &fx_spiffe_ad.run_with_webhook_parity(),
        "spiffe-adapter-prefix-forbidden",
    );

    let fx_sys_ns = W1Fixture::from_vocab("nordwerk");
    fx_sys_ns.write_head(
        "installation.yaml",
        &base_inst.replace("namespace: ws-ctrl", "namespace: adapter-ctrl"),
    );
    assert_has_code(
        &fx_sys_ns.run_with_webhook_parity(),
        "reserved-adapter-namespace-collision",
    );

    // 7. Bidirectional reverse parity: orphan binding.json/keys.json or undeclared active adapter.yaml
    //    when enterprise/ or kernel/ is present -> REFUSED.
    let fx_orphan = W1Fixture::from_vocab("nordwerk");
    fx_orphan.write_both("installation.yaml", &inst_ok);
    fx_orphan.write_head("enterprise/ent.yaml", &enterprise_yaml_for("versand", None));
    fx_orphan.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &kernel_generated_yaml_for("trust.nordwerk.example.org", None),
    );
    fx_orphan.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx_orphan.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    fx_orphan.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    assert_has_code(
        &fx_orphan.run_with_webhook_parity(),
        "adapter-missing-from-kernel-adapters",
    );

    let fx_active_undecl = W1Fixture::from_vocab("nordwerk");
    fx_active_undecl.write_both("installation.yaml", &inst_ok);
    fx_active_undecl.write_head("enterprise/ent.yaml", &enterprise_yaml_for("versand", None));
    fx_active_undecl.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &kernel_generated_yaml_for("trust.nordwerk.example.org", None),
    );
    fx_active_undecl.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_active_undecl.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    fx_active_undecl.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    assert_has_code(
        &fx_active_undecl.run_with_webhook_parity(),
        "adapter-missing-from-enterprise-adapters",
    );

    // 8. Canonical JSON mismatch between binding.json and declarations.bindings[] -> REFUSED.
    let fx_bind_drift = W1Fixture::from_vocab("nordwerk");
    fx_bind_drift.write_both("installation.yaml", &inst_ok);
    fx_bind_drift.write_head("enterprise/ent.yaml", &ent_ok);
    fx_bind_drift.write_head(KERNEL_GENERATED_REPO_PATH, &kern_ok);
    fx_bind_drift.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_bind_drift.write_head(
        "adapters/bestand-pg/binding.json",
        &bind_ok.replace("5000", "6000"),
    );
    fx_bind_drift.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    assert_has_code(
        &fx_bind_drift.run_with_webhook_parity(),
        "kernel-binding-json-parity-mismatch",
    );

    // 8b. Bare `"input": null` or non-object `"input"` in `binding.json` `types[].acts[]` -> REFUSED,
    //     while JSON `null` INSIDE an object JSON Schema under `types[].acts[].input` -> ADMITTED.
    let bind_bare_null_input = r#"{"backends":[{"adapter":"bestand-pg","level":0}],"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000","failure":{"retry":{"max":0},"timeout":5000},"level":0,"name":"bestand-pg","system":"bestand","types":[{"acts":[{"action":"Create","idempotency":"natural-key","input":null}],"class":0,"read":true,"readAll":true,"type":"record"}]}"#;
    let fx_null_in = W1Fixture::from_vocab("nordwerk");
    fx_null_in.write_both("installation.yaml", &inst_ok);
    fx_null_in.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_null_in.write_head("adapters/bestand-pg/binding.json", bind_bare_null_input);
    fx_null_in.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    let rep_null_in = fx_null_in.run_with_webhook_parity();
    assert_has_code(&rep_null_in, "adapter-binding-null-forbidden");
    assert_has_code(&rep_null_in, "adapter-binding-invalid-act");

    let bind_non_obj_input = bind_bare_null_input.replace(r#""input":null"#, r#""input":"bad""#);
    let fx_str_in = W1Fixture::from_vocab("nordwerk");
    fx_str_in.write_both("installation.yaml", &inst_ok);
    fx_str_in.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_str_in.write_head("adapters/bestand-pg/binding.json", &bind_non_obj_input);
    fx_str_in.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    assert_has_code(
        &fx_str_in.run_with_webhook_parity(),
        "adapter-binding-invalid-act",
    );

    let bind_null_inside_schema = bind_bare_null_input.replace(
        r#""input":null"#,
        r#""input":{"default":null,"type":["string","null"]}"#,
    );
    let fx_schema_null = W1Fixture::from_vocab("nordwerk");
    fx_schema_null.write_head("installation.yaml", &inst_ok);
    fx_schema_null.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_schema_null.write_head("adapters/bestand-pg/binding.json", &bind_null_inside_schema);
    fx_schema_null.write_head("adapters/bestand-pg/keys.json", &keys_ok);
    let rep_schema_null = fx_schema_null.run_with_webhook_parity();
    assert!(
        rep_schema_null.is_ok(),
        "JSON null inside object JSON Schema under types[].acts[].input MUST be admitted: {:?}",
        rep_schema_null.findings
    );

    // 9. `keys.json` validation: weak Ed25519 points, example-* ID, until <= from, until: null, zero gate keys, > 256 KiB.
    for (bad_keys, code) in [
        (
            valid_keys_json("0100000000000000000000000000000000000000000000000000000000000000"),
            "adapter-keys-weak-public-key",
        ),
        (
            valid_keys_json("0000000000000000000000000000000000000000000000000000000000000000"),
            "adapter-keys-weak-public-key",
        ),
        (
            format!(
                r#"{{"keys":[{{"id":"example-1","scheme":"ed25519","public":"{VALID_ED25519_PUB}","kinds":["gate"],"from":"1970-01-01T00:00:00Z"}}]}}"#
            ),
            "adapter-keys-example-id-forbidden",
        ),
        (
            format!(
                r#"{{"keys":[{{"id":"node-1","scheme":"ed25519","public":"{VALID_ED25519_PUB}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","until":"2026-01-01T00:00:00Z"}}]}}"#
            ),
            "adapter-keys-invalid-window",
        ),
        (
            format!(
                r#"{{"keys":[{{"id":"node-1","scheme":"ed25519","public":"{VALID_ED25519_PUB}","kinds":["gate"],"from":"2026-01-01T00:00:00Z","until":null}}]}}"#
            ),
            "adapter-keys-null-forbidden",
        ),
        (
            format!(
                r#"{{"keys":[{{"id":"node-1","scheme":"ed25519","public":"{VALID_ED25519_PUB}","kinds":["checkpoint"],"from":"1970-01-01T00:00:00Z"}}]}}"#
            ),
            "adapter-keys-missing-gate-key",
        ),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_both("installation.yaml", &inst_ok);
        fx.write_head("enterprise/ent.yaml", &ent_ok);
        fx.write_head(KERNEL_GENERATED_REPO_PATH, &kern_ok);
        fx.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
        fx.write_head("adapters/bestand-pg/binding.json", &bind_ok);
        fx.write_head("adapters/bestand-pg/keys.json", &bad_keys);
        assert_has_code(&fx.run_with_webhook_parity(), code);
    }

    // `keys.json` carrying `rule-release`, `witness`, and `revokedAfter >= from` (`nexus_v2#238`, `#279`)
    // beside a `gate` key passes cleanly.
    let fx_rr_keys = W1Fixture::from_vocab("nordwerk");
    fx_rr_keys.write_both("installation.yaml", &inst_ok);
    fx_rr_keys.write_base("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx_rr_keys.write_head("enterprise/ent.yaml", &ent_ok);
    fx_rr_keys.write_head(KERNEL_GENERATED_REPO_PATH, &kern_ok);
    fx_rr_keys.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_rr_keys.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    let keys_with_rr = r#"{
  "keys": [
    {
      "id": "node-1",
      "scheme": "ed25519",
      "public": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "kinds": ["gate", "checkpoint", "report"],
      "from": "2026-01-01T00:00:00Z"
    },
    {
      "id": "key:regelautor/team-a-1",
      "scheme": "ed25519",
      "public": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      "kinds": ["rule-release"],
      "from": "2026-01-01T00:00:00Z",
      "until": "2028-01-01T00:00:00Z",
      "revokedAfter": "2026-06-01T00:00:00Z"
    },
    {
      "id": "key:witness/tsa-1",
      "scheme": "ed25519",
      "public": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      "kinds": ["witness"],
      "from": "2026-01-01T00:00:00Z",
      "revokedAfter": "2026-01-01T00:00:00Z"
    }
  ]
}"#;
    fx_rr_keys.write_head("adapters/bestand-pg/keys.json", keys_with_rr);
    let rep_rr = fx_rr_keys.run_with_webhook_parity();
    assert!(
        rep_rr.is_ok(),
        "keys.json with rule-release, witness, and revokedAfter must pass: {:?}",
        rep_rr.findings
    );

    // Negative: `revokedAfter < from`, `"revokedAfter": null`, malformed `revokedAfter`, and
    // unknown kind `"witnes"` fail closed in `keys.json`.
    for (bad_revoked, expected_code) in [
        (
            keys_with_rr.replace(
                "\"revokedAfter\": \"2026-06-01T00:00:00Z\"",
                "\"revokedAfter\": \"2025-12-31T23:59:59Z\"",
            ),
            "adapter-keys-invalid-window",
        ),
        (
            keys_with_rr.replace(
                "\"revokedAfter\": \"2026-06-01T00:00:00Z\"",
                "\"revokedAfter\": null",
            ),
            "adapter-keys-null-forbidden",
        ),
        (
            keys_with_rr.replace(
                "\"revokedAfter\": \"2026-06-01T00:00:00Z\"",
                "\"revokedAfter\": \"not-a-timestamp\"",
            ),
            "adapter-keys-invalid-timestamp",
        ),
        (
            keys_with_rr.replace("\"witness\"", "\"witnes\""),
            "adapter-keys-invalid-kind",
        ),
    ] {
        let fx_bad_rev = W1Fixture::from_vocab("nordwerk");
        fx_bad_rev.write_both("installation.yaml", &inst_ok);
        fx_bad_rev.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
        fx_bad_rev.write_head("adapters/bestand-pg/binding.json", &bind_ok);
        fx_bad_rev.write_head("adapters/bestand-pg/keys.json", &bad_revoked);
        assert_has_code(&fx_bad_rev.run_with_webhook_parity(), expected_code);
    }

    // Oversized `keys.json` (> 256 KiB) refused fail-closed in BOTH offline check and webhook!
    let fx_big_keys = W1Fixture::from_vocab("nordwerk");
    fx_big_keys.write_both("installation.yaml", &inst_ok);
    fx_big_keys.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_big_keys.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    let oversized_keys = format!(
        "{}{}",
        keys_ok,
        " ".repeat(usize::try_from(MAX_ADAPTER_KEYS_FILE_BYTES).unwrap() + 16)
    );
    fx_big_keys.write_head("adapters/bestand-pg/keys.json", &oversized_keys);
    assert_has_code(
        &fx_big_keys.run_with_webhook_parity(),
        "declaration-too-large",
    );

    // 10. Deleting an `active` adapter without first disabling it on `base` -> REFUSED.
    let fx_del_active = W1Fixture::from_vocab("nordwerk");
    fx_del_active.write_base("installation.yaml", &inst_ok);
    fx_del_active.write_base("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_del_active.write_base("adapters/bestand-pg/binding.json", &bind_ok);
    fx_del_active.write_base("adapters/bestand-pg/keys.json", &keys_ok);
    fx_del_active.write_head(
        "installation.yaml",
        &inject_core_adapters(
            &base_inst,
            &nordwerk_core_adapters_block("      declared: []\n", ""),
        ),
    );
    assert_has_code(
        &fx_del_active.run_with_webhook_parity(),
        "adapter-delete-requires-disabled-base",
    );

    // 11. `base` containing `adapters/` without `installation.yaml` is NOT empty bootstrap!
    let fx_bad_base = W1Fixture::from_vocab("nordwerk");
    let _ = fs::remove_dir_all(&fx_bad_base.base);
    fs::create_dir_all(&fx_bad_base.base).unwrap();
    fx_bad_base.write_base("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    let rep_bad_base = fx_bad_base.run_with_webhook_parity();
    assert_has_code(&rep_bad_base, "missing-installation-file");
    assert_has_code(&rep_bad_base, "adapters-slot-requires-core");

    // 12. Directory hygiene: empty adapters/, unpaired binding.json, nested subdir, unexpected file.
    let fx_empty = W1Fixture::from_vocab("nordwerk");
    fx_empty.write_head(
        "installation.yaml",
        &inject_core_adapters(
            &base_inst,
            &nordwerk_core_adapters_block("      declared: []\n", ""),
        ),
    );
    fs::create_dir_all(fx_empty.head.join("adapters")).unwrap();
    assert_has_code(
        &fx_empty.run_with_webhook_parity(),
        "empty-adapters-directory",
    );

    let fx_unpaired = W1Fixture::from_vocab("nordwerk");
    fx_unpaired.write_head("installation.yaml", &inst_ok);
    fx_unpaired.write_head("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx_unpaired.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    assert_has_code(
        &fx_unpaired.run_with_webhook_parity(),
        "unpaired-adapter-bind-files",
    );
}

// ---------------------------------------------------------------------------
// Test 3: `PrGatePipeline` Gate object key emission + live adapter deletion pre-gate hook
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RecordingGit {
    status_context: StatusContext,
    base_sha: GitSha,
    head_sha: GitSha,
    base_tree: DeclarationTreeSnapshot,
    head_tree: DeclarationTreeSnapshot,
    statuses: Arc<Mutex<Vec<(String, CommitStatusState, String)>>>,
}

impl GitAdapter for RecordingGit {
    fn status_context(&self) -> &StatusContext {
        &self.status_context
    }
    fn declaration_repo(&self) -> &str {
        "https://git.nordwerk.example.org/nordwerk/declarations.git"
    }
    async fn fetch_pull_request_metadata(
        &self,
        pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        Ok(PullRequestMetadata {
            pr_number,
            repository: self.declaration_repo().to_owned(),
            base_branch: "main".to_owned(),
            base_sha: self.base_sha.clone(),
            head_sha: self.head_sha.clone(),
            merge_base: Some(self.base_sha.clone()),
            body: None,
        })
    }
    async fn fetch_pull_request_trees(
        &self,
        _base_sha: &GitSha,
        _head_sha: &GitSha,
    ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
        Ok((self.base_tree.clone(), self.head_tree.clone()))
    }
    async fn list_open_pull_requests_for_base(&self, _base: &str) -> Result<Vec<u64>, GitError> {
        Ok(vec![])
    }
    async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
        Ok(vec![])
    }
    async fn fetch_board_issue(
        &self,
        _repo: &str,
        _number: u64,
    ) -> Result<Option<workspace_controller::git::BoardIssue>, GitError> {
        Ok(Some(workspace_controller::git::BoardIssue {
            is_pull_request: false,
            closed: false,
            labels: vec!["kind/task".to_owned()],
        }))
    }
    async fn publish_commit_status(
        &self,
        _sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> Result<(), GitError> {
        self.statuses.lock().unwrap().push((
            status.context.clone(),
            status.state,
            status.description.clone(),
        ));
        Ok(())
    }
}

#[derive(Clone, Default)]
struct RecordingKernel {
    code_requests: Arc<Mutex<Vec<CodeGateRequest>>>,
}

impl KernelGateClient for RecordingKernel {
    async fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        self.code_requests.lock().unwrap().push(request.clone());
        Ok(CodeGateResponse {
            open: true,
            class: 3,
            results: vec![],
            chain: "evidenz/nordwerk-eu".to_owned(),
            chain_seq: 1,
            key: format!("sha256:{}", "1".repeat(64)),
            digest: format!("sha256:{}", "2".repeat(64)),
            sig: "3".repeat(128),
        })
    }
    async fn publish_blob(&self, _raw: &[u8]) -> Result<PublishResponse, KernelGateError> {
        panic!("unexpected authority publish on unchanged authority PR");
    }
    async fn evaluate_authority_gate(
        &self,
        _req: &AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        panic!("unexpected authority gate on unchanged authority PR");
    }
}

#[derive(Clone)]
struct MockAdapterPruneHook {
    ready: bool,
    seen_adapters: Arc<Mutex<Vec<String>>>,
}

impl PreGateHook for MockAdapterPruneHook {
    async fn check_detached_prune(&self, deleted: &[StreamName]) -> Result<bool, String> {
        Ok(deleted.is_empty())
    }
    async fn check_adapter_prune(&self, deleted_adapters: &[String]) -> Result<bool, String> {
        self.seen_adapters
            .lock()
            .unwrap()
            .extend(deleted_adapters.iter().cloned());
        Ok(self.ready)
    }
    async fn check_quiesce_ready(&self, streams: &[StreamName]) -> Result<bool, String> {
        Ok(streams.is_empty())
    }
}

#[tokio::test]
async fn pr_gate_emits_literal_adapter_object_keys_and_enforces_live_adapter_deletion_hook() {
    let base_inst = fs::read_to_string(fixtures_dir().join("nordwerk/installation.yaml")).unwrap();
    let declared = "      declared:\n        - name: bestand-pg\n          port: 8443\n";
    let inst_with_declared =
        inject_core_adapters(&base_inst, &nordwerk_core_adapters_block(declared, ""));
    let ad_disabled = valid_nordwerk_adapter_yaml("bestand-pg", 8443, "disabled");
    let ad_active = valid_nordwerk_adapter_yaml("bestand-pg", 8443, "active");
    let bind_ok = valid_binding_json("bestand-pg", 0);
    let keys_ok = valid_keys_json(VALID_ED25519_PUB);

    // 1. Changing adapters/<name>/{adapter.yaml, binding.json, keys.json} emits fixed literal
    //    `"adapters/*/adapter.yaml"`, `"adapters/*/binding.json"`, `"adapters/*/keys.json"`
    //    with `stream == installation.name` and `task == "betrieb"`.
    let fx = W1Fixture::from_vocab("nordwerk");
    fx.write_both("installation.yaml", &inst_with_declared);
    fx.write_base("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx.write_head("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx.write_head("adapters/bestand-pg/binding.json", &bind_ok);
    fx.write_head("adapters/bestand-pg/keys.json", &keys_ok);

    let kernel = RecordingKernel::default();
    let git = RecordingGit {
        status_context: StatusContext::parse("workspace").unwrap(),
        base_sha: GitSha::parse(&"a".repeat(40), "base").unwrap(),
        head_sha: GitSha::parse(&"b".repeat(40), "head").unwrap(),
        base_tree: snapshot_from_dir(&fx.base),
        head_tree: snapshot_from_dir(&fx.head),
        statuses: Arc::new(Mutex::new(Vec::new())),
    };
    let hook = MockAdapterPruneHook {
        ready: true,
        seen_adapters: Arc::new(Mutex::new(Vec::new())),
    };
    let pipeline = PrGatePipeline::with_hook_and_options(
        git,
        kernel.clone(),
        hook,
        ValidationOptions::default(),
    );
    let outcome = pipeline.evaluate_pull_request(7).await.unwrap();
    assert!(outcome.gate_open, "expected open gate: {outcome:#?}");
    assert!(outcome.adapter_prune_ready);

    {
        let reqs = kernel.code_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].stream, "nordwerk-eu");
        assert_eq!(reqs[0].task, "betrieb");
        assert_eq!(
            reqs[0].objects,
            vec![
                ADAPTER_YAML_GATE_OBJECT_KEY.to_owned(),
                ADAPTER_BINDING_GATE_OBJECT_KEY.to_owned(),
                ADAPTER_KEYS_GATE_OBJECT_KEY.to_owned(),
            ]
        );
        assert!(
            reqs[0].objects.iter().all(|o| !o.contains("bestand-pg")),
            "concrete adapter name must never appear in Gate objects: {:?}",
            reqs[0].objects
        );
    }

    // 1b. Modifying EACH of the three adapter files individually emits ONLY its exact literal key:
    //     `"adapters/*/adapter.yaml"`, `"adapters/*/binding.json"`, or `"adapters/*/keys.json"`.
    let bind_v2 = bind_ok.replace("5000", "6000");
    let keys_v2 = keys_ok.replace("node-1", "node-2");
    let ad_active_v2 = ad_active.replace("replicas: 2", "replicas: 3");
    assert_ne!(bind_v2, bind_ok);
    assert_ne!(keys_v2, keys_ok);
    assert_ne!(ad_active_v2, ad_active);
    for (label, changed_file, new_content, expected_literal) in [
        (
            "only-adapter-yaml",
            "adapters/bestand-pg/adapter.yaml",
            ad_active_v2.as_str(),
            "adapters/*/adapter.yaml",
        ),
        (
            "only-binding-json",
            "adapters/bestand-pg/binding.json",
            bind_v2.as_str(),
            "adapters/*/binding.json",
        ),
        (
            "only-keys-json",
            "adapters/bestand-pg/keys.json",
            keys_v2.as_str(),
            "adapters/*/keys.json",
        ),
    ] {
        let fx_one = W1Fixture::from_vocab("nordwerk");
        fx_one.write_both("installation.yaml", &inst_with_declared);
        fx_one.write_both("adapters/bestand-pg/adapter.yaml", &ad_active);
        fx_one.write_both("adapters/bestand-pg/binding.json", &bind_ok);
        fx_one.write_both("adapters/bestand-pg/keys.json", &keys_ok);
        fx_one.write_head(changed_file, new_content);

        let k1 = RecordingKernel::default();
        let g1 = RecordingGit {
            status_context: StatusContext::parse("workspace").unwrap(),
            base_sha: GitSha::parse(&"1".repeat(40), "base").unwrap(),
            head_sha: GitSha::parse(&"2".repeat(40), "head").unwrap(),
            base_tree: snapshot_from_dir(&fx_one.base),
            head_tree: snapshot_from_dir(&fx_one.head),
            statuses: Arc::new(Mutex::new(Vec::new())),
        };
        let h1 = MockAdapterPruneHook {
            ready: true,
            seen_adapters: Arc::new(Mutex::new(Vec::new())),
        };
        let p1 =
            PrGatePipeline::with_hook_and_options(g1, k1.clone(), h1, ValidationOptions::default());
        let out1 = p1.evaluate_pull_request(9).await.unwrap();
        assert!(out1.gate_open, "{label} expected open gate: {out1:#?}");
        let reqs1 = k1.code_requests.lock().unwrap();
        assert_eq!(reqs1.len(), 1, "{label}");
        assert_eq!(reqs1[0].stream, "nordwerk-eu", "{label}");
        assert_eq!(reqs1[0].task, "betrieb", "{label}");
        assert_eq!(
            reqs1[0].objects,
            vec![expected_literal.to_owned()],
            "{label} must emit exact literal key byte-for-byte"
        );
    }

    // 1c. Unexpected file under `adapters/<name>/` fails check before the Gate is ever called!
    let fx_unexp = W1Fixture::from_vocab("nordwerk");
    fx_unexp.write_both("installation.yaml", &inst_with_declared);
    fx_unexp.write_both("adapters/bestand-pg/adapter.yaml", &ad_active);
    fx_unexp.write_both("adapters/bestand-pg/binding.json", &bind_ok);
    fx_unexp.write_both("adapters/bestand-pg/keys.json", &keys_ok);
    fx_unexp.write_head("adapters/bestand-pg/extra.txt", "rogue\n");
    let k_unexp = RecordingKernel::default();
    let g_unexp = RecordingGit {
        status_context: StatusContext::parse("workspace").unwrap(),
        base_sha: GitSha::parse(&"e".repeat(40), "base").unwrap(),
        head_sha: GitSha::parse(&"f".repeat(40), "head").unwrap(),
        base_tree: snapshot_from_dir(&fx_unexp.base),
        head_tree: snapshot_from_dir(&fx_unexp.head),
        statuses: Arc::new(Mutex::new(Vec::new())),
    };
    let h_unexp = MockAdapterPruneHook {
        ready: true,
        seen_adapters: Arc::new(Mutex::new(Vec::new())),
    };
    let p_unexp = PrGatePipeline::with_hook_and_options(
        g_unexp,
        k_unexp.clone(),
        h_unexp,
        ValidationOptions::default(),
    );
    let out_unexp = p_unexp.evaluate_pull_request(10).await.unwrap();
    assert!(
        !out_unexp.gate_open,
        "unexpected file under adapters/ must fail closed"
    );
    assert_eq!(
        k_unexp.code_requests.lock().unwrap().len(),
        0,
        "unexpected file under adapters/ must never reach Gate"
    );

    // 2. Deleting a disabled adapter while simultaneously removing `installation.core.adapters`
    //    MUST still trigger `check_adapter_prune(["bestand-pg"])` and block fail-closed while
    //    `ClusterSPIFFEID` or pods remain!
    let fx_del = W1Fixture::from_vocab("nordwerk");
    fx_del.write_base("installation.yaml", &inst_with_declared);
    fx_del.write_base("adapters/bestand-pg/adapter.yaml", &ad_disabled);
    fx_del.write_head("installation.yaml", &base_inst); // removes `core.adapters` simultaneously!

    for (prune_ready, expect_open) in [(false, false), (true, true)] {
        let k = RecordingKernel::default();
        let g = RecordingGit {
            status_context: StatusContext::parse("workspace").unwrap(),
            base_sha: GitSha::parse(&"c".repeat(40), "base").unwrap(),
            head_sha: GitSha::parse(&"d".repeat(40), "head").unwrap(),
            base_tree: snapshot_from_dir(&fx_del.base),
            head_tree: snapshot_from_dir(&fx_del.head),
            statuses: Arc::new(Mutex::new(Vec::new())),
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let h = MockAdapterPruneHook {
            ready: prune_ready,
            seen_adapters: Arc::clone(&seen),
        };
        let p =
            PrGatePipeline::with_hook_and_options(g, k.clone(), h, ValidationOptions::default());
        let res = p.evaluate_pull_request(8).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), vec!["bestand-pg".to_owned()]);
        assert_eq!(res.adapter_prune_ready, prune_ready);
        assert_eq!(res.gate_open, expect_open);
        if !prune_ready {
            assert_eq!(
                k.code_requests.lock().unwrap().len(),
                0,
                "Gate must not be called when adapter prune is blocked"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Test 4: `DetachedPruneReporter::report_adapter_deletion` fails closed when SPIFFE/Pod remains
// ---------------------------------------------------------------------------

struct DummyDiscovery;
impl LifecycleStreamDiscovery for DummyDiscovery {
    async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(vec![])
    }
    async fn get_stream(
        &self,
        _name: &StreamName,
    ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(None)
    }
}

struct StubAdapterInspector {
    remaining: Vec<ObjectRef>,
}
impl DetachedPruneInspector for StubAdapterInspector {
    async fn inspect_stream(
        &self,
        _stream: &StreamName,
    ) -> Result<DetachedPruneInspection, LifecycleError> {
        Ok(DetachedPruneInspection::default())
    }
    async fn inspect_adapter(&self, adapter: &str) -> Result<AdapterPruneReport, LifecycleError> {
        Ok(AdapterPruneReport {
            adapter: adapter.to_owned(),
            ready_for_deletion: self.remaining.is_empty(),
            remaining_objects: self.remaining.clone(),
        })
    }
}

#[tokio::test]
async fn adapter_prune_reporter_blocks_on_spiffe_or_pod_and_admits_when_empty() {
    let blocked_spiffe = DetachedPruneReporter::new(
        DummyDiscovery,
        StubAdapterInspector {
            remaining: vec![ObjectRef::cluster(
                "ClusterSPIFFEID",
                "workspace-adapter-bestand-pg",
            )],
        },
    );
    let r1 = blocked_spiffe
        .report_adapter_deletion("bestand-pg")
        .await
        .unwrap();
    assert!(!r1.ready_for_deletion);

    let blocked_pod = DetachedPruneReporter::new(
        DummyDiscovery,
        StubAdapterInspector {
            remaining: vec![ObjectRef::namespaced(
                "Pod",
                "adapter-bestand-pg",
                "reference-pg-db-0",
            )],
        },
    );
    let r2 = blocked_pod
        .report_adapter_deletion("bestand-pg")
        .await
        .unwrap();
    assert!(!r2.ready_for_deletion);

    let clean =
        DetachedPruneReporter::new(DummyDiscovery, StubAdapterInspector { remaining: vec![] });
    let r3 = clean.report_adapter_deletion("bestand-pg").await.unwrap();
    assert!(r3.ready_for_deletion);
}

// ---------------------------------------------------------------------------
// Test 5: Two-level `ForgejoGitAdapter` fetching of `adapters/<name>/{adapter.yaml,binding.json,keys.json}`
// ---------------------------------------------------------------------------

struct StaticTestToken;
impl TokenProvider for StaticTestToken {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        Ok(Redacted::new("test-short-lived-token".to_owned()))
    }
}

#[tokio::test]
async fn forgejo_git_adapter_fetches_two_level_adapters_and_enforces_256kib_keys_limit() {
    let base_sha = "1".repeat(40);
    let head_sha = "2".repeat(40);
    let adapters_tree_sha = "3".repeat(40);
    let slot_tree_sha = "4".repeat(40);
    let blob_ad = "5".repeat(40);
    let blob_bind = "6".repeat(40);
    let blob_keys = "7".repeat(40);

    let ad_yaml = valid_nordwerk_adapter_yaml("bestand-pg", 8443, "active");
    let bind_json = valid_binding_json("bestand-pg", 0);
    let keys_json = valid_keys_json(VALID_ED25519_PUB);

    let mut routes: BTreeMap<String, String> = BTreeMap::new();
    routes.insert(
        format!("/api/v1/repos/nw/decl/git/trees/{base_sha}"),
        r#"{"tree":[],"truncated":false}"#.to_owned(),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/git/trees/{head_sha}"),
        format!(
            r#"{{"tree":[{{"path":"adapters","mode":"040000","type":"tree","sha":"{adapters_tree_sha}"}}],"truncated":false}}"#
        ),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/git/trees/{adapters_tree_sha}"),
        format!(
            r#"{{"tree":[{{"path":"bestand-pg","mode":"040000","type":"tree","sha":"{slot_tree_sha}"}},{{"path":"stray.txt","mode":"100644","type":"blob","size":4}}],"truncated":false}}"#
        ),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/git/trees/{slot_tree_sha}"),
        format!(
            r#"{{"tree":[{{"path":"adapter.yaml","mode":"100644","type":"blob","sha":"{blob_ad}","size":{}}},{{"path":"binding.json","mode":"100644","type":"blob","sha":"{blob_bind}","size":{}}},{{"path":"keys.json","mode":"100644","type":"blob","sha":"{blob_keys}","size":{}}},{{"path":"extra.yml","mode":"100644","type":"blob","size":3}}],"truncated":false}}"#,
            ad_yaml.len(),
            bind_json.len(),
            keys_json.len(),
        ),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/raw/adapters/bestand-pg/adapter.yaml?ref={head_sha}"),
        ad_yaml.clone(),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/raw/adapters/bestand-pg/binding.json?ref={head_sha}"),
        bind_json.clone(),
    );
    routes.insert(
        format!("/api/v1/repos/nw/decl/raw/adapters/bestand-pg/keys.json?ref={head_sha}"),
        keys_json.clone(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let served = Arc::new(AtomicUsize::new(0));
    let served_bg = Arc::clone(&served);
    let routes_bg = Arc::clone(&routes);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let routes_c = Arc::clone(&routes_bg);
            let served_c = Arc::clone(&served_bg);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                served_c.fetch_add(1, Ordering::Relaxed);
                let (status, body) = match routes_c.get(path) {
                    Some(b) => ("200 OK", b.as_str()),
                    None => ("404 Not Found", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let cfg = ForgejoConfig::new_with_options(
        &format!("http://{addr}/api/v1"),
        &format!("http://{addr}/nw/decl.git"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let adapter = ForgejoGitAdapter::new(cfg, StaticTestToken);
    let (_, head_tree) = adapter
        .fetch_pull_request_trees(
            &GitSha::parse(&base_sha, "base").unwrap(),
            &GitSha::parse(&head_sha, "head").unwrap(),
        )
        .await
        .unwrap();
    srv.abort();

    assert_eq!(head_tree.adapters_entries.len(), 2);
    let slot = head_tree
        .adapters_entries
        .iter()
        .find(|e| e.entry.name == "bestand-pg")
        .unwrap();
    assert_eq!(slot.entry.kind, TreeEntryKind::Directory);
    assert_eq!(slot.children.len(), 4);
    assert!(
        slot.children
            .iter()
            .any(|c| c.name == "adapter.yaml"
                && c.content == TreeEntryContent::Utf8(ad_yaml.clone()))
    );
    assert!(slot.children.iter().any(
        |c| c.name == "binding.json" && c.content == TreeEntryContent::Utf8(bind_json.clone())
    ));
    assert!(
        slot.children.iter().any(
            |c| c.name == "keys.json" && c.content == TreeEntryContent::Utf8(keys_json.clone())
        )
    );
    assert!(
        slot.children
            .iter()
            .any(|c| c.name == "extra.yml" && c.content == TreeEntryContent::None)
    );
    assert!(
        head_tree
            .adapters_entries
            .iter()
            .any(|e| e.entry.name == "stray.txt" && e.entry.kind == TreeEntryKind::File)
    );
}

// ---------------------------------------------------------------------------
// Test 5: NW-1 (#149) schema-pg, schema-pg-rds, gateway, extraCallers & refusal matrix
// ---------------------------------------------------------------------------

fn valid_nordwerk_schema_pg_yaml(name: &str, port: u16, lifecycle: &str) -> String {
    format!(
        "schema: workspaces/v1\n\
         adapter:\n\
         \x20 name: {name}\n\
         \x20 kind: schema-pg\n\
         \x20 lifecycle: {lifecycle}\n\
         \x20 image: \"registry.nordwerk.example.org/mirror/nexus/schema-pg-adapter:1.0.0@sha256:5555555555555555555555555555555555555555555555555555555555555555\"\n\
         \x20 port: {port}\n\
         \x20 replicas: 2\n\
         \x20 resources:\n\
         \x20   requests:\n\
         \x20     cpu: 50m\n\
         \x20     memory: 64Mi\n\
         \x20     ephemeralStorage: 64Mi\n\
         \x20   limits:\n\
         \x20     cpu: 250m\n\
         \x20     memory: 256Mi\n\
         \x20     ephemeralStorage: 256Mi\n\
         \x20 extraCallers:\n\
         \x20   - namespace: ops-bridge\n\
         \x20     podSelector:\n\
         \x20       app.kubernetes.io/name: ops-bridge\n\
         \x20     spiffeId: spiffe://trust.nordwerk.example.org/core/ops-bridge\n\
         \x20 databaseImage: \"registry.nordwerk.example.org/mirror/library/postgres:18.0-alpine@sha256:6666666666666666666666666666666666666666666666666666666666666666\"\n\
         \x20 databaseTarget:\n\
         \x20   service: adapter-{name}/postgres\n\
         \x20   port: 5432\n\
         \x20 databaseStorage:\n\
         \x20   size: 20Gi\n\
         \x20 databaseSecret:\n\
         \x20   name: {name}-api-db\n\
         \x20   key: url\n\
         \x20 databaseTlsSecret:\n\
         \x20   name: {name}-tls\n\
         \x20 databaseCaConfigMap:\n\
         \x20   name: {name}-ca\n\
         \x20   key: ca.pem\n\
         \x20 schemaBundleConfigMap:\n\
         \x20   name: {name}-schema-bundle\n\
         \x20   key: schema-bundle.json\n\
         \x20 catalogBundleConfigMap:\n\
         \x20   name: {name}-catalog-bundle\n\
         \x20   key: catalog.json\n\
         \x20 sealSecret:\n\
         \x20   name: {name}-seal-key\n\
         \x20   key: key\n\
         \x20 assertionKeysSecret:\n\
         \x20   name: {name}-assertion-keys\n\
         \x20   key: keys.json\n\
         \x20 migrationSecret:\n\
         \x20   name: {name}-owner-db\n\
         \x20   key: url\n\
         \x20   passwordKey: password\n\
         \x20 catalogSecret:\n\
         \x20   name: {name}-catalog-writer-db\n\
         \x20   key: url\n\
         \x20 hooks:\n\
         \x20   enabled: true\n\
         \x20   migrationDeadlineSeconds: 240\n\
         \x20   catalogSyncDeadlineSeconds: 240\n"
    )
}

fn valid_suedlicht_schema_pg_rds_yaml(name: &str, port: u16, lifecycle: &str) -> String {
    format!(
        "schema: workspaces/v1\n\
         adapter:\n\
         \x20 name: {name}\n\
         \x20 kind: schema-pg-rds\n\
         \x20 lifecycle: {lifecycle}\n\
         \x20 image: \"mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:7777777777777777777777777777777777777777777777777777777777777777\"\n\
         \x20 port: {port}\n\
         \x20 replicas: 2\n\
         \x20 resources:\n\
         \x20   requests:\n\
         \x20     cpu: 50m\n\
         \x20     memory: 64Mi\n\
         \x20     ephemeralStorage: 64Mi\n\
         \x20   limits:\n\
         \x20     cpu: 250m\n\
         \x20     memory: 256Mi\n\
         \x20     ephemeralStorage: 256Mi\n\
         \x20 rdsTarget:\n\
         \x20   host: db.rds.suedlicht.example.net\n\
         \x20   port: 5432\n\
         \x20   cidrs:\n\
         \x20     - 10.77.0.0/16\n\
         \x20 databaseSecret:\n\
         \x20   name: enterprise-api-db\n\
         \x20   key: url\n\
         \x20 databaseCaConfigMap:\n\
         \x20   name: enterprise-rds-ca\n\
         \x20   key: ca.pem\n\
         \x20 schemaBundleConfigMap:\n\
         \x20   name: {name}-schema-bundle\n\
         \x20   key: schema-bundle.json\n\
         \x20 sealSecret:\n\
         \x20   name: enterprise-seal-key\n\
         \x20   key: key\n\
         \x20 assertionKeysSecret:\n\
         \x20   name: {name}-assertion-keys\n\
         \x20   key: keys.json\n"
    )
}

fn valid_nordwerk_gateway_yaml(name: &str, port: u16, lifecycle: &str) -> String {
    format!(
        "schema: workspaces/v1\n\
         adapter:\n\
         \x20 name: {name}\n\
         \x20 kind: gateway\n\
         \x20 lifecycle: {lifecycle}\n\
         \x20 image: \"registry.nordwerk.example.org/mirror/nexus/idp-adapter:1.0.0@sha256:8888888888888888888888888888888888888888888888888888888888888888\"\n\
         \x20 port: {port}\n\
         \x20 replicas: 2\n\
         \x20 resources:\n\
         \x20   requests:\n\
         \x20     cpu: 50m\n\
         \x20     memory: 64Mi\n\
         \x20     ephemeralStorage: 128Mi\n\
         \x20   limits:\n\
         \x20     cpu: 250m\n\
         \x20     memory: 256Mi\n\
         \x20     ephemeralStorage: 256Mi\n\
         \x20 env:\n\
         \x20   TARGET_REALM: nordwerk\n"
    )
}

#[test]
fn nw1_schema_pg_rds_and_gateway_admit_and_refuse_matrix_with_webhook_parity() {
    let nw_base = fs::read_to_string(fixtures_dir().join("nordwerk/installation.yaml")).unwrap();
    let sl_base = fs::read_to_string(fixtures_dir().join("suedlicht/installation.yaml")).unwrap();
    let keys_ok = valid_keys_json(VALID_ED25519_PUB);
    let cgw_block = "      credentialGateway:\n\
                     \x20       service: cred-gw/adapter-cred-gw\n\
                     \x20       port: 9443\n\
                     \x20       podSelector:\n\
                     \x20         app.kubernetes.io/name: adapter-cred-gw\n\
                     \x20       gatewayName: adapter-cred-gw\n\
                     \x20       spiffeId: spiffe://trust.nordwerk.example.org/core/cred-gw\n";

    let nw_empty_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block("      declared: []\n", ""),
    );
    let nw_empty_cgw_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block("      declared: []\n", cgw_block),
    );
    let sl_empty_inst = inject_core_adapters(
        &sl_base,
        &suedlicht_core_adapters_block("      declared: []\n"),
    );

    // 1. Positive: `kind: schema-pg` at level 1 with `extraCallers` + `declared[].kind`.
    let fx_spg = W1Fixture::from_vocab("nordwerk");
    let spg_decl = "      declared:\n        - name: records-pg\n          port: 8444\n          kind: schema-pg\n";
    let spg_inst = inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(spg_decl, ""));
    fx_spg.write_base("installation.yaml", &nw_empty_inst);
    fx_spg.write_head("installation.yaml", &spg_inst);
    fx_spg.write_head(
        "enterprise/ent.yaml",
        &enterprise_yaml_for("versand", Some(("records-pg", 8444))),
    );
    fx_spg.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &kernel_generated_yaml_for("trust.nordwerk.example.org", Some(("records-pg", 8444, 1))),
    );
    fx_spg.write_head(
        "adapters/records-pg/adapter.yaml",
        &valid_nordwerk_schema_pg_yaml("records-pg", 8444, "active"),
    );
    fx_spg.write_head(
        "adapters/records-pg/binding.json",
        &valid_binding_json("records-pg", 1),
    );
    fx_spg.write_head("adapters/records-pg/keys.json", &keys_ok);
    let r_spg = fx_spg.run_with_webhook_parity();
    assert!(
        r_spg.is_ok(),
        "kind: schema-pg failed: {:?}",
        r_spg.findings
    );

    // 2. Positive: `kind: schema-pg-rds` at level 2 across disjoint `suedlicht` vocabulary.
    let fx_rds = W1Fixture::from_vocab("suedlicht");
    let rds_decl = "      declared:\n        - name: records-rds\n          port: 9444\n          kind: schema-pg-rds\n";
    let rds_inst = inject_core_adapters(&sl_base, &suedlicht_core_adapters_block(rds_decl));
    fx_rds.write_base("installation.yaml", &sl_empty_inst);
    fx_rds.write_head("installation.yaml", &rds_inst);
    fx_rds.write_head(
        "enterprise/ent.yaml",
        &enterprise_yaml_for("harbor-ops", Some(("records-rds", 9444))),
    );
    fx_rds.write_head(
        KERNEL_GENERATED_REPO_PATH,
        &kernel_generated_yaml_for(
            "spiffe.suedlicht.example.net",
            Some(("records-rds", 9444, 2)),
        ),
    );
    fx_rds.write_head(
        "adapters/records-rds/adapter.yaml",
        &valid_suedlicht_schema_pg_rds_yaml("records-rds", 9444, "active"),
    );
    fx_rds.write_head(
        "adapters/records-rds/binding.json",
        &valid_binding_json("records-rds", 2),
    );
    fx_rds.write_head("adapters/records-rds/keys.json", &keys_ok);
    let r_rds = fx_rds.run_with_webhook_parity();
    assert!(
        r_rds.is_ok(),
        "kind: schema-pg-rds failed: {:?}",
        r_rds.findings
    );

    // 3. Positive: `kind: gateway` at level 0 and level 3 with `credentialGateway`.
    for gw_level in [0u8, 3u8] {
        let fx_gw = W1Fixture::from_vocab("nordwerk");
        let gw_decl = "      declared:\n        - name: idp-gw\n          port: 8446\n          kind: gateway\n";
        let gw_inst =
            inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(gw_decl, cgw_block));
        fx_gw.write_base("installation.yaml", &nw_empty_cgw_inst);
        fx_gw.write_head("installation.yaml", &gw_inst);
        fx_gw.write_head(
            "enterprise/ent.yaml",
            &enterprise_yaml_for("versand", Some(("idp-gw", 8446))),
        );
        fx_gw.write_head(
            KERNEL_GENERATED_REPO_PATH,
            &kernel_generated_yaml_for(
                "trust.nordwerk.example.org",
                Some(("idp-gw", 8446, gw_level)),
            ),
        );
        fx_gw.write_head(
            "adapters/idp-gw/adapter.yaml",
            &valid_nordwerk_gateway_yaml("idp-gw", 8446, "active"),
        );
        fx_gw.write_head(
            "adapters/idp-gw/binding.json",
            &valid_binding_json("idp-gw", gw_level),
        );
        fx_gw.write_head("adapters/idp-gw/keys.json", &keys_ok);
        let r_gw = fx_gw.run_with_webhook_parity();
        assert!(
            r_gw.is_ok(),
            "kind: gateway (level {gw_level}) failed: {:?}",
            r_gw.findings
        );
    }

    // 4. Negative matrix: PVC > 50Gi, wildcard RDS CIDRs, non-5432 RDS port, privileged DB secret on
    //    binding-adapter, declared[].kind mismatch, missing credentialGateway, secret env on gateway,
    //    and forbidden extraCallers namespaces/SPIFFE IDs.
    let spg_yaml = valid_nordwerk_schema_pg_yaml("records-pg", 8444, "disabled");
    for (needle, repl, code) in [
        ("size: 20Gi", "size: 51Gi", "adapter-storage-exceeds-limit"),
        (
            "name: records-pg-api-db\n    key: url",
            "name: records-pg-api-db\n    key: url\n    passwordKey: pw",
            "schema-unknown-field",
        ),
        (
            "name: records-pg-owner-db\n    key: url\n    passwordKey: password",
            "name: records-pg-owner-db\n    key: url",
            "schema-missing-field",
        ),
        (
            "name: records-pg-api-db",
            "name: enterprise-owner-db",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "name: records-pg-api-db",
            "name: records-pg-db",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "name: records-pg-tls",
            "name: pg-cert",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "name: records-pg-seal-key",
            "name: records-pg-owner-db",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "name: records-pg-owner-db",
            "name: db-mig",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "name: records-pg-catalog-writer-db",
            "name: records-pg-cat",
            "adapter-privileged-secret-forbidden",
        ),
        (
            "namespace: ops-bridge",
            "namespace: stream-versand",
            "adapter-extra-caller-forbidden-namespace",
        ),
        (
            "namespace: ops-bridge",
            "namespace: ws-ctrl",
            "adapter-extra-caller-forbidden-namespace",
        ),
        (
            "spiffe://trust.nordwerk.example.org/core/ops-bridge",
            "spiffe://trust.nordwerk.example.org/stream/versand",
            "adapter-extra-caller-reserved-spiffe-id",
        ),
        (
            "spiffe://trust.nordwerk.example.org/core/ops-bridge",
            "spiffe://foreign.example.net/core/ops-bridge",
            "adapter-extra-caller-foreign-spiffe-id",
        ),
        (
            "migrationDeadlineSeconds: 240",
            "migrationDeadlineSeconds: 350",
            "adapter-hooks-deadline-exceeded",
        ),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_base("installation.yaml", &nw_empty_inst);
        fx.write_head("installation.yaml", &spg_inst);
        fx.write_head(
            "adapters/records-pg/adapter.yaml",
            &spg_yaml.replace(needle, repl),
        );
        assert_has_code(&fx.run_with_webhook_parity(), code);
    }

    let rds_yaml = valid_suedlicht_schema_pg_rds_yaml("records-rds", 9444, "disabled");
    for (needle, repl, code) in [
        (
            "- 10.77.0.0/16",
            "- 0.0.0.0/0",
            "adapter-egress-wildcard-cidr",
        ),
        ("- 10.77.0.0/16", "- ::/0", "adapter-egress-wildcard-cidr"),
        (
            "- 10.77.0.0/16",
            "- 0.0.0.0/1",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- 128.0.0.0/1",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- 8.8.8.8/32",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- 2001:db8::/32",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- 10.42.5.1/16",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- 172.16.0.1/12",
            "adapter-egress-wildcard-cidr",
        ),
        (
            "- 10.77.0.0/16",
            "- fd12::1/64",
            "adapter-egress-wildcard-cidr",
        ),
        ("port: 5432", "port: 5433", "schema-invalid-const"),
        (
            "host: db.rds.suedlicht.example.net",
            "host: 10.77.1.10",
            "schema-invalid-format",
        ),
        (
            "host: db.rds.suedlicht.example.net",
            "host: '*.rds.suedlicht.example.net'",
            "schema-invalid-format",
        ),
        (
            "name: enterprise-api-db\n    key: url",
            "name: enterprise-api-db\n    key: url\n    passwordKey: pw",
            "schema-unknown-field",
        ),
        (
            "name: records-rds-assertion-keys\n    key: keys.json\n",
            "name: records-rds-assertion-keys\n    key: keys.json\n  hooks:\n    enabled: true\n",
            "schema-missing-field",
        ),
        (
            "name: records-rds-assertion-keys\n    key: keys.json\n",
            "name: records-rds-assertion-keys\n    key: keys.json\n  migrationSecret:\n    name: records-owner-db\n    key: url\n    passwordKey: pw\n",
            "schema-unknown-field",
        ),
    ] {
        let fx = W1Fixture::from_vocab("suedlicht");
        fx.write_base("installation.yaml", &sl_empty_inst);
        fx.write_head("installation.yaml", &rds_inst);
        fx.write_head(
            "adapters/records-rds/adapter.yaml",
            &rds_yaml.replace(needle, repl),
        );
        assert_has_code(&fx.run_with_webhook_parity(), code);
    }

    // In-place `adapter.kind` change (base vs head) MUST be refused fail-closed (`SF2`).
    let fx_kc = W1Fixture::from_vocab("nordwerk");
    let kc_base_decl = "      declared:\n        - name: records-pg\n          port: 8444\n          kind: schema-pg\n";
    let kc_head_decl = "      declared:\n        - name: records-pg\n          port: 8444\n          kind: gateway\n";
    let kc_base_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block(kc_base_decl, cgw_block),
    );
    let kc_head_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block(kc_head_decl, cgw_block),
    );
    fx_kc.write_base("installation.yaml", &kc_base_inst);
    fx_kc.write_base("adapters/records-pg/adapter.yaml", &spg_yaml);
    fx_kc.write_head("installation.yaml", &kc_head_inst);
    fx_kc.write_head(
        "adapters/records-pg/adapter.yaml",
        &valid_nordwerk_gateway_yaml("records-pg", 8444, "disabled"),
    );
    assert_has_code(
        &fx_kc.run_with_webhook_parity(),
        "adapter-kind-change-forbidden",
    );

    // SF3: In-place `adapter.databaseStorage.{size,storageClassName}` change on `schema-pg` MUST be refused.
    for (needle, repl) in [
        ("size: 20Gi", "size: 30Gi"),
        ("size: 20Gi", "size: 20Gi\n    storageClassName: gp3-retain"),
    ] {
        let fx_st = W1Fixture::from_vocab("nordwerk");
        fx_st.write_base("installation.yaml", &spg_inst);
        fx_st.write_base("adapters/records-pg/adapter.yaml", &spg_yaml);
        fx_st.write_head("installation.yaml", &spg_inst);
        fx_st.write_head(
            "adapters/records-pg/adapter.yaml",
            &spg_yaml.replace(needle, repl),
        );
        assert_has_code(
            &fx_st.run_with_webhook_parity(),
            "adapter-storage-change-forbidden",
        );
    }

    // M2 + M7: `schema-pg` with `hooks.rolesPrebootstrapped: true` validates cleanly and supports
    // full `active -> disabled -> removal` lifecycle sequence with webhook parity.
    let spg_active_pre = valid_nordwerk_schema_pg_yaml("records-pg", 8444, "active").replace(
        "catalogSyncDeadlineSeconds: 240\n",
        "catalogSyncDeadlineSeconds: 240\n    rolesPrebootstrapped: true\n",
    );
    let spg_disabled_pre = valid_nordwerk_schema_pg_yaml("records-pg", 8444, "disabled").replace(
        "catalogSyncDeadlineSeconds: 240\n",
        "catalogSyncDeadlineSeconds: 240\n    rolesPrebootstrapped: true\n",
    );
    let fx_dis = W1Fixture::from_vocab("nordwerk");
    fx_dis.write_base("installation.yaml", &spg_inst);
    fx_dis.write_base("adapters/records-pg/adapter.yaml", &spg_active_pre);
    fx_dis.write_base(
        "adapters/records-pg/binding.json",
        &valid_binding_json("records-pg", 1),
    );
    fx_dis.write_base("adapters/records-pg/keys.json", &keys_ok);
    fx_dis.write_head("installation.yaml", &spg_inst);
    fx_dis.write_head("adapters/records-pg/adapter.yaml", &spg_disabled_pre);
    assert!(
        fx_dis.run_with_webhook_parity().is_ok(),
        "schema-pg active -> disabled transition must pass"
    );
    let fx_rem = W1Fixture::from_vocab("nordwerk");
    fx_rem.write_base("installation.yaml", &spg_inst);
    fx_rem.write_base("adapters/records-pg/adapter.yaml", &spg_disabled_pre);
    fx_rem.write_head("installation.yaml", &nw_empty_inst);
    assert!(
        fx_rem.run_with_webhook_parity().is_ok(),
        "schema-pg disabled -> removal transition must pass"
    );

    // `declared[].kind` mismatch refused fail-closed.
    let fx_km = W1Fixture::from_vocab("suedlicht");
    let bad_kind_decl = "      declared:\n        - name: records-rds\n          port: 9444\n          kind: schema-pg\n";
    fx_km.write_base("installation.yaml", &sl_empty_inst);
    fx_km.write_head(
        "installation.yaml",
        &inject_core_adapters(&sl_base, &suedlicht_core_adapters_block(bad_kind_decl)),
    );
    fx_km.write_head("adapters/records-rds/adapter.yaml", &rds_yaml);
    assert_has_code(
        &fx_km.run_with_webhook_parity(),
        "adapter-declared-kind-mismatch",
    );

    // `kind: gateway` without `credentialGateway` refused fail-closed.
    let fx_nocgw = W1Fixture::from_vocab("nordwerk");
    let gw_decl =
        "      declared:\n        - name: idp-gw\n          port: 8446\n          kind: gateway\n";
    fx_nocgw.write_base("installation.yaml", &nw_empty_inst);
    fx_nocgw.write_head(
        "installation.yaml",
        &inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(gw_decl, "")),
    );
    fx_nocgw.write_head(
        "adapters/idp-gw/adapter.yaml",
        &valid_nordwerk_gateway_yaml("idp-gw", 8446, "disabled"),
    );
    assert_has_code(
        &fx_nocgw.run_with_webhook_parity(),
        "gateway-adapter-missing-credential-gateway",
    );

    // `kind: gateway` forbidden `env` names refused fail-closed.
    let gw_inst_ok =
        inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(gw_decl, cgw_block));
    for bad_env in [
        "API_SECRET: nope",
        "ADAPTER_LISTEN: nope",
        "PGPASSWORD: nope",
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_base("installation.yaml", &nw_empty_cgw_inst);
        fx.write_head("installation.yaml", &gw_inst_ok);
        fx.write_head(
            "adapters/idp-gw/adapter.yaml",
            &valid_nordwerk_gateway_yaml("idp-gw", 8446, "disabled")
                .replace("TARGET_REALM: nordwerk", bad_env),
        );
        assert_has_code(
            &fx.run_with_webhook_parity(),
            "adapter-gateway-env-forbidden",
        );
    }
}

#[test]
fn binding_json_act_batch_max_parity_and_bounds() {
    let nw_base = std::fs::read_to_string(repo_root().join("fixtures/nordwerk/installation.yaml"))
        .expect("read nordwerk installation.yaml");
    let nw_empty_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block("      declared: []\n", ""),
    );
    let spg_decl = "      declared:\n        - name: records-pg\n          port: 8444\n          kind: schema-pg\n";
    let spg_inst = inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(spg_decl, ""));
    let spg_yaml = valid_nordwerk_schema_pg_yaml("records-pg", 8444, "active");
    let keys_ok = valid_keys_json(VALID_ED25519_PUB);

    let binding_with_batch_max = |batch_max_fragment: &str| {
        format!(
            r#"{{"name":"records-pg-binding","system":"records-pg-sys","level":1,"backends":[{{"level":1,"adapter":"records-pg"}}],"types":[{{"type":"ex:Contract","class":0,"read":true,"acts":[{{"action":"batch-update","idempotency":"natural-key",{batch_max_fragment}"input":{{"type":"object","properties":{{"items":{{"type":"array"}}}}}}}}]}}],"failure":{{"timeout":5000,"retry":{{"max":0}}}},"contract":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}"#
        )
    };

    // Positive boundaries: omitted, minimum (1), and maximum (200) matching nexus_v2 N18d.
    for (label, frag) in [
        ("omitted", ""),
        ("min-1", r#""batchMax":1,"#),
        ("max-200", r#""batchMax":200,"#),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_base("installation.yaml", &nw_empty_inst);
        fx.write_head("installation.yaml", &spg_inst);
        fx.write_head("adapters/records-pg/adapter.yaml", &spg_yaml);
        fx.write_head(
            "adapters/records-pg/binding.json",
            &binding_with_batch_max(frag),
        );
        fx.write_head("adapters/records-pg/keys.json", &keys_ok);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Ok,
            "valid batchMax case `{label}` must pass: {:?}",
            res.findings
        );
    }

    // Fail-closed negative boundaries: 0, 201, -1, 1.5, string, bool, null.
    for (label, frag, expected_code) in [
        ("zero", r#""batchMax":0,"#, "adapter-binding-invalid-act"),
        (
            "over-max-201",
            r#""batchMax":201,"#,
            "adapter-binding-invalid-act",
        ),
        (
            "negative",
            r#""batchMax":-1,"#,
            "adapter-binding-invalid-act",
        ),
        (
            "float",
            r#""batchMax":1.5,"#,
            "adapter-binding-invalid-json",
        ),
        (
            "string",
            r#""batchMax":"200","#,
            "adapter-binding-invalid-act",
        ),
        ("bool", r#""batchMax":true,"#, "adapter-binding-invalid-act"),
        ("null", r#""batchMax":null,"#, "adapter-binding-invalid-act"),
    ] {
        let fx = W1Fixture::from_vocab("nordwerk");
        fx.write_base("installation.yaml", &nw_empty_inst);
        fx.write_head("installation.yaml", &spg_inst);
        fx.write_head("adapters/records-pg/adapter.yaml", &spg_yaml);
        fx.write_head(
            "adapters/records-pg/binding.json",
            &binding_with_batch_max(frag),
        );
        fx.write_head("adapters/records-pg/keys.json", &keys_ok);
        let res = fx.run_with_webhook_parity();
        assert_eq!(
            res.status,
            CheckStatus::Failed,
            "invalid batchMax case `{label}` expected {expected_code}, but check passed!"
        );
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "invalid batchMax case `{label}` expected {expected_code}, got {:?}",
            res.findings
        );
    }
}

#[test]
fn catalog_bundle_config_map_omitted_key_accepted_and_invalid_key_rejected() {
    let nw_base = std::fs::read_to_string(repo_root().join("fixtures/nordwerk/installation.yaml"))
        .expect("read nordwerk installation.yaml");
    let nw_empty_inst = inject_core_adapters(
        &nw_base,
        &nordwerk_core_adapters_block("      declared: []\n", ""),
    );
    let spg_decl = "      declared:\n        - name: records-pg\n          port: 8444\n          kind: schema-pg\n";
    let spg_inst = inject_core_adapters(&nw_base, &nordwerk_core_adapters_block(spg_decl, ""));
    let spg_yaml_with_key = valid_nordwerk_schema_pg_yaml("records-pg", 8444, "active");
    let spg_yaml_dir_mount = spg_yaml_with_key.replace("    key: catalog.json\n", "");
    let binding_ok = valid_binding_json("records-pg", 1);
    let keys_ok = valid_keys_json(VALID_ED25519_PUB);

    // Omitting `catalogBundleConfigMap.key` (directory-mounted `sync-bundles`) passes `check` + webhook!
    let fx_ok = W1Fixture::from_vocab("nordwerk");
    fx_ok.write_base("installation.yaml", &nw_empty_inst);
    fx_ok.write_head("installation.yaml", &spg_inst);
    fx_ok.write_head("adapters/records-pg/adapter.yaml", &spg_yaml_dir_mount);
    fx_ok.write_head("adapters/records-pg/binding.json", &binding_ok);
    fx_ok.write_head("adapters/records-pg/keys.json", &keys_ok);
    let res_ok = fx_ok.run_with_webhook_parity();
    assert_eq!(
        res_ok.status,
        CheckStatus::Ok,
        "omitting catalogBundleConfigMap.key must pass check: {:?}",
        res_ok.findings
    );

    // Invalid `key` (path traversal or explicit null) still fails closed.
    for (label, replacement) in [
        ("traversal", "    key: \"../evil.json\"\n"),
        ("null", "    key: null\n"),
    ] {
        let bad_yaml = spg_yaml_with_key.replace("    key: catalog.json\n", replacement);
        let fx_bad = W1Fixture::from_vocab("nordwerk");
        fx_bad.write_base("installation.yaml", &nw_empty_inst);
        fx_bad.write_head("installation.yaml", &spg_inst);
        fx_bad.write_head("adapters/records-pg/adapter.yaml", &bad_yaml);
        fx_bad.write_head("adapters/records-pg/binding.json", &binding_ok);
        fx_bad.write_head("adapters/records-pg/keys.json", &keys_ok);
        let res_bad = fx_bad.run_with_webhook_parity();
        assert_eq!(
            res_bad.status,
            CheckStatus::Failed,
            "invalid catalogBundleConfigMap.key `{label}` must fail closed"
        );
    }
}
