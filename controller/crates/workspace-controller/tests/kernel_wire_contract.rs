//! Feature: WS8a, WS8b, WS8c
//!
//! Offline contract tests pinning `nexus_v2` `openapi.json` (`fixtures/kernel-contract/kernel-pin.json`),
//! live captured `POST /v1/gate` Ed25519 vectors (`fixtures/kernel-contract/gate-live-vectors.json`),
//! unified SPIFFE X.509 mTLS transport across `WS8a`, `WS8b`, and `WS8c`, exclusive auth XOR
//! validation, plus an `#[ignore]` live binary end-to-end test against compiled `nexus_v2`
//! `kernel-node` + `key-stand-in`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration contract test helpers, fixtures, and assertions"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use common::{EphemeralSpiffePki, TempDirGuard, base64url_encode, read_tls_http1_request};
use rustls::ServerConfig;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_controller::gate::{
    AsyncTlsServerStream, AuthorityChangeBody, AuthorityGateRequest, AuthorityGenesisAttestation,
    AuthorityGenesisSignature, CellKeyList, CodeChangeBody, CodeGateRequest, CodeGateResponse,
    GATE_KIND_AUTHORITY, GateRuleResult, HttpKernelGateClient, KernelGateClient, KernelGateError,
    ReloadingSpiffeClientConfig, SpiffeMtlsConfig, parse_genesis_attestation_from_pr_body,
    sha256_prefixed_hex, verify_exact_spiffe_uri_san,
};
use workspace_controller::kernel_transport::{
    HttpKernelTransport, KernelErrorEnvelope, KernelTransport, KernelTransportConfig,
    KernelTransportError, KernelWireRequest, canonical_json_bytes, classify_kernel_refusal,
    encode_lowercase_hex, parse_kernel_error_envelope,
};
use workspace_controller::metering::{
    HttpKernelMeteringClient, KernelMeteringClient, MeteringError, UsageAppendOutcome,
    UsageAppendReceipt, UsageAppendRequest, UsageEntry, UtcHourBucket,
};
use workspace_controller::quiesce::{
    HttpKernelQuiesceClient, KernelQuiesceClient, OpenHoldRef, OpenTimerRef, QuiesceAck,
    QuiesceError, StreamIdentityRequest, StreamOpenStatus, StreamQuiesceRequest,
};
use workspace_model::domain::StreamName;
use workspace_model::error::ErrorClass;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn kernel_contract_dir() -> PathBuf {
    repo_root().join("fixtures").join("kernel-contract")
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: Pinned `nexus_v2` `4e0317d5` (chart `0.2.12`) `openapi.json` + controller calls
// ---------------------------------------------------------------------------

#[test]
fn kernel_pin_and_gate_openapi_subset_match_serialized_dtos() {
    let pin_raw = fs::read_to_string(kernel_contract_dir().join("kernel-pin.json")).unwrap();
    let pin: Value = serde_json::from_str(&pin_raw).unwrap();
    assert_eq!(
        pin["commit"].as_str(),
        Some("4e0317d54b25ed3db56f7dfbdfe918d3bb7e5358")
    );
    assert_eq!(pin["short_commit"].as_str(), Some("4e0317d5"));
    assert_eq!(pin["pr"].as_u64(), Some(286));
    assert_eq!(pin["chart"]["version"].as_str(), Some("0.2.12"));
    assert_eq!(pin["openapi"]["routes_count"].as_u64(), Some(48));
    assert_eq!(
        pin["openapi"]["sha256"].as_str(),
        Some("17f3b1b3e853725d8dbf37036a1e924221af6f586d4a07054012e60e9b0e5fdb")
    );
    let values_schema_bytes =
        fs::read(kernel_contract_dir().join("kernel-values.schema.json")).unwrap();
    let computed_schema_sha =
        encode_lowercase_hex(digest::digest(&digest::SHA256, &values_schema_bytes).as_ref());
    assert_eq!(
        pin["chart"]["values_schema_sha256"].as_str(),
        Some(computed_schema_sha.as_str()),
        "kernel-pin.json chart.values_schema_sha256 must match fixtures/kernel-contract/kernel-values.schema.json"
    );
    for bin_key in [
        "kernel_node_sha256",
        "kernel_worker_sha256",
        "key_stand_in_sha256",
        "decl_sha256",
    ] {
        // Image-only handovers pin bare binary SHA-256 digests as `null` (fail-closed in live
        // binary runners); when present they must be 64 lowercase hex chars.
        if let Some(hex) = pin["binaries"][bin_key].as_str() {
            assert_eq!(hex.len(), 64, "{bin_key} must be 64 lowercase hex chars");
            assert!(
                hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{bin_key} must be lowercase hex"
            );
        } else {
            assert!(
                pin["binaries"][bin_key].is_null(),
                "{bin_key} must be 64 lowercase hex chars or null"
            );
        }
    }
    let img_digest = pin["binaries"]["image_manifest_digest"]
        .as_str()
        .expect("OCI image manifest digest must be pinned in kernel-pin.json");
    let assert_sha256_ref = |label: &str, digest_str: &str| {
        let hex = digest_str
            .strip_prefix("sha256:")
            .unwrap_or_else(|| panic!("{label} must start with sha256:"));
        assert_eq!(hex.len(), 64, "{label} must have 64 lowercase hex chars");
        assert!(
            hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{label} must be lowercase hex"
        );
    };
    assert_sha256_ref("image_manifest_digest", img_digest);
    assert_eq!(
        img_digest,
        "sha256:04773737f7f70aa6cbd54da178e6d78bace98c937ec6991e77b6ab28094989cb"
    );
    for (plat, expected_digest) in [
        (
            "linux/amd64",
            "sha256:2ed47a22246aabcb5cd8ac3458328163126f424de629476dd562d893f98d8046",
        ),
        (
            "linux/arm64",
            "sha256:51061504c0bbab5f72d5ce536da3dd48027820651c226bcdb075c60b322d6a0f",
        ),
    ] {
        let plat_digest = pin["binaries"]["image_platform_digests"][plat]
            .as_str()
            .unwrap_or_else(|| panic!("missing image_platform_digests[{plat}] in kernel-pin.json"));
        assert_sha256_ref(plat, plat_digest);
        assert_eq!(plat_digest, expected_digest);
    }
    assert_eq!(
        pin["decided_layer_wires"]["n55d_read_rights"]["refusal"].as_str(),
        Some("read-denied")
    );
    assert_eq!(
        pin["decided_layer_wires"]["n55d_read_rights"]["status_code"].as_u64(),
        Some(403)
    );
    assert_eq!(
        pin["decided_layer_wires"]["n55d_read_rights"]["controller_read_rows"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "controller must hold zero read rows under N55d"
    );
    assert!(pin["decided_layer_wires"]["k3_usage_append"]["stream_tasks_endpoint"].is_null());
    assert_eq!(
        pin["decided_layer_wires"]["k3_usage_append"]["idempotency_key_format"].as_str(),
        Some("host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z")
    );
    assert_eq!(
        pin["decided_layer_wires"]["n13h_n13i_authority_gate"]["controller_built_in_rights_count"]
            .as_u64(),
        Some(7)
    );
    assert_eq!(
        pin["decided_layer_wires"]["n21a_views"]["chart_secret"].as_str(),
        Some("secrets.viewsKey")
    );

    let subset_path = kernel_contract_dir().join("gate-openapi-subset.json");
    let oa_bytes = fs::read(&subset_path).unwrap();
    let computed_subset_sha =
        encode_lowercase_hex(digest::digest(&digest::SHA256, &oa_bytes).as_ref());
    assert_eq!(
        pin["openapi"]["subset_sha256"].as_str(),
        Some(computed_subset_sha.as_str()),
        "kernel-pin.json openapi.subset_sha256 must match actual SHA-256 of gate-openapi-subset.json"
    );
    let oa: Value = serde_json::from_slice(&oa_bytes).unwrap();
    assert_eq!(oa["openapi"].as_str(), Some("3.1.0"));
    for (path, method, op_id) in [
        ("/v1/gate", "post", "gate"),
        ("/v1/publish", "post", "publish"),
        ("/v1/usage-append", "post", "usage-append"),
        ("/v1/stream-open", "post", "stream-open"),
        ("/v1/stream-quiesce", "post", "stream-quiesce"),
        ("/v1/stream-resume", "post", "stream-resume"),
        ("/healthz", "get", "healthz"),
        ("/readyz", "get", "readyz"),
    ] {
        assert_eq!(
            oa["paths"][path][method]["operationId"].as_str(),
            Some(op_id),
            "missing or mismatched OpenAPI route {method} {path}"
        );
    }

    let req_required = |name: &str| -> BTreeSet<&str> {
        oa["components"]["requestBodies"][name]["content"]["application/json"]["schema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };
    let resp_required = |name: &str| -> BTreeSet<&str> {
        oa["components"]["responses"][name]["content"]["application/json"]["schema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };

    let change_required: BTreeSet<&str> = oa["components"]["schemas"]["Change"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let judged_required: BTreeSet<&str> = oa["components"]["schemas"]["Judged"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        oa["components"]["schemas"]["Judged"]["properties"]["class"]["minimum"].as_u64(),
        Some(0)
    );
    assert_eq!(
        oa["components"]["schemas"]["Judged"]["properties"]["class"]["maximum"].as_u64(),
        Some(3)
    );

    // 1. Validate `#140` change-only `CodeGateRequest` against OpenAPI `Change` + `kind`.
    let body = CodeChangeBody::from_declaration_repo(
        "https://git.example.org/acme-org/declarations.git",
        42,
        "a".repeat(40),
        "b".repeat(64), // SHA-256 commit hashes also valid per `#140`
    )
    .unwrap();
    assert_eq!(body.repository, "acme-org/declarations");

    let req = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        body,
        1_795_496_810_479,
    );
    req.validate().unwrap();
    let req_val = serde_json::to_value(&req).unwrap();
    let req_obj = req_val.as_object().unwrap();
    for field in &change_required {
        assert!(
            req_obj.contains_key(*field),
            "serialized CodeGateRequest missing OpenAPI required field `{field}`"
        );
    }
    assert_eq!(req_obj["kind"].as_str(), Some("code"));
    assert!(
        !req_obj.contains_key("evidence"),
        "empty evidence must be omitted on the wire"
    );
    let body_keys: BTreeSet<&str> = req_obj["body"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        body_keys,
        BTreeSet::from(["base_sha", "head_sha", "pull_request", "repository"])
    );

    // Reject malformed `#140` body inputs.
    assert!(
        CodeChangeBody {
            repository: "https://git.example.org/acme/declarations.git".to_owned(),
            pull_request: 1,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations.git".to_owned(),
            pull_request: 1,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 0,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 1,
            base_sha: "A".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );

    // 2. Validate `CodeGateResponse` across `class: 0..=3` against OpenAPI `Judged`.
    for cls in 0..=3u8 {
        let resp = CodeGateResponse {
            open: true,
            class: cls,
            results: vec![GateRuleResult {
                rule: "code".to_owned(),
                outcome: "erfuellt".to_owned(),
                message: String::new(),
            }],
            chain: "evidenz/acme".to_owned(),
            chain_seq: 1,
            key: format!("sha256:{}", "1".repeat(64)),
            digest: format!("sha256:{}", "2".repeat(64)),
            sig: "3".repeat(128),
        };
        resp.validate().unwrap();
        let resp_val = serde_json::to_value(&resp).unwrap();
        let resp_obj = resp_val.as_object().unwrap();
        for field in &judged_required {
            assert!(
                resp_obj.contains_key(*field),
                "CodeGateResponse missing OpenAPI required field `{field}`"
            );
        }
    }

    // 3. Validate `#138` `UsageAppendRequest` & `UsageAppendReceipt` against OpenAPI `AppendUsage` / `UsageAppended`.
    let usage_req = UsageAppendRequest::new(
        "acme",
        StreamName::parse("payments").unwrap(),
        UtcHourBucket::new(2026, 11, 24, 5).unwrap(),
        vec![UsageEntry {
            kind: "host_cpu".to_owned(),
            quantity: 3_600,
        }],
    )
    .unwrap();
    assert!(!usage_req.key.contains('/'));
    let usage_req_obj = serde_json::to_value(&usage_req).unwrap();
    for field in req_required("AppendUsage") {
        assert!(
            usage_req_obj.as_object().unwrap().contains_key(field),
            "UsageAppendRequest missing OpenAPI required field `{field}`"
        );
    }
    let usage_rec = UsageAppendReceipt {
        chain: "verbrauch/acme/betrieb/payments".to_owned(),
        chain_seq: 1,
        key: usage_req.key.clone(),
    };
    let usage_rec_obj = serde_json::to_value(&usage_rec).unwrap();
    for field in resp_required("UsageAppended") {
        assert!(
            usage_rec_obj.as_object().unwrap().contains_key(field),
            "UsageAppendReceipt missing OpenAPI required field `{field}`"
        );
    }

    // 4. Validate `#139` `stream-open`, `stream-quiesce`, `stream-resume` DTOs against OpenAPI
    //    `Stream` / `StreamOpen` and `StreamSet` / `StreamSet`.
    let open_req = StreamIdentityRequest {
        factory: "acme".to_owned(),
        stream: "payments".to_owned(),
    };
    let open_req_obj = serde_json::to_value(&open_req).unwrap();
    for field in req_required("Stream") {
        assert!(
            open_req_obj.as_object().unwrap().contains_key(field),
            "StreamIdentityRequest missing OpenAPI required field `{field}`"
        );
    }
    let open_resp = StreamOpenStatus {
        quiesced: true,
        runs: vec!["ausfuehrung/acme/payments/cap/r1".to_owned()],
        holds: vec![OpenHoldRef {
            hold: "hold/acme/1".to_owned(),
            run: "ausfuehrung/acme/payments/cap/r1".to_owned(),
        }],
        timers: vec![OpenTimerRef {
            run: "ausfuehrung/acme/payments/cap/r1".to_owned(),
            due: 1_795_496_900_000,
        }],
        seq: 12,
    };
    let open_resp_obj = serde_json::to_value(&open_resp).unwrap();
    for field in resp_required("StreamOpen") {
        assert!(
            open_resp_obj.as_object().unwrap().contains_key(field),
            "StreamOpenStatus missing OpenAPI required field `{field}`"
        );
    }
    let set_req = StreamQuiesceRequest {
        factory: "acme".to_owned(),
        stream: "payments".to_owned(),
        task: "betrieb/payments".to_owned(),
    };
    let set_req_obj = serde_json::to_value(&set_req).unwrap();
    for field in req_required("StreamSet") {
        assert!(
            set_req_obj.as_object().unwrap().contains_key(field),
            "StreamQuiesceRequest missing OpenAPI required field `{field}`"
        );
    }
    let set_resp = QuiesceAck {
        chain: "stream/acme/payments".to_owned(),
        chain_seq: 1,
    };
    let set_resp_obj = serde_json::to_value(&set_resp).unwrap();
    for field in resp_required("StreamSet") {
        assert!(
            set_resp_obj.as_object().unwrap().contains_key(field),
            "QuiesceAck missing OpenAPI required field `{field}`"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: Offline verification against real captured live Ed25519 vectors
// ---------------------------------------------------------------------------

#[test]
fn offline_live_vectors_ed25519_gate_receipt_verification() {
    let raw = fs::read_to_string(kernel_contract_dir().join("gate-live-vectors.json")).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();

    // Confirm dead pre-#140 fact-block vectors have been retired from the fixture.
    assert!(
        doc.get("fact_block_vector").is_none(),
        "pre-#140 fact_block_vector must be retired from gate-live-vectors.json"
    );

    // Verify EVERY live captured `POST /v1/gate` `200` receipt signature via CellKeyList.
    let key_list_bytes = serde_json::to_vec(&doc["keys_list"]).unwrap();
    let key_list = CellKeyList::from_json_bytes(&key_list_bytes).unwrap();

    let vectors = doc["gate_200_vectors"].as_array().unwrap();
    assert!(vectors.len() >= 5);
    for vec_entry in vectors {
        let name = vec_entry["name"].as_str().unwrap();
        let req_time_ms = vec_entry["request_time_ms"].as_u64().unwrap();
        let resp: CodeGateResponse = serde_json::from_value(vec_entry["response"].clone()).unwrap();
        resp.validate().unwrap();
        assert_eq!(
            resp.open,
            vec_entry["expected_open"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            u64::from(resp.class),
            vec_entry["expected_class"].as_u64().unwrap(),
            "{name}"
        );
        let verified_key = resp.verify_signature(&key_list, req_time_ms).unwrap();
        assert_eq!(
            verified_key,
            vec_entry["expected_signer_key_id"].as_str().unwrap(),
            "{name}"
        );

        // Tampering 1 hex char in sig fails closed.
        let mut bad_sig = resp.clone();
        let replacement = if bad_sig.sig.starts_with('0') {
            '1'
        } else {
            '0'
        };
        bad_sig.sig.replace_range(0..1, &replacement.to_string());
        assert!(matches!(
            bad_sig.verify_signature(&key_list, req_time_ms),
            Err(KernelGateError::SignatureInvalid { .. })
        ));

        // Flipping `open: false` -> `open: true` on a `verletzt` decision MUST be rejected by
        // `validate()` (fail closed on self-contradictory verdict!).
        if !resp.open {
            let mut forged_open = resp.clone();
            forged_open.open = true;
            assert!(
                matches!(
                    forged_open.validate(),
                    Err(KernelGateError::MalformedResponse { .. })
                ),
                "forged open=true on violated vector `{name}` must be rejected"
            );
        }
    }

    // 3. Verify `class == 0` signed receipt through `CellKeyList`, plus empty-results rejection
    //    and bounded `reason_code()` truncation.
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let class0_req = CodeGateRequest::new(
        "acme",
        "docs",
        "betrieb/docs",
        vec!["docs/readme.md".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 1,
            base_sha: "1".repeat(40),
            head_sha: "2".repeat(40),
        },
        1_795_496_810_479,
    );
    let computed_key = class0_req
        .canonical_request_key("spiffe://trust.example.org/workspace-controller")
        .unwrap();
    let raw_d = digest::digest(&digest::SHA256, computed_key.as_bytes());
    let class0_digest = format!("sha256:{}", encode_lowercase_hex(raw_d.as_ref()));
    let class0_resp = CodeGateResponse {
        open: true,
        class: 0,
        results: vec![GateRuleResult {
            rule: "code".to_owned(),
            outcome: "erfuellt".to_owned(),
            message: String::new(),
        }],
        chain: "evidenz/acme".to_owned(),
        chain_seq: 1,
        key: computed_key,
        digest: class0_digest,
        sig: encode_lowercase_hex(kp.sign(raw_d.as_ref()).as_ref()),
    };
    let ephemeral_keys = CellKeyList::from_json_bytes(
        &serde_json::to_vec(&json!({
            "keys": [{
                "id": "ephemeral-gate-1",
                "scheme": "ed25519",
                "public": encode_lowercase_hex(kp.public_key().as_ref()),
                "kinds": ["gate"],
                "from": "2020-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    class0_resp.validate().unwrap();
    assert_eq!(
        class0_resp
            .verify_signature(&ephemeral_keys, 1_795_496_810_479)
            .unwrap(),
        "ephemeral-gate-1"
    );

    let mut empty_results_open = class0_resp.clone();
    empty_results_open.results.clear();
    assert!(empty_results_open.validate().is_err());

    let mut long_msg_closed = class0_resp;
    long_msg_closed.open = false;
    long_msg_closed.results = vec![GateRuleResult {
        rule: "code".to_owned(),
        outcome: "verletzt".to_owned(),
        message: "ü".repeat(250), // 500 UTF-8 bytes
    }];
    assert!(long_msg_closed.reason_code().len() <= 200);
    assert!(
        long_msg_closed
            .reason_code()
            .is_char_boundary(long_msg_closed.reason_code().len())
    );

    // 4. Verify live captured error envelopes (`401`/`403` Refused, `400`/`503` Failure) AND
    //    strict status/schema enforcement (`additionalProperties: false` on Failure).
    for err_vec in doc["error_envelopes"].as_array().unwrap() {
        let status = u16::try_from(err_vec["status"].as_u64().unwrap()).unwrap();
        let body_bytes = serde_json::to_vec(&err_vec["body"]).unwrap();
        let parsed = parse_kernel_error_envelope(status, &body_bytes);
        match err_vec["expected_envelope"].as_str().unwrap() {
            "refused" => assert_eq!(
                parsed,
                KernelErrorEnvelope::Refused {
                    refused: err_vec["expected_code"].as_str().unwrap().to_owned(),
                }
            ),
            "failure" => assert_eq!(
                parsed,
                KernelErrorEnvelope::Failure {
                    code: err_vec["expected_code"].as_str().unwrap().to_owned(),
                    class: err_vec["expected_class"].as_str().unwrap().to_owned(),
                }
            ),
            other => panic!("unexpected envelope kind `{other}`"),
        }
    }
    assert!(matches!(
        parse_kernel_error_envelope(500, br#"{"refused":"gate-denied"}"#),
        KernelErrorEnvelope::Opaque { status: 500, .. }
    ));
    assert!(matches!(
        parse_kernel_error_envelope(403, br#"{"code":"bad","class":"invalid"}"#),
        KernelErrorEnvelope::Opaque { status: 403, .. }
    ));
    assert!(matches!(
        parse_kernel_error_envelope(400, br#"{"code":"bad","class":"invalid","extra":1}"#),
        KernelErrorEnvelope::Opaque { status: 400, .. }
    ));
    assert_eq!(
        classify_kernel_refusal(401, "token-expired"),
        ErrorClass::Unavailable
    );
    assert_eq!(
        classify_kernel_refusal(401, "workload-expired"),
        ErrorClass::Unavailable
    );
    assert_eq!(
        classify_kernel_refusal(401, "caller-both"),
        ErrorClass::Invalid
    );
    assert_eq!(
        classify_kernel_refusal(401, "token-audience"),
        ErrorClass::Invalid
    );
    assert_eq!(
        classify_kernel_refusal(403, "gate-denied"),
        ErrorClass::Invalid
    );
}

// ---------------------------------------------------------------------------
// Test 3: Unified SPIFFE TLS 1.3 mTLS transport shared across WS8a, WS8b, WS8c
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedMtlsCall {
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

struct UnifiedMtlsMockKernel {
    addr: SocketAddr,
    calls: Arc<Mutex<Vec<RecordedMtlsCall>>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl UnifiedMtlsMockKernel {
    async fn start(
        server_cfg: Arc<ServerConfig>,
        expected_client_spiffe_id: &str,
        gate_signer_pkcs8: Vec<u8>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::<RecordedMtlsCall>::new()));
        let usage_store = Arc::new(Mutex::new(
            BTreeMap::<String, (u64, UsageAppendRequest)>::new(),
        ));
        let seq = Arc::new(AtomicU64::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let exp_spiffe = expected_client_spiffe_id.to_owned();
        let calls_loop = Arc::clone(&calls);
        let usage_loop = Arc::clone(&usage_store);
        let seq_loop = Arc::clone(&seq);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue; };
                        let scfg = Arc::clone(&server_cfg);
                        let exp = exp_spiffe.clone();
                        let rec = Arc::clone(&calls_loop);
                        let ustore = Arc::clone(&usage_loop);
                        let seq_c = Arc::clone(&seq_loop);
                        let pkcs8 = gate_signer_pkcs8.clone();

                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, scfg).await else {
                                return;
                            };
                            let spiffe_ok = tls
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .is_some_and(|leaf| {
                                    verify_exact_spiffe_uri_san(leaf.as_ref(), &exp).is_ok()
                                });
                            if !spiffe_ok {
                                let wire = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"refused\":\"mtls-subject-invalid\"}";
                                let _ = tls.write_all_plaintext(wire.as_bytes()).await;
                                tls.shutdown().await;
                                return;
                            }

                            let Ok((method, path, headers, body)) =
                                read_tls_http1_request(&mut tls).await
                            else {
                                return;
                            };
                            assert_eq!(method, "POST");
                            let parsed_body: Value = serde_json::from_slice(&body).unwrap();
                            rec.lock().unwrap().push(RecordedMtlsCall {
                                path: path.clone(),
                                headers,
                                body: parsed_body,
                            });

                            let (status, resp_json) = match path.as_str() {
                                "/v1/gate" => {
                                    let kind_val =
                                        serde_json::from_slice::<Value>(&body).unwrap()["kind"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_owned();
                                    if kind_val == GATE_KIND_AUTHORITY {
                                        let req: AuthorityGateRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                                        let d = digest::digest(&digest::SHA256, &body);
                                        let sig = kp.sign(d.as_ref());
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        let receipt_key = if req.stream == "replayed-genesis-b" {
                                            let mut stripped = req.clone();
                                            stripped.body.genesis = None;
                                            stripped.canonical_request_key(&exp).unwrap()
                                        } else {
                                            req.canonical_request_key(&exp).unwrap()
                                        };
                                        let resp = CodeGateResponse {
                                            open: true,
                                            class: 2,
                                            results: vec![GateRuleResult {
                                                rule: "befugnis".to_owned(),
                                                outcome: "erfuellt".to_owned(),
                                                message: String::new(),
                                            }],
                                            chain: format!("evidenz/{}", req.factory),
                                            chain_seq: n,
                                            key: receipt_key,
                                            digest: format!(
                                                "sha256:{}",
                                                encode_lowercase_hex(d.as_ref())
                                            ),
                                            sig: encode_lowercase_hex(sig.as_ref()),
                                        };
                                        ("200 OK", serde_json::to_string(&resp).unwrap())
                                    } else {
                                        let req: CodeGateRequest =
                                            serde_json::from_slice(&body).unwrap();
                                        if req.stream == "denied-stream" {
                                            (
                                                "403 Forbidden",
                                                r#"{"refused":"gate-denied"}"#.to_owned(),
                                            )
                                        } else {
                                            let cls = if req
                                                .objects
                                                .iter()
                                                .any(|o| o == "docs/note.md")
                                            {
                                                0
                                            } else {
                                                2
                                            };
                                            let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                                            let d = digest::digest(&digest::SHA256, &body);
                                            let sig = kp.sign(d.as_ref());
                                            let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                            // Simulate a receipt replay attack when `stream == "replayed-change-b"`:
                                            // return a VALID Ed25519-signed open receipt belonging to change A!
                                            let receipt_key = if req.stream == "replayed-change-b" {
                                                let mut change_a = req.clone();
                                                change_a.body.head_sha = "f".repeat(40);
                                                change_a.canonical_request_key(&exp).unwrap()
                                            } else {
                                                req.canonical_request_key(&exp).unwrap()
                                            };
                                            let resp = CodeGateResponse {
                                                open: true,
                                                class: cls,
                                                results: vec![GateRuleResult {
                                                    rule: "code".to_owned(),
                                                    outcome: "erfuellt".to_owned(),
                                                    message: String::new(),
                                                }],
                                                chain: format!("evidenz/{}", req.factory),
                                                chain_seq: n,
                                                key: receipt_key,
                                                digest: format!(
                                                    "sha256:{}",
                                                    encode_lowercase_hex(d.as_ref())
                                                ),
                                                sig: encode_lowercase_hex(sig.as_ref()),
                                            };
                                            ("200 OK", serde_json::to_string(&resp).unwrap())
                                        }
                                    }
                                }
                                "/v1/stream-open" => {
                                    let req: StreamIdentityRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let resp = StreamOpenStatus {
                                        quiesced: true,
                                        runs: Vec::new(),
                                        holds: vec![OpenHoldRef {
                                            hold: "h-1".to_owned(),
                                            run: format!(
                                                "ausfuehrung/{}/{}/cap/r1",
                                                req.factory, req.stream
                                            ),
                                        }],
                                        timers: vec![OpenTimerRef {
                                            run: format!(
                                                "ausfuehrung/{}/{}/cap/r1",
                                                req.factory, req.stream
                                            ),
                                            due: 1_795_500_000_000,
                                        }],
                                        seq: 7,
                                    };
                                    ("200 OK", serde_json::to_string(&resp).unwrap())
                                }
                                "/v1/stream-quiesce" => {
                                    let req: StreamQuiesceRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.task, format!("betrieb/{}", req.stream));
                                    if req.stream == "denied-stream" {
                                        (
                                            "403 Forbidden",
                                            r#"{"refused":"stream-quiesce-denied"}"#.to_owned(),
                                        )
                                    } else {
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        let ack = QuiesceAck {
                                            chain: format!("ruhe/{}/{}", req.factory, req.stream),
                                            chain_seq: n,
                                        };
                                        ("200 OK", serde_json::to_string(&ack).unwrap())
                                    }
                                }
                                "/v1/stream-resume" => {
                                    let req: StreamQuiesceRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.task, format!("betrieb/{}", req.stream));
                                    let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                    let ack = QuiesceAck {
                                        chain: format!("ruhe/{}/{}", req.factory, req.stream),
                                        chain_seq: n,
                                    };
                                    ("200 OK", serde_json::to_string(&ack).unwrap())
                                }
                                "/v1/usage-append" => {
                                    let req: UsageAppendRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let mut guard = ustore.lock().unwrap();
                                    if let Some((orig_seq, existing)) = guard.get(&req.key) {
                                        if existing == &req {
                                            let r = UsageAppendReceipt {
                                                chain: format!(
                                                    "verbrauch/{}/{}",
                                                    req.factory, req.task
                                                ),
                                                chain_seq: *orig_seq,
                                                key: req.key.clone(),
                                            };
                                            ("200 OK", serde_json::to_string(&r).unwrap())
                                        } else {
                                            (
                                                "400 Bad Request",
                                                r#"{"code":"journal-key-conflict-digest","class":"invalid"}"#
                                                    .to_owned(),
                                            )
                                        }
                                    } else {
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        let r = UsageAppendReceipt {
                                            chain: format!(
                                                "verbrauch/{}/{}",
                                                req.factory, req.task
                                            ),
                                            chain_seq: n,
                                            key: req.key.clone(),
                                        };
                                        guard.insert(req.key.clone(), (n, req));
                                        ("200 OK", serde_json::to_string(&r).unwrap())
                                    }
                                }
                                _ => (
                                    "404 Not Found",
                                    r#"{"code":"not-found","class":"invalid"}"#.to_owned(),
                                ),
                            };

                            let wire = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                                resp_json.len()
                            );
                            let _ = tls.write_all_plaintext(wire.as_bytes()).await;
                            tls.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            calls,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn calls(&self) -> Vec<RecordedMtlsCall> {
        self.calls.lock().unwrap().clone()
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

#[tokio::test]
async fn shared_spiffe_mtls_transport_serves_ws8a_ws8b_and_ws8c_with_strict_wire_hygiene() {
    let tmp = TempDirGuard::new("ws-int-2-unified-mtls");
    let ctrl_spiffe = "spiffe://trust.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.example.org/core/kernel";

    let pki = EphemeralSpiffePki::generate("spiffe-ca-unified", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let rng = SystemRandom::new();
    let gate_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let gate_kp = Ed25519KeyPair::from_pkcs8(gate_pkcs8.as_ref()).unwrap();
    let key_list = Arc::new(
        CellKeyList::from_json_bytes(
            &serde_json::to_vec(&json!({
                "keys": [{
                    "id": "mtls-node-1",
                    "scheme": "ed25519",
                    "public": encode_lowercase_hex(gate_kp.public_key().as_ref()),
                    "kinds": ["gate"],
                    "from": "2020-01-01T00:00:00Z"
                }]
            }))
            .unwrap(),
        )
        .unwrap(),
    );

    let mock = UnifiedMtlsMockKernel::start(
        pki.build_tls13_mtls_server_config(),
        ctrl_spiffe,
        gate_pkcs8.as_ref().to_vec(),
    )
    .await;

    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );
    let shared_transport =
        HttpKernelTransport::spiffe_mtls(&mock.base_url(), mtls, Duration::from_secs(5)).unwrap();

    // WS8a over shared SPIFFE mTLS transport (`class: 0`, `class: 2`, `403 gate-denied`, and
    // cross-change receipt replay rejection with valid Ed25519 signature).
    let gate_client =
        HttpKernelGateClient::from_transport(shared_transport.clone(), key_list).unwrap();

    let req_class0 = CodeGateRequest::new(
        "acme",
        "alpha",
        "betrieb/alpha",
        vec!["docs/note.md".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 7,
            base_sha: "1".repeat(40),
            head_sha: "2".repeat(40),
        },
        1_795_496_810_479,
    );
    let resp0 = gate_client.evaluate_code_gate(&req_class0).await.unwrap();
    assert!(resp0.open);
    assert_eq!(resp0.class, 0);
    assert_eq!(
        resp0.key,
        req_class0.canonical_request_key(ctrl_spiffe).unwrap()
    );

    let req_class2 = CodeGateRequest::new(
        "acme",
        "alpha",
        "betrieb/alpha",
        vec!["streams/alpha.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 8,
            base_sha: "3".repeat(40),
            head_sha: "4".repeat(40),
        },
        1_795_496_810_480,
    );
    let resp2 = gate_client.evaluate_code_gate(&req_class2).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.class, 2);

    // Regression (Point 1 BLOCKING): a valid Ed25519-signed open receipt belonging to change A
    // returned in answer to change B MUST be rejected with `ReceiptKeyMismatch`!
    let req_replayed_b = CodeGateRequest::new(
        "acme",
        "replayed-change-b",
        "betrieb/replayed-change-b",
        vec!["streams/replayed-change-b.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 99,
            base_sha: "7".repeat(40),
            head_sha: "8".repeat(40),
        },
        1_795_496_810_482,
    );
    assert_eq!(
        gate_client.evaluate_code_gate(&req_replayed_b).await,
        Err(KernelGateError::ReceiptKeyMismatch),
        "valid signed open receipt from change A MUST be rejected when returned for change B"
    );

    let req_denied = CodeGateRequest::new(
        "acme",
        "denied-stream",
        "betrieb/denied-stream",
        vec!["streams/denied-stream.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 9,
            base_sha: "5".repeat(40),
            head_sha: "6".repeat(40),
        },
        1_795_496_810_481,
    );
    assert_eq!(
        gate_client.evaluate_code_gate(&req_denied).await,
        Err(KernelGateError::Refused {
            status_code: 403,
            refused: "gate-denied".to_owned(),
        })
    );

    // WS8b over the EXACT SAME shared SPIFFE mTLS transport (`#139` wire).
    let quiesce_client = HttpKernelQuiesceClient::from_transport(shared_transport.clone()).unwrap();
    let open = quiesce_client.stream_open("acme", "alpha").await.unwrap();
    assert!(open.quiesced);
    assert_eq!(open.runs_count(), 0);
    assert_eq!(open.holds_count(), 1);
    assert_eq!(open.timers_count(), 1);
    assert_eq!(open.seq, 7);

    let q_ack = quiesce_client
        .stream_quiesce("acme", "alpha")
        .await
        .unwrap();
    assert_eq!(q_ack.chain, "ruhe/acme/alpha");
    assert!(q_ack.chain_seq >= 1);

    let r_ack = quiesce_client.stream_resume("acme", "alpha").await.unwrap();
    assert_eq!(r_ack.chain, "ruhe/acme/alpha");
    assert!(r_ack.chain_seq > q_ack.chain_seq);

    assert!(matches!(
        quiesce_client.stream_quiesce("acme", "denied-stream").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ..
        })
    ));

    // WS8c over the EXACT SAME shared SPIFFE mTLS transport (`#138` wire, zero `/v1/stream-tasks`).
    let metering_client = HttpKernelMeteringClient::from_transport(shared_transport).unwrap();
    let stream = StreamName::parse("alpha").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 24, 5).unwrap();
    assert_eq!(
        metering_client
            .optional_stream_tasks("acme", &stream, bucket)
            .await
            .unwrap(),
        None
    );

    let usage_req = UsageAppendRequest::new(
        "acme",
        stream.clone(),
        bucket,
        vec![UsageEntry {
            kind: "host-cpu".to_owned(),
            quantity: 3_600,
        }],
    )
    .unwrap();
    let UsageAppendOutcome::Recorded(rec1) =
        metering_client.usage_append(&usage_req).await.unwrap();
    let UsageAppendOutcome::Recorded(rec2) =
        metering_client.usage_append(&usage_req).await.unwrap();
    assert_eq!(
        rec1, rec2,
        "idempotent replay must return identical receipt"
    );
    assert_eq!(rec1.chain, "verbrauch/acme/betrieb/alpha");
    assert_eq!(rec1.key, "host-usage.acme.alpha.2026-11-24T05Z");

    let conflicting = UsageAppendRequest::new(
        "acme",
        stream,
        bucket,
        vec![UsageEntry {
            kind: "host-cpu".to_owned(),
            quantity: 9_999,
        }],
    )
    .unwrap();
    assert!(matches!(
        metering_client.usage_append(&conflicting).await,
        Err(MeteringError::IdempotencyConflict { .. })
    ));

    // Verify strict wire hygiene across EVERY call from WS8a, WS8b, and WS8c.
    let calls = mock.calls();
    assert_eq!(calls.len(), 11);
    for call in &calls {
        assert_ne!(
            call.path, "/v1/stream-tasks",
            "WS8c must NEVER call nonexistent /v1/stream-tasks"
        );
        assert!(
            !call.headers.contains_key("authorization"),
            "SpiffeMtls must NEVER send Authorization header on {}",
            call.path
        );
        assert!(
            !call.headers.contains_key("idempotency-key"),
            "must NEVER send custom Idempotency-Key header on {}",
            call.path
        );
        assert!(
            !call.headers.contains_key("user-agent") && !call.headers.contains_key("accept"),
            "must NOT emit custom headers ignored by kernel-node on {}",
            call.path
        );
        assert_eq!(
            call.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert!(
            call.body.is_object(),
            "kernel call {} must send JSON object body",
            call.path
        );
        if call.path == "/v1/usage-append" {
            let obj = call.body.as_object().unwrap();
            assert!(obj.contains_key("key"));
            assert!(obj.contains_key("from"));
            assert!(obj.contains_key("to"));
            assert!(obj.contains_key("used"));
            assert!(!obj.contains_key("idempotency_key"));
            assert!(!obj.contains_key("entries"));
        }
    }

    mock.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 4: SPIFFE-only transport URL guards & retired Bearer env rejection
// ---------------------------------------------------------------------------

#[test]
fn kernel_transport_spiffe_only_and_retired_bearer_env_guards() {
    let spiffe = SpiffeMtlsConfig::new(
        PathBuf::from("svid.pem"),
        PathBuf::from("svid.key"),
        PathBuf::from("bundle.pem"),
        "spiffe://trust.example.org/workspace-controller",
        "spiffe://trust.example.org/core/kernel",
    )
    .unwrap();

    // `SpiffeMtls` forbids `http://` even on numeric loopback.
    assert!(
        KernelTransportConfig::spiffe_mtls(
            "http://127.0.0.1:8443",
            spiffe.clone(),
            Duration::from_secs(5),
        )
        .is_err()
    );
    assert!(
        KernelTransportConfig::spiffe_mtls(
            "http://[::1]:8443",
            spiffe.clone(),
            Duration::from_secs(5),
        )
        .is_err()
    );
    let ok = KernelTransportConfig::spiffe_mtls(
        "https://kernel.example.org:8443",
        spiffe,
        Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(
        ok.caller_subject(),
        "spiffe://trust.example.org/workspace-controller"
    );

    // Configuring retired `WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE` fails closed both alone
    // and alongside SPIFFE env vars.
    let silent_bearer = KernelTransportConfig::from_env_exclusive(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE" => Some("edge.jwt".to_owned()),
            _ => None,
        },
    );
    assert_eq!(silent_bearer, Err(KernelTransportError::AuthModeConflict));

    // Configuring retired `WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE` (whether `bearer-loopback`,
    // `spiffe-mtls`, or any other value) fails closed at startup.
    for mode in ["bearer-loopback", "spiffe-mtls", "unknown"] {
        let res = KernelTransportConfig::from_env_exclusive(
            "https://127.0.0.1:8443",
            Duration::from_secs(5),
            |k| match k {
                "WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE" => Some(mode.to_owned()),
                "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE" => Some("svid.pem".to_owned()),
                "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE" => Some("svid.key".to_owned()),
                "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE" => Some("bundle.pem".to_owned()),
                "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID" => {
                    Some("spiffe://trust.example.org/workspace-controller".to_owned())
                }
                "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID" => {
                    Some("spiffe://trust.example.org/core/kernel".to_owned())
                }
                _ => None,
            },
        );
        assert!(
            matches!(
                res,
                Err(KernelTransportError::InvalidConfig {
                    field: "kernelAuthMode",
                    ..
                })
            ),
            "retired WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE={mode} must fail closed"
        );
    }

    // Setting `WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE` alongside SPIFFE mTLS env vars MUST
    // fail closed with `AuthModeConflict` rather than being silently ignored.
    let ca_conflict = KernelTransportConfig::from_env_exclusive(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE" => Some("svid.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE" => Some("svid.key".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE" => Some("bundle.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID" => {
                Some("spiffe://trust.example.org/workspace-controller".to_owned())
            }
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID" => {
                Some("spiffe://trust.example.org/core/kernel".to_owned())
            }
            "WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE" => Some("other-ca.pem".to_owned()),
            _ => None,
        },
    );
    assert_eq!(ca_conflict, Err(KernelTransportError::AuthModeConflict));

    // Setting retired `WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT` fails closed.
    let caller_subj = KernelTransportConfig::from_env_exclusive(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE" => Some("svid.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE" => Some("svid.key".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE" => Some("bundle.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID" => {
                Some("spiffe://trust.example.org/workspace-controller".to_owned())
            }
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID" => {
                Some("spiffe://trust.example.org/core/kernel".to_owned())
            }
            "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT" => Some("workspace-controller".to_owned()),
            _ => None,
        },
    );
    assert!(matches!(
        caller_subj,
        Err(KernelTransportError::InvalidConfig {
            field: "callerSubject",
            ..
        })
    ));

    // Bounded KeyList file reader rejects oversized files (> 256 KiB).
    let tmp = TempDirGuard::new("ws-int-2-keylist-cap");
    let huge_path = tmp.path().join("huge-keys.json");
    fs::write(&huge_path, vec![b' '; 300 * 1024]).unwrap();
    assert!(CellKeyList::from_file(&huge_path).is_err());
}

// ---------------------------------------------------------------------------
// Test 5 (`#[ignore]`): LIVE end-to-end verification against REAL compiled
// pinned `nexus_v2` (`c39c41cb`) `kernel-node` + `key-stand-in` over REAL
// TLS 1.3 SPIFFE X.509-SVID mTLS covering ALL 5 controller endpoints (`#137`,
// `#138`, `#139`, `#140`) plus N55d `403 read-denied` least-privilege checks!
// ---------------------------------------------------------------------------

fn canonical_sha256_ref(val: &Value) -> String {
    let bytes = canonical_json_bytes(val).unwrap();
    let d = digest::digest(&digest::SHA256, &bytes);
    format!("sha256:{}", encode_lowercase_hex(d.as_ref()))
}

fn sign_ed25519_jwt(
    kp: &Ed25519KeyPair,
    kid: &str,
    issuer: &str,
    audience: &str,
    subject: &str,
    now_secs: u64,
) -> String {
    let header = json!({
        "alg": "EdDSA",
        "kid": kid,
        "typ": "JWT",
    });
    let claims = json!({
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": now_secs.saturating_sub(60),
        "nbf": now_secs.saturating_sub(60),
        "exp": now_secs + 600,
        "human": false,
        "roles": ["workspace-controller"],
    });
    let h_b64 = base64url_encode(&serde_json::to_vec(&header).unwrap());
    let c_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{h_b64}.{c_b64}");
    let sig = kp.sign(signing_input.as_bytes());
    let s_b64 = base64url_encode(sig.as_ref());
    format!("{signing_input}.{s_b64}")
}

/// Pages one mock forge answer the way Forgejo 17 does: `page` from 1, `limit` (default 30) capped
/// at 50, the total in `X-Total-Count`. A combined status pages its `statuses`, counts only this
/// page in `total_count` and has no total and `statuses: null` on an empty page; an empty page of
/// changed files is `null`.
fn forge_page(path: &str, value: &Value, query: &str) -> (String, Option<usize>) {
    let arg = |name: &str| {
        query.split('&').find_map(|kv| {
            kv.strip_prefix(name)?
                .strip_prefix('=')?
                .parse::<usize>()
                .ok()
        })
    };
    let page = arg("page").unwrap_or(1).max(1);
    let size = arg("limit").filter(|&l| l > 0).unwrap_or(30).min(50);
    let cut = |items: &[Value]| -> Vec<Value> {
        items
            .iter()
            .skip((page - 1).saturating_mul(size))
            .take(size)
            .cloned()
            .collect()
    };
    match value {
        Value::Array(items) => {
            let got = cut(items);
            let body = if got.is_empty() && path.ends_with("/files") {
                Value::Null
            } else {
                Value::Array(got)
            };
            (body.to_string(), Some(items.len()))
        }
        Value::Object(obj) if obj.get("statuses").is_some_and(Value::is_array) => {
            let all = obj["statuses"].as_array().cloned().unwrap_or_default();
            let got = cut(&all);
            let total = (!got.is_empty()).then_some(all.len());
            let mut combined = obj.clone();
            combined.insert("total_count".to_owned(), json!(got.len()));
            if got.is_empty() {
                combined.insert("state".to_owned(), json!(""));
            }
            combined.insert(
                "statuses".to_owned(),
                if got.is_empty() {
                    Value::Null
                } else {
                    Value::Array(got)
                },
            );
            (Value::Object(combined).to_string(), total)
        }
        other => (other.to_string(), None),
    }
}

/// The mock forge's whole HTTP/1.1 answer to request target `target` (`path?query`).
fn forge_response(routes: &BTreeMap<String, Value>, target: &str) -> String {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, body, total) = match routes.get(path) {
        Some(value) => {
            let (body, total) = forge_page(path, value, query);
            ("200 OK", body, total)
        }
        None => (
            "404 Not Found",
            r#"{"message":"not found"}"#.to_owned(),
            None,
        ),
    };
    let total_header = total
        .map(|n| format!("X-Total-Count: {n}\r\n"))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{total_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn mock_forge_pages_lists_like_forgejo() {
    let reviews = json!([{ "id": 1 }, { "id": 2 }, { "id": 3 }]);
    let read = |q: &str| {
        let (body, total) = forge_page("/pulls/42/reviews", &reviews, q);
        (serde_json::from_str::<Value>(&body).unwrap(), total)
    };
    // A paging reader (`page`, `limit`, at most 20 pages) ends on the stated total, not on a short page.
    let mut ids = Vec::new();
    for page in 1..=20 {
        let (doc, total) = read(&format!("page={page}&limit=2"));
        ids.extend(doc.as_array().unwrap().iter().map(|r| r["id"].clone()));
        if ids.len() >= total.unwrap() {
            break;
        }
    }
    assert_eq!(ids, vec![json!(1), json!(2), json!(3)]);
    assert_eq!(read("page=3&limit=2"), (json!([]), Some(3)));
    assert_eq!(read("limit=50"), (reviews.clone(), Some(3)));

    let files = json!([{ "filename": "streams/payments.yaml" }]);
    assert_eq!(
        forge_page("/pulls/42/files", &files, "page=2&limit=50"),
        ("null".to_owned(), Some(1))
    );

    let status = json!({
        "statuses": [
            { "id": 1, "context": "a", "status": "success" },
            { "id": 2, "context": "ci", "status": "success" }
        ]
    });
    let (body, total) = forge_page("/commits/x/status", &status, "page=2&limit=1");
    assert_eq!(
        (serde_json::from_str::<Value>(&body).unwrap(), total),
        (
            json!({ "total_count": 1, "statuses": [{ "id": 2, "context": "ci", "status": "success" }] }),
            Some(2)
        )
    );
    let (body, total) = forge_page("/commits/x/status", &status, "page=3&limit=1");
    assert_eq!(
        (serde_json::from_str::<Value>(&body).unwrap(), total),
        (
            json!({ "state": "", "total_count": 0, "statuses": null }),
            None
        )
    );

    // `limit` is capped at 50, and a missing `limit` means 30.
    let many = Value::Array((0..60).map(|i| json!({ "id": i })).collect());
    let count = |q: &str| {
        let (body, _) = forge_page("/pulls/42/commits", &many, q);
        serde_json::from_str::<Value>(&body)
            .unwrap()
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(
        (
            count("limit=100"),
            count(""),
            count("page=2"),
            count("page=3")
        ),
        (50, 30, 30, 0)
    );

    // The HTTP answer carries the total header on a list, and none on an empty combined status page.
    let routes = BTreeMap::from([
        ("/pulls/42/reviews".to_owned(), reviews),
        ("/commits/x/status".to_owned(), status),
    ]);
    let listed = forge_response(&routes, "/pulls/42/reviews?page=1&limit=2");
    assert!(listed.starts_with("HTTP/1.1 200 OK\r\n"), "{listed}");
    assert!(listed.contains("\r\nX-Total-Count: 3\r\n"), "{listed}");
    let empty = forge_response(&routes, "/commits/x/status?page=9&limit=1");
    assert!(!empty.contains("X-Total-Count"), "{empty}");
    assert!(forge_response(&routes, "/pulls/43").starts_with("HTTP/1.1 404 Not Found\r\n"));
}

/// Minimal in-process HTTPS Forgejo mock serving `#140` endpoints for `Acme-Org/Declarations`
/// over TLS 1.3 (`DNS: forge.test`) so live `kernel-node` (`c39c41cb`) reads PR facts directly from
/// the forge without any caller-supplied evidence blocks! Routes are paths; lists are paged by
/// [`forge_page`].
async fn spawn_mock_https_forge(
    server_cfg: Arc<ServerConfig>,
    routes: Arc<BTreeMap<String, Value>>,
) -> (SocketAddr, watch::Sender<bool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let cfg = Arc::clone(&server_cfg);
                    let routes_cloned = Arc::clone(&routes);
                    tokio::spawn(async move {
                        let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, cfg).await else {
                            return;
                        };
                        let mut buf = Vec::new();
                        let mut chunk = [0_u8; 4096];
                        let header_end = loop {
                            let Ok(n) = tls.read_plaintext(&mut chunk).await else { return; };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 32 * 1024 {
                                return;
                            }
                        };
                        let header_str = String::from_utf8_lossy(&buf[..header_end]);
                        let target = header_str
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("");
                        let resp = forge_response(&routes_cloned, target);
                        let _ = tls.write_all_plaintext(resp.as_bytes()).await;
                        tls.shutdown().await;
                    });
                }
            }
        }
    });

    (addr, stop_tx, handle)
}

#[tokio::test]
#[ignore = "requires live compiled nexus_v2@84a131fe binaries via KERNEL_HANDOVER_DIR or NEXUS_LIVE_KERNEL_NODE_BIN and NEXUS_LIVE_KEY_STAND_IN_BIN"]
async fn live_kernel_node_gate_end_to_end() {
    let pin_raw = fs::read_to_string(kernel_contract_dir().join("kernel-pin.json")).unwrap();
    let pin: Value = serde_json::from_str(&pin_raw).unwrap();
    let handover_dir = std::env::var("KERNEL_HANDOVER_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let root = pin["binaries"]["handover_root"]
                .as_str()
                .unwrap_or("/opt/nexus-kernel");
            let commit = pin["commit"].as_str().unwrap_or("");
            let candidate = PathBuf::from(root).join(commit);
            candidate.is_dir().then_some(candidate)
        });

    let kernel_node_bin = std::env::var("NEXUS_LIVE_KERNEL_NODE_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir
                .as_ref()
                .map(|d| d.join("kernel-node").to_string_lossy().into_owned())
        })
        .expect(
            "set KERNEL_HANDOVER_DIR or NEXUS_LIVE_KERNEL_NODE_BIN to compiled kernel-node binary",
        );
    let key_stand_in_bin = std::env::var("NEXUS_LIVE_KEY_STAND_IN_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir
                .as_ref()
                .map(|d| d.join("key-stand-in").to_string_lossy().into_owned())
        })
        .expect(
            "set KERNEL_HANDOVER_DIR or NEXUS_LIVE_KEY_STAND_IN_BIN to compiled key-stand-in binary",
        );
    let kernel_worker_bin = std::env::var("NEXUS_LIVE_KERNEL_WORKER_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir.as_ref().and_then(|d| {
                let p = d.join("kernel-worker");
                p.is_file().then(|| p.to_string_lossy().into_owned())
            })
        });
    let decl_bin = std::env::var("NEXUS_LIVE_DECL_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir
                .as_ref()
                .map(|d| d.join("decl").to_string_lossy().into_owned())
        });
    let openapi_json = std::env::var("NEXUS_V2_OPENAPI_JSON")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir.as_ref().and_then(|d| {
                let p = d.join("openapi.json");
                p.is_file().then(|| p.to_string_lossy().into_owned())
            })
        });

    let tmp = TempDirGuard::new("ws-int-2-live-kernel-mtls");

    // 0. Verify binary and `openapi.json` SHA-256 digests fail-closed against `kernel-pin.json`.
    for (label, path, pin_key) in [
        (
            "kernel-node",
            kernel_node_bin.as_str(),
            "kernel_node_sha256",
        ),
        (
            "key-stand-in",
            key_stand_in_bin.as_str(),
            "key_stand_in_sha256",
        ),
    ] {
        let bytes =
            fs::read(path).unwrap_or_else(|e| panic!("failed to read {label} ({path}): {e}"));
        let got_sha = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        let expected_sha = pin["binaries"][pin_key].as_str().unwrap_or_else(|| {
            panic!(
                "kernel-pin.json binaries.{pin_key} is null (image-only pin; bare-binary handover required to run live binary test)"
            )
        });
        assert_eq!(
            expected_sha, got_sha,
            "{label} binary SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_BINARY_SHA256_MATCH binary={label} sha256={got_sha}");
    }
    if let Some(worker_path) = kernel_worker_bin.as_deref() {
        let bytes = fs::read(worker_path)
            .unwrap_or_else(|e| panic!("failed to read kernel-worker ({worker_path}): {e}"));
        let got_sha = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        let expected_sha = pin["binaries"]["kernel_worker_sha256"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "kernel-pin.json binaries.kernel_worker_sha256 is null (image-only pin; bare-binary handover required)"
                )
            });
        assert_eq!(
            expected_sha, got_sha,
            "kernel-worker binary SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_BINARY_SHA256_MATCH binary=kernel-worker sha256={got_sha}");
    }
    if let Some(decl_path) = decl_bin.as_deref() {
        let bytes = fs::read(decl_path)
            .unwrap_or_else(|e| panic!("failed to read decl ({decl_path}): {e}"));
        let got_sha = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        let expected_sha = pin["binaries"]["decl_sha256"].as_str().unwrap_or_else(|| {
            panic!(
                "kernel-pin.json binaries.decl_sha256 is null (image-only pin; bare-binary handover required)"
            )
        });
        assert_eq!(
            expected_sha, got_sha,
            "decl binary SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_BINARY_SHA256_MATCH binary=decl sha256={got_sha}");
    }
    if let Some(oa_path) = openapi_json.as_deref() {
        let upstream_bytes = fs::read(oa_path).expect("failed to read NEXUS_V2_OPENAPI_JSON");
        let got_sha =
            encode_lowercase_hex(digest::digest(&digest::SHA256, &upstream_bytes).as_ref());
        assert_eq!(
            pin["openapi"]["sha256"].as_str(),
            Some(got_sha.as_str()),
            "upstream nexus_v2 openapi.json SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_OPENAPI_SHA256_MATCH sha256={got_sha}");
    }

    // 1. Generate ephemeral SPIFFE X.509-SVID PKI (`acme.example.org`) + Forgejo HTTPS cert
    //    (`DNS: forge.test`) for real TLS 1.3 SPIFFE mTLS (`#137`) + `#140` forge facts!
    let trust_domain = "acme.example.org";
    let kernel_spiffe_id = "spiffe://acme.example.org/core/kernel";
    let controller_sub = "spiffe://acme.example.org/workspace-controller";
    let unauth_sub = "spiffe://acme.example.org/stream/other";
    let pki = EphemeralSpiffePki::generate("acme-spiffe-ca", kernel_spiffe_id, controller_sub);
    let (kernel_cert_path, kernel_key_path, spiffe_bundle_path) =
        pki.write_server_files(tmp.path());
    let (ctrl_cert_path, ctrl_key_path, ctrl_bundle_path) = pki.write_client_files(tmp.path());
    let (unauth_cert_pem, unauth_key_pem) =
        pki.issue_extra_client_svid(4, "other-workload", unauth_sub);
    let unauth_cert_path = tmp.path().join("unauth-svid.pem");
    let unauth_key_path = tmp.path().join("unauth-svid.key");
    fs::write(&unauth_cert_path, &unauth_cert_pem).unwrap();
    fs::write(&unauth_key_path, &unauth_key_pem).unwrap();

    // Start in-process HTTPS mock Forgejo (`forge.test`, exact mixed-case `Acme-Org/Declarations`).
    let (forge_cert_pem, forge_key_pem) = pki.issue_dns_server_cert(5, "forge.test");
    let forge_server_cfg = EphemeralSpiffePki::build_tls13_https_server_config_no_client_auth(
        &forge_cert_pem,
        &forge_key_pem,
    );
    let repo_slug = "Acme-Org/Declarations";
    let base_open = "1".repeat(40);
    let head_open = "2".repeat(40);
    let base_closed = "4".repeat(40);
    let head_closed = "5".repeat(40);
    let mut forge_routes = BTreeMap::new();
    // PR #42: approved by reviewer != author, 1 verified commit, status `ci=success` -> OPENS!
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_open },
            "head": { "sha": head_open },
        }),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42/reviews"),
        json!([{
            "id": 101,
            "user": { "login": "p-reviewer" },
            "state": "APPROVED",
            "commit_id": head_open,
            "dismissed": false,
            "official": true,
            "stale": false
        }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42/commits"),
        json!([{
            "sha": head_open,
            "commit": { "verification": { "verified": true } }
        }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42/files"),
        json!([{ "filename": "streams/payments.yaml" }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_open}/status"),
        json!({ "statuses": [{ "id": 1, "context": "ci", "status": "success" }] }),
    );
    // PR #43: 0 approvals -> CLOSES with `verletzt`!
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_closed },
            "head": { "sha": head_closed },
        }),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43/reviews"),
        json!([]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43/commits"),
        json!([{
            "sha": head_closed,
            "commit": { "verification": { "verified": true } }
        }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43/files"),
        json!([{ "filename": "streams/payments.yaml" }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_closed}/status"),
        json!({ "statuses": [{ "id": 2, "context": "ci", "status": "success" }] }),
    );
    // PR #44 (`N55e` multi-page Forgejo proof): 52 files (`streams/payments.yaml` on page 2) +
    // 52 reviews (the sole `APPROVED` review is item #52 on page 2) + 51 commits -> live
    // `kernel-node` MUST read page 1 and page 2 via `limit=50&page=n` to open the Gate!
    let base_paged = "6".repeat(40);
    let head_paged = "7".repeat(40);
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/44"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_paged },
            "head": { "sha": head_paged },
        }),
    );
    let mut paged_reviews: Vec<Value> = (1_u64..=51)
        .map(|i| {
            json!({
                "id": 200 + i,
                "user": { "login": format!("commenter-{i}") },
                "state": "COMMENT",
                "commit_id": head_paged,
                "dismissed": false,
                "official": true,
                "stale": false
            })
        })
        .collect();
    paged_reviews.push(json!({
        "id": 252,
        "user": { "login": "p-reviewer" },
        "state": "APPROVED",
        "commit_id": head_paged,
        "dismissed": false,
        "official": true,
        "stale": false
    }));
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/44/reviews"),
        Value::Array(paged_reviews),
    );
    let paged_commits: Vec<Value> = (1_u64..=51)
        .map(|i| {
            json!({
                "sha": format!("{i:040x}"),
                "commit": { "verification": { "verified": true } }
            })
        })
        .collect();
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/44/commits"),
        Value::Array(paged_commits),
    );
    let mut paged_files: Vec<Value> = (1_u64..=51)
        .map(|i| json!({ "filename": format!("docs/extra-{i:02}.md") }))
        .collect();
    paged_files.push(json!({ "filename": "streams/payments.yaml" }));
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/44/files"),
        Value::Array(paged_files),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_paged}/status"),
        json!({ "statuses": [{ "id": 3, "context": "ci", "status": "success" }] }),
    );
    // PR #45 (`#185` / PR `#191` Forgejo null-list proof): `/commits/<sha>/status` returns
    // `"statuses": null` (as stock Forgejo 17.0.1 emits on a head with no status); `c39c41cb`
    // MUST treat `"statuses": null` as an empty list rather than failing with `facts-invalid`!
    let base_null_status = "8".repeat(40);
    let head_null_status = "9".repeat(40);
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/45"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_null_status },
            "head": { "sha": head_null_status },
        }),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/45/reviews"),
        json!([{
            "id": 301,
            "user": { "login": "p-reviewer" },
            "state": "APPROVED",
            "commit_id": head_null_status,
            "dismissed": false,
            "official": true,
            "stale": false
        }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/45/commits"),
        json!([{
            "sha": head_null_status,
            "commit": { "verification": { "verified": true } }
        }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/45/files"),
        json!([{ "filename": "streams/payments.yaml" }]),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_null_status}/status"),
        json!({ "statuses": null }),
    );
    let (forge_addr, forge_stop_tx, forge_handle) =
        spawn_mock_https_forge(forge_server_cfg, Arc::new(forge_routes)).await;

    // 2. Spawn real `key-stand-in 127.0.0.1:0 node-1` and read its single JSON startup line.
    let mut stand_in = ChildGuard::new(
        Command::new(&key_stand_in_bin)
            .args(["127.0.0.1:0", "node-1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn key-stand-in"),
    );
    let stdout = stand_in.as_mut().stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let stand_in_info: Value = serde_json::from_str(first_line.trim()).unwrap();
    let key_service_endpoint = stand_in_info["endpoint"].as_str().unwrap().to_owned();
    let node_pub_hex = stand_in_info["keys"][0]["public"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Configure real `kernel-node` (`c39c41cb`) with `workloads` (SPIFFE TLS 1.3 mTLS), `forge`
    //    (`#140`), `usage_kinds` (`#138`), `chains.stream` (`#139`), top-level `spiffe_id` (`#170`),
    //    and strictly ONLY the 5 controller rights (ZERO read rows under `#173` N55d).
    let rng = SystemRandom::new();
    let oidc_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let oidc_kp = Ed25519KeyPair::from_pkcs8(oidc_pkcs8.as_ref()).unwrap();

    let issuer = "https://id.example.org/realms/acme";
    let audience = "nexus-kernel";
    let edge_keys = json!({
        "keys": [{
            "alg": "EdDSA",
            "crv": "Ed25519",
            "kid": "oidc-live-1",
            "kty": "OKP",
            "use": "sig",
            "x": base64url_encode(oidc_kp.public_key().as_ref()),
        }]
    });
    let gate_rules = json!({
        "classes": {
            "docs/readme.md": 0,
            "installation.yaml": 3,
            "tombstones.yaml": 3
        },
        "names": {
            "evidenz.code.approved": "int",
            "evidenz.code.unsigned": "int",
            "evidenz.code.checks.ci": "text"
        },
        "required": {
            "code": ["workspace-code", "workspace-reviewed"]
        },
        "rules": [
            {
                "gilt": "art == \"code\"",
                "meldung": "commits must be signed and ci check must pass",
                "name": "workspace-code",
                "regel": "evidenz.code.unsigned == 0 && evidenz.code.checks.ci == \"success\""
            },
            {
                "gilt": "art == \"code\"",
                "meldung": "at least one peer approval is required",
                "name": "workspace-reviewed",
                "regel": "evidenz.code.approved >= 1"
            }
        ]
    });
    let keys_list = json!({
        "keys": [
            {
                "from": "1970-01-01T00:00:00Z",
                "id": "node-1",
                "kinds": ["gate", "checkpoint", "report"],
                "public": node_pub_hex,
                "scheme": "ed25519"
            }
        ]
    });

    let node_input = json!({
        "authority": { "capabilities": [], "rows": [] },
        "calls": [
            {
                "call": "gate",
                "capability": "",
                "object_type": "code",
                "subject": controller_sub
            },
            {
                "call": "usage-append",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub,
                "tasks": ["betrieb/{stream}", "betrieb/payments"]
            },
            {
                "call": "stream-open",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            },
            {
                "call": "stream-quiesce",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            },
            {
                "call": "stream-resume",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            }
        ],
        "chains": {
            "budget": "budget/{task}",
            "evidence": "evidenz/{factory}",
            "hold": "hold/{factory}/{id}",
            "install": "installation",
            "lease": "lease/{factory}/{id}",
            "mode": "modus/{factory}",
            "pointer": "zeiger/{factory}/{stream}/{capability}/{major}",
            "reservation": "reservierung/{factory}/{task}",
            "run": "ausfuehrung/{factory}/{stream}/{capability}/{run}",
            "scope": "bereich/{factory}",
            "stream": "stream/{factory}/{stream}",
            "task": "c-{capability}",
            "usage": "verbrauch/{factory}/{task}"
        },
        "usage_kinds": {
            "host_cpu": "mcpu-s",
            "host_mem": "mib-s"
        },
        "reservation_deadline": 60000,
        "edge": {
            "audience": audience,
            "digest": canonical_sha256_ref(&edge_keys),
            "issuer": issuer,
            "keys": edge_keys
        },
        "forge": {
            "repositories": [repo_slug],
            "endpoint": forge_addr.to_string(),
            "name": "forge.test",
            "bundle": spiffe_bundle_path.to_str().unwrap()
        },
        "workloads": {
            "trust_domain": trust_domain,
            "bundle": spiffe_bundle_path.to_str().unwrap(),
            "certificate": kernel_cert_path.to_str().unwrap(),
            "key": kernel_key_path.to_str().unwrap()
        },
        "spiffe_id": kernel_spiffe_id,
        "gate": {
            "digest": canonical_sha256_ref(&gate_rules),
            "rules": gate_rules
        },
        "key_service": {
            "endpoint": key_service_endpoint,
            "key": "node-1"
        },
        "keys": {
            "digest": canonical_sha256_ref(&keys_list),
            "list": keys_list
        },
        "latch": { "failures": 3, "window": 90000 },
        "origin": "acme.example.org/journal",
        "watch": { "baseline": 500, "runs": 3 }
    });
    let node_input_path = tmp.path().join("node-input.json");
    fs::write(
        &node_input_path,
        serde_json::to_vec_pretty(&node_input).unwrap(),
    )
    .unwrap();

    let free_port = {
        let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let listen_addr = format!("127.0.0.1:{free_port}");

    let stderr_path = tmp.path().join("kernel-node.stderr");
    let stderr_file = fs::File::create(&stderr_path).unwrap();
    let _kernel_node = ChildGuard::new(
        Command::new(&kernel_node_bin)
            .env("NEXUS_NODE_LISTEN", &listen_addr)
            .env("NEXUS_NODE_INPUT", &node_input_path)
            .env_remove("NEXUS_NODE_DATABASE")
            .env_remove("NEXUS_NODE_BLOBS_S3_BUCKET")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn kernel-node"),
    );

    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ready {
        let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();
        panic!("kernel-node did not become ready on {listen_addr}; stderr: {stderr_text}");
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now_ms = now_secs * 1000;
    let cell_key_list =
        Arc::new(CellKeyList::from_json_bytes(&serde_json::to_vec(&keys_list).unwrap()).unwrap());

    // Build ONE shared production SPIFFE X.509-SVID mTLS transport (TLS 1.3 only, zero Bearer)!
    let ctrl_mtls_cfg = SpiffeMtlsConfig::new(
        ctrl_cert_path,
        ctrl_key_path,
        ctrl_bundle_path.clone(),
        controller_sub,
        kernel_spiffe_id,
    )
    .unwrap();
    let ctrl_transport = HttpKernelTransport::from_config(
        &KernelTransportConfig::spiffe_mtls(
            format!("https://{listen_addr}"),
            ctrl_mtls_cfg,
            Duration::from_secs(5),
        )
        .unwrap(),
    )
    .unwrap();

    // Unauthorized workload SPIFFE mTLS transport (`spiffe://acme.example.org/stream/other`).
    let unauth_mtls_cfg = SpiffeMtlsConfig::new(
        unauth_cert_path,
        unauth_key_path,
        ctrl_bundle_path,
        unauth_sub,
        kernel_spiffe_id,
    )
    .unwrap();
    let unauth_transport = HttpKernelTransport::from_config(
        &KernelTransportConfig::spiffe_mtls(
            format!("https://{listen_addr}"),
            unauth_mtls_cfg,
            Duration::from_secs(5),
        )
        .unwrap(),
    )
    .unwrap();

    // =========================================================================
    // 4. CALL 1 (`POST /v1/gate`, `WS8a`, `#140` forge facts, ZERO evidence!)
    // =========================================================================
    let gate_client =
        HttpKernelGateClient::from_transport(ctrl_transport.clone(), Arc::clone(&cell_key_list))
            .unwrap();

    // Case A: Class 0 open via `#140` mock HTTPS forge (zero request evidence!), verified Ed25519 receipt.
    let req0 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["docs/readme.md".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open.clone(),
            head_sha: head_open.clone(),
        },
        now_ms,
    );
    let resp0 = gate_client.evaluate_code_gate(&req0).await.unwrap();
    assert!(resp0.open);
    assert_eq!(resp0.class, 0);
    assert_eq!(resp0.chain_seq, 1);
    assert_eq!(
        resp0.key,
        req0.canonical_request_key(controller_sub).unwrap()
    );
    println!(
        "LIVE_MTLS_GATE_CLASS0 open={} class={} chain={} seq={} digest={}",
        resp0.open, resp0.class, resp0.chain, resp0.chain_seq, resp0.digest
    );

    // Case B: Class 2 open (`streams/payments.yaml`) + byte-identical idempotent replay.
    let req2 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open.clone(),
            head_sha: head_open.clone(),
        },
        now_ms + 1,
    );
    let resp2 = gate_client.evaluate_code_gate(&req2).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.class, 2);
    assert_eq!(resp2.chain_seq, 2);
    assert_eq!(
        resp2.key,
        req2.canonical_request_key(controller_sub).unwrap()
    );
    let resp2_replay = gate_client.evaluate_code_gate(&req2).await.unwrap();
    assert_eq!(
        resp2, resp2_replay,
        "live idempotent retry must match byte-for-byte"
    );
    println!(
        "LIVE_MTLS_GATE_CLASS2 open={} class={} chain={} seq={} replay_identical=true",
        resp2.open, resp2.class, resp2.chain, resp2.chain_seq
    );

    // Case C: Class 3 open (`installation.yaml`).
    let req3 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["installation.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open,
            head_sha: head_open,
        },
        now_ms + 2,
    );
    let resp3 = gate_client.evaluate_code_gate(&req3).await.unwrap();
    assert!(resp3.open);
    assert_eq!(resp3.class, 3);
    assert_eq!(resp3.chain_seq, 3);
    println!(
        "LIVE_MTLS_GATE_CLASS3 open={} class={} chain={} seq={}",
        resp3.open, resp3.class, resp3.chain, resp3.chain_seq
    );

    // Case D: PR #43 (zero approvals on mock forge) -> `open: false`, `verletzt`!
    let req_closed = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 43,
            base_sha: base_closed,
            head_sha: head_closed,
        },
        now_ms + 3,
    );
    let resp_closed = gate_client.evaluate_code_gate(&req_closed).await.unwrap();
    assert!(!resp_closed.open);
    assert_eq!(resp_closed.class, 2);
    assert_eq!(resp_closed.chain_seq, 4);
    assert!(
        resp_closed
            .results
            .iter()
            .any(|r| r.rule == "workspace-reviewed" && r.outcome == "verletzt")
    );
    println!(
        "LIVE_MTLS_GATE_CLOSED open={} class={} seq={} rule=workspace-reviewed outcome=verletzt",
        resp_closed.open, resp_closed.class, resp_closed.chain_seq
    );

    // Case D2 (`N55e`): PR #44 spans 2 Forgejo pages (52 reviews with approval on page 2,
    // 51 commits, 52 files with `streams/payments.yaml` on page 2) -> live `kernel-node` pages
    // across `limit=50&page=1..2` and OPENS!
    let req_paged = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 44,
            base_sha: base_paged,
            head_sha: head_paged,
        },
        now_ms + 4,
    );
    let resp_paged = gate_client.evaluate_code_gate(&req_paged).await.unwrap();
    assert!(
        resp_paged.open,
        "multi-page PR #44 must open once page 2 approval is read"
    );
    assert_eq!(resp_paged.class, 2);
    assert_eq!(resp_paged.chain_seq, 5);
    println!(
        "LIVE_MTLS_GATE_PAGED open={} class={} seq={} pages=2",
        resp_paged.open, resp_paged.class, resp_paged.chain_seq
    );

    // Case D3 (`#185` / PR `#191`): PR #45 has `"statuses": null` on Forgejo -> `kernel-node`
    // MUST parse it cleanly as an empty status list (NEVER `facts-invalid`!), so `workspace-reviewed`
    // evaluates `erfuellt` while `workspace-code` closes solely because `evidenz.code.checks.ci` is absent!
    let req_null_status = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 45,
            base_sha: base_null_status,
            head_sha: head_null_status,
        },
        now_ms + 5,
    );
    let resp_null_status = gate_client
        .evaluate_code_gate(&req_null_status)
        .await
        .unwrap();
    assert!(!resp_null_status.open);
    assert_eq!(resp_null_status.class, 2);
    assert_eq!(resp_null_status.chain_seq, 6);
    assert!(
        resp_null_status
            .results
            .iter()
            .any(|r| r.rule == "workspace-reviewed" && r.outcome == "erfuellt"),
        "expected workspace-reviewed=erfuellt when Forgejo returns statuses: null, got: {:?}",
        resp_null_status.results
    );
    assert!(
        resp_null_status
            .results
            .iter()
            .any(|r| r.rule == "workspace-code" && r.outcome == "verletzt"),
        "expected workspace-code=verletzt when ci status is absent under statuses: null, got: {:?}",
        resp_null_status.results
    );
    assert!(
        !resp_null_status
            .results
            .iter()
            .any(|r| r.rule == "facts-invalid" || r.message.contains("facts-invalid")),
        "Forgejo statuses: null must not produce facts-invalid on c39c41cb, got: {:?}",
        resp_null_status.results
    );
    println!(
        "LIVE_MTLS_GATE_FORGE_NULL_STATUSES open={} class={} seq={} reviewed=erfuellt facts_invalid=false",
        resp_null_status.open, resp_null_status.class, resp_null_status.chain_seq
    );

    // Case E: Unauthorized SPIFFE workload SVID -> `403 gate-denied` over real SPIFFE mTLS!
    let unauth_gate_client =
        HttpKernelGateClient::from_transport(unauth_transport.clone(), Arc::clone(&cell_key_list))
            .unwrap();
    assert_eq!(
        unauth_gate_client.evaluate_code_gate(&req2).await,
        Err(KernelGateError::Refused {
            status_code: 403,
            refused: "gate-denied".to_owned(),
        })
    );
    println!("LIVE_MTLS_GATE_REFUSED status=403 refused=gate-denied");

    // Case F: Sending BOTH client X.509-SVID + Bearer Authorization header over SPIFFE mTLS ->
    // `401 {"refused":"caller-both"}` (`#137` strict K2 XOR)!
    {
        let extra_jwt = sign_ed25519_jwt(
            &oidc_kp,
            "oidc-live-1",
            issuer,
            audience,
            controller_sub,
            now_secs,
        );
        let tcp = tokio::net::TcpStream::connect(&listen_addr).await.unwrap();
        let mtls_cfg = ctrl_transport.spiffe_mtls_loader().client_config().unwrap();
        let mut tls = workspace_controller::gate::AsyncTlsClientStream::connect(
            tcp,
            mtls_cfg,
            rustls::pki_types::ServerName::try_from("kernel.spiffe.invalid").unwrap(),
        )
        .await
        .unwrap();
        let payload = serde_json::to_vec(&req2).unwrap();
        let mut wire = format!(
            "POST /v1/gate HTTP/1.1\r\nHost: {listen_addr}\r\nAuthorization: Bearer {extra_jwt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(&payload);
        tls.write_all_plaintext(&wire).await.unwrap();
        let mut raw_resp = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tls.read_plaintext(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw_resp.extend_from_slice(&chunk[..n]),
            }
        }
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 401") && resp_str.contains("caller-both"),
            "mTLS + Authorization header must be refused with 401 caller-both: {resp_str}"
        );
        println!("LIVE_MTLS_CALLER_BOTH status=401 refused=caller-both");
    }

    // =========================================================================
    // 5. CALL 2 (`POST /v1/usage-append`, `WS8c`, `#138`, single-segment dot key!)
    // =========================================================================
    let metering_client = HttpKernelMeteringClient::from_transport(ctrl_transport.clone()).unwrap();
    let stream_pay = StreamName::parse("payments").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 24, 5).unwrap();
    let usage_req = UsageAppendRequest::new(
        "acme",
        stream_pay.clone(),
        bucket,
        vec![
            UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 3_600,
            },
            UsageEntry {
                kind: "host_mem".to_owned(),
                quantity: 8_192,
            },
        ],
    )
    .unwrap();
    assert_eq!(usage_req.key, "host-usage.acme.payments.2026-11-24T05Z");
    let UsageAppendOutcome::Recorded(u_rec1) =
        metering_client.usage_append(&usage_req).await.unwrap();
    let UsageAppendOutcome::Recorded(u_rec2) =
        metering_client.usage_append(&usage_req).await.unwrap();
    assert_eq!(u_rec1, u_rec2, "live usage-append replay must be identical");
    println!(
        "LIVE_MTLS_USAGE_APPEND_OK chain={} seq={} key={} replay_identical=true",
        u_rec1.chain, u_rec1.chain_seq, u_rec1.key
    );

    // Same key + same factory/stream + altered `used` -> live `400 journal-key-conflict-digest`!
    let usage_conflict_400 = UsageAppendRequest::new(
        "acme",
        stream_pay,
        bucket,
        vec![UsageEntry {
            kind: "host_cpu".to_owned(),
            quantity: 9_999,
        }],
    )
    .unwrap();
    assert!(matches!(
        metering_client.usage_append(&usage_conflict_400).await,
        Err(MeteringError::IdempotencyConflict { ref detail, .. })
            if detail == "journal-key-conflict-digest"
    ));
    println!("LIVE_MTLS_USAGE_CONFLICT_400 code=journal-key-conflict-digest");

    // Same key reused on the same reservation chain (`task = betrieb/payments`) with a
    // mismatched `stream` field (`billing`) -> live `journal-key-conflict-digest` (`400` or `409`,
    // enforcing `found.stream != meta[1]` in `kernel-shell/src/usage.rs`)!
    let mismatched_stream_body = serde_json::to_vec(&json!({
        "factory": "acme",
        "stream": "billing",
        "task": "betrieb/payments",
        "key": usage_req.key,
        "from": usage_req.from,
        "to": usage_req.to,
        "used": { "host_cpu": 3_600, "host_mem": 8_192 }
    }))
    .unwrap();
    let mismatched_resp = ctrl_transport
        .post_v1(KernelWireRequest::new("usage-append", mismatched_stream_body).unwrap())
        .await
        .unwrap();
    assert!(
        matches!(mismatched_resp.status, 400 | 409),
        "expected 400 or 409 journal-key-conflict-digest, got {} {}",
        mismatched_resp.status,
        String::from_utf8_lossy(&mismatched_resp.body)
    );
    assert_eq!(
        parse_kernel_error_envelope(mismatched_resp.status, &mismatched_resp.body),
        KernelErrorEnvelope::Failure {
            code: "journal-key-conflict-digest".to_owned(),
            class: "invalid".to_owned(),
        }
    );
    println!(
        "LIVE_MTLS_USAGE_MISMATCHED_STREAM_CONFLICT status={} code=journal-key-conflict-digest",
        mismatched_resp.status
    );

    // Proof that legacy slash-separated keys are refused by live `kernel-node` (`c39c41cb`, `400 node-request-invalid`).
    let slash_key_body = serde_json::to_vec(&json!({
        "factory": "acme",
        "stream": "payments",
        "task": "betrieb/payments",
        "key": "host-usage/acme/payments/2026-11-24T05Z",
        "from": usage_req.from,
        "to": usage_req.to,
        "used": { "host_cpu": 3_600 }
    }))
    .unwrap();
    let slash_resp = ctrl_transport
        .post_v1(KernelWireRequest::new("usage-append", slash_key_body).unwrap())
        .await
        .unwrap();
    assert_eq!(slash_resp.status, 400);
    assert_eq!(
        parse_kernel_error_envelope(slash_resp.status, &slash_resp.body),
        KernelErrorEnvelope::Failure {
            code: "node-request-invalid".to_owned(),
            class: "invalid".to_owned(),
        }
    );
    println!("LIVE_MTLS_USAGE_SLASH_KEY_REJECTED status=400 code=node-request-invalid");

    // Unauthorized SPIFFE workload SVID calling `usage-append` -> `403 usage-denied` -> `AuthConfigError`!
    let unauth_metering =
        HttpKernelMeteringClient::from_transport(unauth_transport.clone()).unwrap();
    assert!(matches!(
        unauth_metering.usage_append(&usage_req).await,
        Err(MeteringError::AuthConfigError {
            status_code: 403,
            ref refused,
            ..
        }) if refused == "usage-denied"
    ));
    println!("LIVE_MTLS_USAGE_DENIED status=403 refused=usage-denied mapped=AuthConfigError");

    // =========================================================================
    // 6. CALLS 3, 4, 5 (`stream-open`, `stream-quiesce`, `stream-resume`, `#139`)
    // =========================================================================
    let quiesce_client = HttpKernelQuiesceClient::from_transport(ctrl_transport.clone()).unwrap();
    let open0 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(!open0.quiesced);
    assert!(open0.runs.is_empty());
    assert!(open0.holds.is_empty());
    assert!(open0.timers.is_empty());

    let q1 = quiesce_client
        .stream_quiesce("acme", "payments")
        .await
        .unwrap();
    let q2 = quiesce_client
        .stream_quiesce("acme", "payments")
        .await
        .unwrap();
    assert_eq!(q1, q2, "live stream-quiesce must be idempotent");

    let open1 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(open1.quiesced);
    assert!(open1.is_drained_and_quiesced());
    assert!(open1.seq > open0.seq);

    let r1 = quiesce_client
        .stream_resume("acme", "payments")
        .await
        .unwrap();
    assert!(r1.chain_seq > q1.chain_seq);

    let open2 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(!open2.quiesced);
    assert!(open2.seq > open1.seq);
    println!(
        "LIVE_MTLS_STREAM_QUIESCE_RESUME_OK open0_seq={} quiesce_seq={} open1_seq={} resume_seq={} open2_seq={}",
        open0.seq, q1.chain_seq, open1.seq, r1.chain_seq, open2.seq
    );

    // Unauthorized SPIFFE workload SVID calling `stream-open`, `stream-quiesce`, and
    // `stream-resume` -> exact `403` refusal codes!
    let unauth_quiesce = HttpKernelQuiesceClient::from_transport(unauth_transport.clone()).unwrap();
    assert!(matches!(
        unauth_quiesce.stream_open("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-open-denied")
    ));
    assert!(matches!(
        unauth_quiesce.stream_quiesce("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-quiesce-denied")
    ));
    assert!(matches!(
        unauth_quiesce.stream_resume("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-resume-denied")
    ));
    println!(
        "LIVE_MTLS_STREAM_DENIED open=stream-open-denied quiesce=stream-quiesce-denied resume=stream-resume-denied"
    );

    // =========================================================================
    // 7. N55d (`#173`): BOTH controller (zero read rows) AND unauthorized caller
    //    MUST get `403 read-denied` on `project`, `fold`, `records`, and `mode`,
    //    including identical `403 read-denied` for nonexistent chains!
    // =========================================================================
    let nonexistent_chain = "ausfuehrung/acme/payments/cap/nonexistent-read-probe";
    for (caller_label, transport) in [
        ("controller", &ctrl_transport),
        ("unauth", &unauth_transport),
    ] {
        for (route, body_val) in [
            ("project", json!({ "chain": resp0.chain })),
            ("project", json!({ "chain": nonexistent_chain })),
            ("fold", json!({ "chain": resp0.chain })),
            ("fold", json!({ "chain": nonexistent_chain })),
            ("records", json!({ "chain": resp0.chain })),
            ("records", json!({ "chain": nonexistent_chain })),
            ("mode", json!({ "factory": "acme" })),
        ] {
            let body = serde_json::to_vec(&body_val).unwrap();
            let resp = transport
                .post_v1(KernelWireRequest::new(route, body).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status,
                403,
                "{caller_label} calling /v1/{route} ({body_val}) must receive 403 read-denied, got {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            assert_eq!(
                parse_kernel_error_envelope(resp.status, &resp.body),
                KernelErrorEnvelope::Refused {
                    refused: "read-denied".to_owned(),
                },
                "{caller_label} calling /v1/{route} ({body_val}) must return read-denied refusal"
            );
        }
        println!(
            "LIVE_MTLS_READ_DENIED caller={caller_label} routes=project,fold,records,mode existing_and_nonexistent=403_read-denied"
        );
    }

    // =========================================================================
    // 8. N55a (`#170`): Live `kernel-node` refuses startup with
    //    `node-certificate-trust-domain` when its server SVID is outside
    //    `workloads.trust_domain`!
    // =========================================================================
    {
        let wrong_td_dir = tmp.path().join("wrong-td");
        fs::create_dir_all(&wrong_td_dir).unwrap();
        let wrong_spiffe_id = "spiffe://wrong-td.example.invalid/core/kernel";
        let wrong_pki =
            EphemeralSpiffePki::generate("wrong-td-ca", wrong_spiffe_id, controller_sub);
        let (wrong_cert, wrong_key, wrong_bundle) = wrong_pki.write_server_files(&wrong_td_dir);
        let mut wrong_input = node_input.clone();
        wrong_input["spiffe_id"] = json!(wrong_spiffe_id);
        wrong_input["workloads"] = json!({
            "trust_domain": trust_domain,
            "bundle": wrong_bundle.to_str().unwrap(),
            "certificate": wrong_cert.to_str().unwrap(),
            "key": wrong_key.to_str().unwrap()
        });
        let wrong_input_path = wrong_td_dir.join("node-input.json");
        fs::write(
            &wrong_input_path,
            serde_json::to_vec_pretty(&wrong_input).unwrap(),
        )
        .unwrap();
        let unused_port = {
            let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let out = Command::new(&kernel_node_bin)
            .env("NEXUS_NODE_LISTEN", format!("127.0.0.1:{unused_port}"))
            .env("NEXUS_NODE_INPUT", &wrong_input_path)
            .env_remove("NEXUS_NODE_DATABASE")
            .env_remove("NEXUS_NODE_BLOBS_S3_BUCKET")
            .output()
            .expect("spawn kernel-node for node-certificate-trust-domain check");
        assert!(
            !out.status.success(),
            "kernel-node must exit non-zero when server SVID is outside workloads.trust_domain"
        );
        let err_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            err_str.contains("node-certificate-trust-domain"),
            "expected node-certificate-trust-domain refusal on stderr, got: {err_str}"
        );
        println!("LIVE_NODE_CERT_TRUST_DOMAIN_REFUSED code=node-certificate-trust-domain");
    }

    let _ = forge_stop_tx.send(true);
    let _ = forge_handle.await;
}

/// Live U24 / K6 integration test (`#162`, `make verify-git-jwt-live`): proves end-to-end RFC 7523
/// (`federated-jwt`) OIDC Bearer JWT authentication from the REAL handed-over `nexus_v2`
/// `kernel-node` (`K6` code fact reader) against stock digest-pinned Forgejo `17.0.1`
/// `AuthorizedIntegration` (`--claim-eq azp=nexus-kernel --scope read:repository,read:issue --repo`)
/// backed by digest-pinned Keycloak `26.8.2` over strict HTTPS with ZERO static PATs, plus
/// fail-closed negative controls (write scope `403`, wrong `azp`, cross-repo `--repo` confinement,
/// `kc-admin-api` / `realm-management` startup refusal, and `forge.token` + `forge.oidc` mutual
/// exclusion).
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires live Keycloak + Forgejo containers and handed-over kernel-node via `make verify-git-jwt-live`"]
async fn forgejo_keycloak_live_kernel_k6_rfc7523_bearer_jwt_evaluates_code_gate() {
    use rustls::pki_types::ServerName;
    use workspace_controller::gate::mtls::{
        build_http1_request, build_https_client_config_from_ca_bundle, http1_roundtrip_tls,
    };
    use workspace_controller::git::{
        OidcClientAssertionTokenProvider, ParsedHttpUrl, TokenProvider,
    };

    let env_req = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| {
            panic!(
                "missing required live K6 test env var {name}; run via `make verify-git-jwt-live`"
            )
        })
    };

    let kernel_node_bin = PathBuf::from(env_req("NEXUS_LIVE_KERNEL_NODE_BIN"));
    let key_stand_in_bin = PathBuf::from(env_req("NEXUS_LIVE_KEY_STAND_IN_BIN"));
    let token_endpoint = env_req("WS_GIT_JWT_LIVE_TOKEN_ENDPOINT");
    let forgejo_endpoint = env_req("WS_GIT_JWT_LIVE_FORGEJO_ENDPOINT");
    let forgejo_name = env_req("WS_GIT_JWT_LIVE_FORGEJO_NAME");
    let forgejo_api_url = env_req("WS_GIT_JWT_LIVE_FORGEJO_API_URL");
    let ca_bundle = PathBuf::from(env_req("WS_GIT_JWT_LIVE_CA_BUNDLE"));
    let kernel_sa_jwt_file = PathBuf::from(env_req("WS_GIT_JWT_LIVE_KERNEL_SA_JWT_FILE"));
    let wrong_sa_jwt_file = PathBuf::from(env_req("WS_GIT_JWT_LIVE_WRONG_SA_JWT_FILE"));
    let kernel_client_id = env_req("WS_GIT_JWT_LIVE_KERNEL_CLIENT_ID");
    let wrong_client_id = env_req("WS_GIT_JWT_LIVE_WRONG_CLIENT_ID");
    let kernel_oidc_scope = env_req("WS_GIT_JWT_LIVE_KERNEL_OIDC_SCOPE");
    let kernel_expected_aud = env_req("WS_GIT_JWT_LIVE_KERNEL_EXPECTED_AUD");
    let repo_slug = env_req("WS_GIT_JWT_LIVE_REPO");
    let forbidden_repo_slug = env_req("WS_GIT_JWT_LIVE_FORBIDDEN_REPO");
    let approved_base_sha = env_req("WS_GIT_JWT_LIVE_BASE_SHA");
    let approved_head_sha = env_req("WS_GIT_JWT_LIVE_HEAD_SHA");
    let approved_pr: u64 = env_req("WS_GIT_JWT_LIVE_PR_NUMBER").parse().unwrap();
    let unreviewed_base_sha = env_req("WS_GIT_JWT_LIVE_UNREVIEWED_BASE_SHA");
    let unreviewed_head_sha = env_req("WS_GIT_JWT_LIVE_UNREVIEWED_HEAD_SHA");
    let unreviewed_pr: u64 = env_req("WS_GIT_JWT_LIVE_UNREVIEWED_PR_NUMBER")
        .parse()
        .unwrap();
    let forbidden_base_sha = env_req("WS_GIT_JWT_LIVE_FORBIDDEN_BASE_SHA");
    let forbidden_head_sha = env_req("WS_GIT_JWT_LIVE_FORBIDDEN_HEAD_SHA");
    let forbidden_pr: u64 = env_req("WS_GIT_JWT_LIVE_FORBIDDEN_PR_NUMBER")
        .parse()
        .unwrap();

    // 1. Fail-closed binary SHA-256 verification against `fixtures/kernel-contract/kernel-pin.json`.
    let pin: Value = serde_json::from_str(
        &fs::read_to_string(kernel_contract_dir().join("kernel-pin.json")).unwrap(),
    )
    .unwrap();
    for (bin_key, bin_path) in [
        ("kernel_node_sha256", &kernel_node_bin),
        ("key_stand_in_sha256", &key_stand_in_bin),
    ] {
        let expected = pin["binaries"][bin_key]
            .as_str()
            .unwrap_or_else(|| panic!("kernel-pin.json missing pinned binaries.{bin_key}"));
        let bytes = fs::read(bin_path)
            .unwrap_or_else(|e| panic!("failed to read {} ({}): {e}", bin_key, bin_path.display()));
        let actual = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        assert_eq!(
            actual, expected,
            "{bin_key} SHA-256 mismatch against fixtures/kernel-contract/kernel-pin.json"
        );
    }

    // 2. Ephemeral SPIFFE PKI + real `key-stand-in` signer.
    let tmp = TempDirGuard::new("ws-k6-oidc-live");
    let trust_domain = "acme.example.org";
    let kernel_spiffe_id = "spiffe://acme.example.org/core/kernel";
    let controller_sub = "spiffe://acme.example.org/workspace-controller";
    let pki = EphemeralSpiffePki::generate("acme-spiffe-ca", kernel_spiffe_id, controller_sub);
    let (kernel_cert_path, kernel_key_path, spiffe_bundle_path) =
        pki.write_server_files(tmp.path());
    let (ctrl_cert_path, ctrl_key_path, ctrl_bundle_path) = pki.write_client_files(tmp.path());

    let mut stand_in = ChildGuard::new(
        Command::new(&key_stand_in_bin)
            .args(["127.0.0.1:0", "node-1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn key-stand-in"),
    );
    let stdout = stand_in.as_mut().stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let stand_in_info: Value = serde_json::from_str(first_line.trim()).unwrap();
    let key_service_endpoint = stand_in_info["endpoint"].as_str().unwrap().to_owned();
    let node_pub_hex = stand_in_info["keys"][0]["public"]
        .as_str()
        .unwrap()
        .to_owned();

    let rng = SystemRandom::new();
    let oidc_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let oidc_kp = Ed25519KeyPair::from_pkcs8(oidc_pkcs8.as_ref()).unwrap();
    let edge_keys = json!({
        "keys": [{
            "alg": "EdDSA",
            "crv": "Ed25519",
            "kid": "oidc-live-1",
            "kty": "OKP",
            "use": "sig",
            "x": base64url_encode(oidc_kp.public_key().as_ref()),
        }]
    });
    let gate_rules = json!({
        "classes": {
            "docs/readme.md": 0,
            "installation.yaml": 3,
            "tombstones.yaml": 3
        },
        "names": {
            "evidenz.code.approved": "int"
        },
        "required": {
            "code": ["code-peer-approvals"]
        },
        "rules": [
            {
                "gilt": "art == \"code\"",
                "meldung": "class 3 changes require at least two non-author approvals; class 0-2 changes require at least one",
                "name": "code-peer-approvals",
                "regel": "evidenz.code.approved >= 1 && (klasse < 3 || evidenz.code.approved >= 2)"
            }
        ]
    });
    let keys_list = json!({
        "keys": [
            {
                "from": "1970-01-01T00:00:00Z",
                "id": "node-1",
                "kinds": ["gate", "checkpoint", "report"],
                "public": node_pub_hex,
                "scheme": "ed25519"
            }
        ]
    });
    let cell_key_list =
        Arc::new(CellKeyList::from_json_bytes(&serde_json::to_vec(&keys_list).unwrap()).unwrap());

    let build_node_input = |repos: &[&str], forge_oidc: Value, extra_static_token: Option<&str>| {
        let mut forge_obj = serde_json::Map::new();
        forge_obj.insert("repositories".into(), json!(repos));
        forge_obj.insert("endpoint".into(), json!(forgejo_endpoint));
        forge_obj.insert("name".into(), json!(forgejo_name));
        forge_obj.insert("bundle".into(), json!(ca_bundle.to_str().unwrap()));
        forge_obj.insert("oidc".into(), forge_oidc);
        if let Some(tok_path) = extra_static_token {
            forge_obj.insert("token".into(), json!(tok_path));
        }
        json!({
            "authority": { "capabilities": [], "rows": [] },
            "calls": [
                {
                    "call": "gate",
                    "capability": "",
                    "object_type": "code",
                    "subject": controller_sub
                }
            ],
            "chains": {
                "budget": "budget/{task}",
                "evidence": "evidenz/{factory}",
                "hold": "hold/{factory}/{id}",
                "install": "installation",
                "lease": "lease/{factory}/{id}",
                "mode": "modus/{factory}",
                "pointer": "zeiger/{factory}/{stream}/{capability}/{major}",
                "reservation": "reservierung/{factory}/{task}",
                "run": "ausfuehrung/{factory}/{stream}/{capability}/{run}",
                "scope": "bereich/{factory}",
                "stream": "stream/{factory}/{stream}",
                "task": "c-{capability}",
                "usage": "verbrauch/{factory}/{task}"
            },
            "usage_kinds": {
                "host_cpu": "mcpu-s",
                "host_mem": "mib-s"
            },
            "reservation_deadline": 60000,
            "edge": {
                "audience": "nexus-kernel",
                "digest": canonical_sha256_ref(&edge_keys),
                "issuer": "https://id.example.org/realms/ws-live",
                "keys": edge_keys
            },
            "forge": Value::Object(forge_obj),
            "workloads": {
                "trust_domain": trust_domain,
                "bundle": spiffe_bundle_path.to_str().unwrap(),
                "certificate": kernel_cert_path.to_str().unwrap(),
                "key": kernel_key_path.to_str().unwrap()
            },
            "spiffe_id": kernel_spiffe_id,
            "gate": {
                "digest": canonical_sha256_ref(&gate_rules),
                "rules": gate_rules
            },
            "key_service": {
                "endpoint": key_service_endpoint,
                "key": "node-1"
            },
            "keys": {
                "digest": canonical_sha256_ref(&keys_list),
                "list": keys_list
            },
            "latch": { "failures": 3, "window": 90000 },
            "origin": "acme.example.org/journal",
            "watch": { "baseline": 500, "runs": 3 }
        })
    };

    let spawn_kernel_and_client = |label: &str, node_input: Value| {
        let input_path = tmp.path().join(format!("{label}-input.json"));
        fs::write(&input_path, serde_json::to_vec_pretty(&node_input).unwrap()).unwrap();
        let port = {
            let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let listen_addr = format!("127.0.0.1:{port}");
        let stderr_path = tmp.path().join(format!("{label}.stderr"));
        let stderr_file = fs::File::create(&stderr_path).unwrap();
        let guard = ChildGuard::new(
            Command::new(&kernel_node_bin)
                .env("NEXUS_NODE_LISTEN", &listen_addr)
                .env("NEXUS_NODE_INPUT", &input_path)
                .env_remove("NEXUS_NODE_DATABASE")
                .env_remove("NEXUS_NODE_BLOBS_S3_BUCKET")
                .stdout(Stdio::null())
                .stderr(Stdio::from(stderr_file))
                .spawn()
                .expect("spawn kernel-node"),
        );
        (guard, listen_addr, stderr_path)
    };

    let make_gate_client = |listen_addr: &str| {
        let ctrl_mtls_cfg = SpiffeMtlsConfig::new(
            ctrl_cert_path.clone(),
            ctrl_key_path.clone(),
            ctrl_bundle_path.clone(),
            controller_sub,
            kernel_spiffe_id,
        )
        .unwrap();
        let ctrl_transport = HttpKernelTransport::from_config(
            &KernelTransportConfig::spiffe_mtls(
                format!("https://{listen_addr}"),
                ctrl_mtls_cfg,
                Duration::from_secs(10),
            )
            .unwrap(),
        )
        .unwrap();
        HttpKernelGateClient::from_transport(ctrl_transport, Arc::clone(&cell_key_list)).unwrap()
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        * 1000;

    // 3. Positive 1 & 2: real `kernel-node` using `forge.oidc` (ZERO static PAT!) evaluates:
    //    - Reviewed PR -> `open: true`, `class: 2`, valid Ed25519 receipt.
    //    - Unreviewed PR -> `open: false`, `code-peer-approvals` = `verletzt`.
    {
        let input_ok = build_node_input(
            &[repo_slug.as_str()],
            json!({
                "token_endpoint": token_endpoint,
                "client_id": kernel_client_id,
                "assertion_file": kernel_sa_jwt_file.to_str().unwrap(),
                "bundle": ca_bundle.to_str().unwrap(),
                "scope": kernel_oidc_scope,
            }),
            None,
        );
        let (_kn, listen_addr, stderr_path) = spawn_kernel_and_client("k6-ok", input_ok);
        let mut ready = false;
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            ready,
            "k6-ok kernel-node did not start; stderr: {}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );

        let gate_client = make_gate_client(&listen_addr);
        let req_approved = CodeGateRequest::new(
            "acme",
            "harbor",
            "betrieb/harbor",
            vec!["streams/harbor-note.yaml".to_owned()],
            CodeChangeBody {
                repository: repo_slug.clone(),
                pull_request: approved_pr,
                base_sha: approved_base_sha.clone(),
                head_sha: approved_head_sha.clone(),
            },
            now_ms,
        );
        let resp_approved = gate_client.evaluate_code_gate(&req_approved).await.unwrap();
        assert!(
            resp_approved.open,
            "approved PR #{approved_pr} must open via K6 OIDC Bearer JWT, got: {resp_approved:?} (stderr: {})",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        assert_eq!(resp_approved.class, 2);
        println!(
            "LIVE_K6_OIDC_GATE_OPEN pr={approved_pr} open={} class={} seq={}",
            resp_approved.open, resp_approved.class, resp_approved.chain_seq
        );

        let req_unreviewed = CodeGateRequest::new(
            "acme",
            "harbor",
            "betrieb/harbor",
            vec!["streams/harbor-unreviewed.yaml".to_owned()],
            CodeChangeBody {
                repository: repo_slug.clone(),
                pull_request: unreviewed_pr,
                base_sha: unreviewed_base_sha,
                head_sha: unreviewed_head_sha,
            },
            now_ms + 1,
        );
        let resp_unreviewed = gate_client
            .evaluate_code_gate(&req_unreviewed)
            .await
            .unwrap();
        assert!(
            !resp_unreviewed.open,
            "unreviewed PR #{unreviewed_pr} must close via K6 OIDC Bearer JWT, got: {resp_unreviewed:?}"
        );
        assert!(
            resp_unreviewed
                .results
                .iter()
                .any(|r| r.rule == "code-peer-approvals" && r.outcome == "verletzt"),
            "expected code-peer-approvals=verletzt for unreviewed PR, got: {:?}",
            resp_unreviewed.results
        );
        println!(
            "LIVE_K6_OIDC_GATE_UNREVIEWED_CLOSED pr={unreviewed_pr} open={} rule=code-peer-approvals outcome=verletzt",
            resp_unreviewed.open
        );
    }

    let decode_jwt_payload_claims = |jwt: &str| -> Value {
        let payload_b64 = jwt
            .split('.')
            .nth(1)
            .expect("JWT must have payload segment");
        let trimmed = payload_b64.trim_end_matches('=');
        let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
        let mut buf: u32 = 0;
        let mut bits: u8 = 0;
        for b in trimmed.bytes() {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                other => panic!("unexpected base64url byte {other}"),
            };
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
            }
        }
        serde_json::from_slice(&out).expect("JWT payload must be valid JSON")
    };

    // 4. Negative 1 (read-only least-privilege): verify K6's token carries expected single `aud` +
    //    `azp = nexus-kernel` and is REJECTED with HTTP 403 when attempting to POST a commit status.
    {
        let k6_provider = OidcClientAssertionTokenProvider::new(
            &token_endpoint,
            &kernel_client_id,
            Some(kernel_oidc_scope.clone()),
            kernel_sa_jwt_file.clone(),
            Some(ca_bundle.clone()),
            false,
        )
        .unwrap();
        let k6_jwt = k6_provider.fetch_bearer_token().await.unwrap();
        assert_eq!(
            k6_jwt.expose().split('.').count(),
            3,
            "K6 OIDC access token must be a JWT"
        );
        let claims = decode_jwt_payload_claims(k6_jwt.expose());
        assert_eq!(
            claims.get("aud").and_then(Value::as_str),
            Some(kernel_expected_aud.as_str()),
            "K6 OIDC JWT must carry exact single-value AuthorizedIntegration aud"
        );
        assert_eq!(
            claims.get("azp").and_then(Value::as_str),
            Some(kernel_client_id.as_str()),
            "K6 OIDC JWT must carry expected azp"
        );

        let tls_cfg = build_https_client_config_from_ca_bundle(&ca_bundle).unwrap();
        let parsed_fg = ParsedHttpUrl::parse(&forgejo_api_url, "apiUrl", false).unwrap();
        let write_path = format!(
            "{}/repos/{}/statuses/{}",
            parsed_fg.base_path, repo_slug, approved_head_sha
        );
        let auth_hdr = format!("Bearer {}", k6_jwt.expose());
        let body = br#"{"state":"success","context":"k6-write-probe","description":"must fail"}"#;
        let req_bytes = build_http1_request(
            "POST",
            &write_path,
            &parsed_fg.host_header(),
            &[
                ("Authorization", auth_hdr.as_str()),
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            Some(body),
        )
        .unwrap();
        let write_resp = http1_roundtrip_tls(
            &parsed_fg.connect_addr(),
            tls_cfg,
            ServerName::try_from(parsed_fg.host.clone()).unwrap(),
            &req_bytes,
            Duration::from_secs(10),
            256 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(
            write_resp.status_code, 403,
            "read-only K6 AuthorizedIntegration token must be refused with 403 on status POST, got {}",
            write_resp.status_code
        );
        println!("LIVE_K6_OIDC_READ_ONLY_ENFORCED status_post=403");
    }

    // 5. Negative 2 (`--claim-eq azp=nexus-kernel` through real `kernel-node`): prove `wrong-client`
    //    succeeds at Keycloak and receives a JWT carrying valid `aud == kernel_expected_aud` and
    //    `azp == wrong-client`, then prove `kernel-node` fails closed with `code/facts-invalid`.
    {
        let wrong_provider = OidcClientAssertionTokenProvider::new(
            &token_endpoint,
            &wrong_client_id,
            Some(kernel_oidc_scope.clone()),
            wrong_sa_jwt_file.clone(),
            Some(ca_bundle.clone()),
            false,
        )
        .unwrap();
        let wrong_jwt = wrong_provider.fetch_bearer_token().await.unwrap();
        let wrong_claims = decode_jwt_payload_claims(wrong_jwt.expose());
        assert_eq!(
            wrong_claims.get("aud").and_then(Value::as_str),
            Some(kernel_expected_aud.as_str()),
            "wrong-client OIDC JWT must carry exact matching AuthorizedIntegration aud"
        );
        assert_eq!(
            wrong_claims.get("azp").and_then(Value::as_str),
            Some(wrong_client_id.as_str()),
            "wrong-client OIDC JWT must carry wrong azp"
        );
        assert_ne!(
            wrong_client_id, kernel_client_id,
            "wrong-client must be distinct from nexus-kernel"
        );

        let input_wrong_azp = build_node_input(
            &[repo_slug.as_str()],
            json!({
                "token_endpoint": token_endpoint,
                "client_id": wrong_client_id,
                "assertion_file": wrong_sa_jwt_file.to_str().unwrap(),
                "bundle": ca_bundle.to_str().unwrap(),
                "scope": kernel_oidc_scope,
            }),
            None,
        );
        let (_kn, listen_addr, stderr_path) =
            spawn_kernel_and_client("k6-wrong-azp", input_wrong_azp);
        let mut ready = false;
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            ready,
            "k6-wrong-azp kernel-node did not start; stderr: {}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        let gate_client = make_gate_client(&listen_addr);
        let req = CodeGateRequest::new(
            "acme",
            "harbor",
            "betrieb/harbor",
            vec!["streams/harbor-note.yaml".to_owned()],
            CodeChangeBody {
                repository: repo_slug.clone(),
                pull_request: approved_pr,
                base_sha: approved_base_sha,
                head_sha: approved_head_sha,
            },
            now_ms + 2,
        );
        let resp = gate_client.evaluate_code_gate(&req).await.unwrap();
        assert!(!resp.open, "wrong azp must never open Gate, got: {resp:?}");
        assert!(
            resp.results.iter().any(|r| r.rule == "code"
                && r.outcome == "verletzt"
                && r.message == "facts-invalid"),
            "wrong azp must fail closed with code/facts-invalid, got: {:?}",
            resp.results
        );
        println!(
            "LIVE_K6_OIDC_WRONG_AZP_REFUSED open={} rule=code outcome=verletzt message=facts-invalid",
            resp.open
        );
    }

    // 6. Negative 3 (`--repo` confinement through real `kernel-node`): even when `other-secret` is
    //    listed in `forge.repositories`, `nexus-kernel` is a repo collaborator, AND the PR has an
    //    official non-author approval, Forgejo's AuthorizedIntegration `--repo` confinement denies
    //    access (404) -> Gate fails closed with `open: false` and `code` / `facts-invalid`.
    {
        let input_cross_repo = build_node_input(
            &[repo_slug.as_str(), forbidden_repo_slug.as_str()],
            json!({
                "token_endpoint": token_endpoint,
                "client_id": kernel_client_id,
                "assertion_file": kernel_sa_jwt_file.to_str().unwrap(),
                "bundle": ca_bundle.to_str().unwrap(),
                "scope": kernel_oidc_scope,
            }),
            None,
        );
        let (_kn, listen_addr, stderr_path) =
            spawn_kernel_and_client("k6-cross-repo", input_cross_repo);
        let mut ready = false;
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            ready,
            "k6-cross-repo kernel-node did not start; stderr: {}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        let gate_client = make_gate_client(&listen_addr);
        let req = CodeGateRequest::new(
            "acme",
            "harbor",
            "betrieb/harbor",
            vec!["secret.txt".to_owned()],
            CodeChangeBody {
                repository: forbidden_repo_slug,
                pull_request: forbidden_pr,
                base_sha: forbidden_base_sha,
                head_sha: forbidden_head_sha,
            },
            now_ms + 3,
        );
        let resp = gate_client.evaluate_code_gate(&req).await.unwrap();
        assert!(
            !resp.open,
            "cross-repo PR outside AuthorizedIntegration --repo must never open Gate, got: {resp:?}"
        );
        assert!(
            resp.results.iter().any(|r| r.rule == "code"
                && r.outcome == "verletzt"
                && r.message == "facts-invalid"),
            "cross-repo PR must fail closed with code/facts-invalid, got: {:?}",
            resp.results
        );
        println!(
            "LIVE_K6_OIDC_CROSS_REPO_REFUSED open={} rule=code outcome=verletzt message=facts-invalid",
            resp.open
        );
    }

    // 7. Negative 4 & 5: real `kernel-node` fails closed at startup (bounded timeout + explicit
    //    `forge` config refusal on stderr) on forbidden admin scopes (`kc-admin-api`,
    //    `realm-management`) AND on mixing `forge.token` + `forge.oidc`.
    let dummy_static_tok = tmp.path().join("static-tok");
    fs::write(&dummy_static_tok, "not-a-real-token\n").unwrap();
    for (label, bad_input) in [
        (
            "bad-scope-kc-admin",
            build_node_input(
                &[repo_slug.as_str()],
                json!({
                    "token_endpoint": token_endpoint,
                    "client_id": kernel_client_id,
                    "assertion_file": kernel_sa_jwt_file.to_str().unwrap(),
                    "bundle": ca_bundle.to_str().unwrap(),
                    "scope": "kc-admin-api",
                }),
                None,
            ),
        ),
        (
            "bad-scope-realm-mgmt",
            build_node_input(
                &[repo_slug.as_str()],
                json!({
                    "token_endpoint": token_endpoint,
                    "client_id": kernel_client_id,
                    "assertion_file": kernel_sa_jwt_file.to_str().unwrap(),
                    "bundle": ca_bundle.to_str().unwrap(),
                    "scope": "realm-management",
                }),
                None,
            ),
        ),
        (
            "bad-mixed-token-and-oidc",
            build_node_input(
                &[repo_slug.as_str()],
                json!({
                    "token_endpoint": token_endpoint,
                    "client_id": kernel_client_id,
                    "assertion_file": kernel_sa_jwt_file.to_str().unwrap(),
                    "bundle": ca_bundle.to_str().unwrap(),
                    "scope": kernel_oidc_scope,
                }),
                Some(dummy_static_tok.to_str().unwrap()),
            ),
        ),
    ] {
        let input_path = tmp.path().join(format!("{label}.json"));
        fs::write(&input_path, serde_json::to_vec_pretty(&bad_input).unwrap()).unwrap();
        let port = {
            let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let stderr_path = tmp.path().join(format!("{label}.stderr"));
        let stderr_file = fs::File::create(&stderr_path).unwrap();
        let mut child = Command::new(&kernel_node_bin)
            .env("NEXUS_NODE_LISTEN", format!("127.0.0.1:{port}"))
            .env("NEXUS_NODE_INPUT", &input_path)
            .env_remove("NEXUS_NODE_DATABASE")
            .env_remove("NEXUS_NODE_BLOBS_S3_BUCKET")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn kernel-node for negative startup test");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().expect("poll kernel-node exit") {
                break st;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "kernel-node hung past 5s instead of refusing invalid config at startup for {label}"
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(
            !status.success(),
            "kernel-node must exit non-zero for {label}, got success"
        );
        let err_str = fs::read_to_string(&stderr_path).unwrap_or_default();
        assert!(
            err_str.contains("forge") && err_str.to_ascii_lowercase().contains("config"),
            "expected forge config startup refusal on stderr for {label}, got: {err_str}"
        );
        println!("LIVE_K6_OIDC_STARTUP_REFUSED case={label}");
    }
}

// ---------------------------------------------------------------------------
// Test: `#216` / `nexus_v2#350` `body.genesis` wire contract & strict PR parser
// ---------------------------------------------------------------------------

#[test]
fn authority_gate_genesis_attestation_parser_and_wire_contract_parity() {
    let sig1 = "a".repeat(128);
    let sig2 = "b".repeat(128);
    let before = format!("sha256:{}", "1".repeat(64));
    let after = format!("sha256:{}", "2".repeat(64));

    // 1. Fenced `nexus-authority-genesis-v1` block inside normal prose (LF and CRLF) parses cleanly.
    let fenced_body = format!(
        "One-time identity genesis PR.\r\n\r\n```nexus-authority-genesis-v1\r\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-sec-1\",\"sig\":\"{sig1}\"}},{{\"key\":\"ka-ops-1\",\"sig\":\"{sig2}\"}}]}}\r\n```\r\n\r\nSigned offline.\r\n"
    );
    let parsed = parse_genesis_attestation_from_pr_body(&fenced_body)
        .unwrap()
        .expect("must parse fenced genesis block");
    assert_eq!(parsed.expires_at, 1_795_496_900_000);
    assert_eq!(parsed.signatures.len(), 2);
    assert_eq!(parsed.signatures[0].key, "ka-sec-1");
    assert_eq!(parsed.signatures[1].key, "ka-ops-1");

    // 2. Standalone raw JSON PR body (both direct and `{"genesis": ...}` wrapper) parses identically.
    let raw_direct = format!(
        r#"{{"expires_at":1795496900000,"signatures":[{{"key":"ka-sec-1","sig":"{sig1}"}},{{"key":"ka-ops-1","sig":"{sig2}"}}]}}"#
    );
    assert_eq!(
        parse_genesis_attestation_from_pr_body(&raw_direct).unwrap(),
        Some(parsed.clone())
    );
    let raw_wrapped = format!(r#"{{"genesis":{raw_direct}}}"#);
    assert_eq!(
        parse_genesis_attestation_from_pr_body(&raw_wrapped).unwrap(),
        Some(parsed.clone())
    );

    // 3. Normal non-genesis PR descriptions — including `nexus-authority-approval-v1` fenced and
    //    raw JSON author approvals read directly by `kernel-node/src/forge.rs`, plus genesis
    //    examples nested inside a 4-backtick documentation block — MUST return `Ok(None)`.
    let approval_fenced = format!(
        "Routine authority PR.\n\n```nexus-authority-approval-v1\n{{\"account\":\"acc-1\",\"key\":\"k1\",\"expires_at\":1795496900000,\"sig\":\"{sig1}\"}}\n```\n"
    );
    let approval_raw =
        format!(r#"{{"account":"acc-1","key":"k1","expires_at":1795496900000,"sig":"{sig1}"}}"#);
    let docs_nested = format!(
        "Example docs:\n\n````markdown\n```nexus-authority-genesis-v1\n{raw_direct}\n```\n````\n"
    );
    for benign in [
        "",
        "Regular PR description with no attestation.",
        &approval_fenced,
        &approval_raw,
        &docs_nested,
        "```yaml\nkey: value\n```\n",
    ] {
        assert_eq!(
            parse_genesis_attestation_from_pr_body(benign).unwrap(),
            None,
            "benign PR body must return Ok(None): {benign:?}"
        );
    }

    // 4. Coexistence: PR body carrying BOTH `nexus-authority-approval-v1` and
    //    `nexus-authority-genesis-v1` extracts the genesis attestation cleanly.
    let both = format!("{approval_fenced}\n{fenced_body}");
    assert_eq!(
        parse_genesis_attestation_from_pr_body(&both).unwrap(),
        Some(parsed.clone())
    );

    // 5. Fail-closed negative matrix: every malformed, duplicate, unterminated, duplicate-key,
    //    unknown-field, bad-hex, empty-sig, or unsupported genesis block MUST return
    //    `Err(KernelGateError::InvalidGenesisAttestation { .. })`.
    let oversized_sig_block = format!(
        "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"{}\",\"sig\":\"{sig1}\"}}]}}\n```",
        "k".repeat(70_000)
    );
    let too_many_sigs = {
        let items: Vec<String> = (0..65)
            .map(|i| format!(r#"{{"key":"ka-{i}","sig":"{sig1}"}}"#))
            .collect();
        format!(
            "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{}]}}\n```",
            items.join(",")
        )
    };
    let bad_bodies: &[(&str, String)] = &[
        (
            "malformed-json",
            "```nexus-authority-genesis-v1\n{not-json}\n```".to_owned(),
        ),
        (
            "duplicate-json-key",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":100,\"expires_at\":200,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}}]}}\n```"
            ),
        ),
        (
            "float-expires-at",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900.5,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}}]}}\n```"
            ),
        ),
        (
            "zero-expires-at",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":0,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}}]}}\n```"
            ),
        ),
        (
            "extra-top-level-field",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}}],\"extra\":1}}\n```"
            ),
        ),
        (
            "extra-sig-field",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\",\"extra\":1}}]}}\n```"
            ),
        ),
        (
            "empty-signatures",
            "```nexus-authority-genesis-v1\n{\"expires_at\":1795496900000,\"signatures\":[]}\n```"
                .to_owned(),
        ),
        (
            "duplicate-signer-key",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}},{{\"key\":\"ka-1\",\"sig\":\"{sig2}\"}}]}}\n```"
            ),
        ),
        (
            "uppercase-sig-hex",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{}\"}}]}}\n```",
                "A".repeat(128)
            ),
        ),
        (
            "short-sig-hex",
            "```nexus-authority-genesis-v1\n{\"expires_at\":1795496900000,\"signatures\":[{\"key\":\"ka-1\",\"sig\":\"abcd\"}]}\n```"
                .to_owned(),
        ),
        (
            "unterminated-fence",
            format!(
                "```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-1\",\"sig\":\"{sig1}\"}}]}}"
            ),
        ),
        ("multiple-fences", format!("{fenced_body}\n{fenced_body}")),
        (
            "typo-fence-v2",
            format!("```nexus-authority-genesis-v2\n{raw_direct}\n```"),
        ),
        (
            "single-line-fence",
            format!("```nexus-authority-genesis-v1 {raw_direct}```"),
        ),
        (
            "tilde-fence",
            format!("~~~nexus-authority-genesis-v1\n{raw_direct}\n~~~"),
        ),
        (
            "raw-wrapper-extra-field",
            format!(r#"{{"genesis":{raw_direct},"extra":true}}"#),
        ),
        (
            "malformed-raw-genesis-json",
            r#"{"expires_at":1795496900000,"signatures":[broken]}"#.to_owned(),
        ),
        ("oversized-block", oversized_sig_block),
        ("too-many-signatures", too_many_sigs),
    ];
    for (label, raw_body) in bad_bodies {
        let err = parse_genesis_attestation_from_pr_body(raw_body)
            .expect_err(&format!("case `{label}` must fail closed"));
        assert!(
            matches!(err, KernelGateError::InvalidGenesisAttestation { .. }),
            "case `{label}` expected InvalidGenesisAttestation, got {err:?}"
        );
        assert_eq!(err.code(), "gate-authority-genesis-invalid");
        assert_eq!(err.class(), ErrorClass::Invalid);
    }

    // 6. Wire serialization & `canonical_request_key` parity with `nexus_v2` `key_of`:
    //    - without genesis: exact 6 keys (zero `genesis`, zero `author`)
    //    - with genesis: exact 7 keys (`genesis` with exact `{expires_at, signatures}` matching `parse_genesis_signatures`)
    let base_body = AuthorityChangeBody::from_declaration_repo(
        before.clone(),
        after.clone(),
        "https://git.example.org/Acme-Org/Declarations.git",
        9,
        "a".repeat(40),
        "b".repeat(40),
    )
    .unwrap();
    let plain_val = serde_json::to_value(&base_body).unwrap();
    let plain_keys: BTreeSet<&str> = plain_val
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        plain_keys,
        BTreeSet::from([
            "after",
            "base_sha",
            "before",
            "head_sha",
            "pull_request",
            "repository"
        ])
    );

    let gen_body = base_body.with_optional_genesis(Some(parsed)).unwrap();
    let gen_req = AuthorityGateRequest::new(
        "acme",
        "acme-eu",
        "betrieb",
        vec!["kernel/enterprise.generated.yaml".to_owned()],
        gen_body,
        1_795_496_810_479,
    );
    gen_req.validate().unwrap();
    let gen_val = serde_json::to_value(&gen_req).unwrap();
    assert_eq!(gen_val["kind"], GATE_KIND_AUTHORITY);
    let body_obj = gen_val["body"].as_object().unwrap();
    let gen_body_keys: BTreeSet<&str> = body_obj.keys().map(String::as_str).collect();
    assert_eq!(
        gen_body_keys,
        BTreeSet::from([
            "after",
            "base_sha",
            "before",
            "genesis",
            "head_sha",
            "pull_request",
            "repository"
        ])
    );
    let g_obj = body_obj["genesis"].as_object().unwrap();
    assert_eq!(g_obj.len(), 2);
    assert_eq!(g_obj["expires_at"], json!(1_795_496_900_000u64));
    assert_eq!(g_obj["signatures"].as_array().unwrap().len(), 2);

    let caller = "spiffe://trust.example.org/core/workspace-controller";
    let key = gen_req.canonical_request_key(caller).unwrap();
    let manual = json!({
        "body": {
            "after": after,
            "base_sha": "a".repeat(40),
            "before": before,
            "genesis": {
                "expires_at": 1_795_496_900_000u64,
                "signatures": [
                    {"key": "ka-sec-1", "sig": sig1},
                    {"key": "ka-ops-1", "sig": sig2}
                ]
            },
            "head_sha": "b".repeat(40),
            "pull_request": 9,
            "repository": "Acme-Org/Declarations"
        },
        "caller": caller,
        "evidence": {},
        "factory": "acme",
        "kind": "authority",
        "objects": ["kernel/enterprise.generated.yaml"],
        "stream": "acme-eu",
        "task": "betrieb",
        "time": 1_795_496_810_479u64
    });
    let expected_key = sha256_prefixed_hex(&canonical_json_bytes(&manual).unwrap());
    assert_eq!(key, expected_key);
}

#[tokio::test]
async fn authority_gate_genesis_forwards_over_tls13_spiffe_mtls_and_binds_receipt_key() {
    let dir = TempDirGuard::new("ws8a-auth-genesis-mtls");
    let client_spiffe = "spiffe://trust.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.example.org/core/kernel";
    let pki = EphemeralSpiffePki::generate("spiffe-ca-genesis", kern_spiffe, client_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(dir.path());

    let rng = SystemRandom::new();
    let gate_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let gate_kp = Ed25519KeyPair::from_pkcs8(gate_pkcs8.as_ref()).unwrap();
    let key_list_json = serde_json::to_vec(&json!({
        "keys": [{
            "id": "mock-auth-gate-1",
            "scheme": "ed25519",
            "public": encode_lowercase_hex(gate_kp.public_key().as_ref()),
            "kinds": ["gate"],
            "from": "2020-01-01T00:00:00Z"
        }]
    }))
    .unwrap();
    let key_list = Arc::new(CellKeyList::from_json_bytes(&key_list_json).unwrap());

    let server = UnifiedMtlsMockKernel::start(
        pki.build_tls13_mtls_server_config(),
        client_spiffe,
        gate_pkcs8.as_ref().to_vec(),
    )
    .await;

    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, client_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );
    let transport =
        HttpKernelTransport::spiffe_mtls(&server.base_url(), mtls, Duration::from_secs(5)).unwrap();
    let gate_client = HttpKernelGateClient::from_transport(transport, key_list).unwrap();

    let genesis = AuthorityGenesisAttestation {
        expires_at: 1_795_496_900_000,
        signatures: vec![
            AuthorityGenesisSignature {
                key: "ka-sec-1".to_owned(),
                sig: "a".repeat(128),
            },
            AuthorityGenesisSignature {
                key: "ka-ops-1".to_owned(),
                sig: "b".repeat(128),
            },
        ],
    };
    let auth_body = AuthorityChangeBody::from_declaration_repo(
        format!("sha256:{}", "1".repeat(64)),
        format!("sha256:{}", "2".repeat(64)),
        "acme/declarations",
        17,
        "c".repeat(40),
        "d".repeat(40),
    )
    .unwrap()
    .with_optional_genesis(Some(genesis.clone()))
    .unwrap();
    let req = AuthorityGateRequest::new(
        "acme",
        "acme-eu",
        "betrieb",
        vec!["kernel/enterprise.generated.yaml".to_owned()],
        auth_body.clone(),
        1_795_496_810_479,
    );

    let resp = gate_client.evaluate_authority_gate(&req).await.unwrap();
    assert!(resp.open);

    // Verify exact `body.genesis` arrived over TLS 1.3 SPIFFE mTLS with zero Authorization header.
    let recorded = server.calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].path, "/v1/gate");
    assert!(!recorded[0].headers.contains_key("authorization"));
    assert_eq!(recorded[0].body["kind"], "authority");
    assert_eq!(
        recorded[0].body["body"]["genesis"],
        serde_json::to_value(&genesis).unwrap()
    );

    // Receipt whose `key` omitted `body.genesis` MUST be rejected with ReceiptKeyMismatch!
    let replay_req = AuthorityGateRequest::new(
        "acme",
        "replayed-genesis-b",
        "betrieb",
        vec!["kernel/enterprise.generated.yaml".to_owned()],
        auth_body,
        1_795_496_810_480,
    );
    let replay_err = gate_client
        .evaluate_authority_gate(&replay_req)
        .await
        .unwrap_err();
    assert!(
        matches!(replay_err, KernelGateError::ReceiptKeyMismatch),
        "receipt omitting body.genesis from request key must fail closed: {replay_err:?}"
    );

    server.shutdown().await;
}
