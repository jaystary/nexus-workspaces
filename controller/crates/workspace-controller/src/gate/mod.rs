//! Feature: WS8a, WS-ENT-2
//!
//! Pull-request kernel Gate (`kind: "code"` and `kind: "authority"`), authority blob publish
//! (`POST /v1/publish`), `Application/kernel` sync watcher, file-reloading SPIFFE X.509 mTLS
//! loader, and fail-closed PR Gate evaluation pipeline (`SPEC.md` §§4.6, 5.6, 7.2, 8.1–8.4, 10.2,
//! 11; `K2`, `K6`, `K7`, `W35`, `W41`).

pub mod client;
pub mod kernel_watch;
pub mod mtls;
pub mod pipeline;

pub use client::{
    AuthorityChangeBody, AuthorityGateRequest, AuthorityGenesisAttestation,
    AuthorityGenesisSignature, CellKeyEntry, CellKeyKind, CellKeyList, CodeChangeBody,
    CodeGateRequest, CodeGateResponse, DEFAULT_KERNEL_GATE_TIMEOUT, GATE_ENDPOINT_PATH,
    GATE_KIND_AUTHORITY, GATE_KIND_CODE, GATE_ROUTE_NAME, GENESIS_ATTESTATION_FENCE,
    GateRuleResult, HttpKernelGateClient, KernelGateClient, KernelGateError,
    MAX_KERNEL_GATE_RESPONSE_BYTES, MtlsHttpKernelGateClient, PARTITION_COSIGN_ATTESTATION_FENCE,
    PARTITION_COSIGN_DOMAIN_PREFIX, PUBLISH_ENDPOINT_PATH, PUBLISH_ROUTE_NAME,
    PartitionCosignAttestation, PartitionCosignSignature, PartitionCosignVerificationOutcome,
    PublishRequest, PublishResponse, compute_s2_policy_digest, encode_standard_base64,
    parse_genesis_attestation_from_pr_body, parse_partition_cosign_attestations_from_pr_body,
    partition_cosign_signing_bytes, sha256_prefixed_hex, verify_partition_cosign_attestations,
};
pub use kernel_watch::{
    KERNEL_APPLICATION_NAME, KernelAppObservation, KernelAppSyncTracker, LeaderCheckFn,
    observe_kernel_application, spawn_kernel_application_watcher,
    spawn_kernel_application_watcher_with_callback,
    spawn_kernel_application_watcher_with_callback_and_leader,
    spawn_kernel_application_watcher_with_leader,
};
pub use mtls::{
    AsyncTlsClientStream, AsyncTlsServerStream, Http1Error, Http1Response,
    MAX_HTTP_RESPONSE_HEADER_BYTES, MAX_TLS_PEM_FILE_BYTES, MtlsError, ReloadingSpiffeClientConfig,
    SpiffeMtlsConfig, build_http1_request, build_https_client_config_from_ca_bundle,
    extract_uri_sans_from_x509_der, http1_roundtrip_plain, http1_roundtrip_tls,
    verify_exact_spiffe_uri_san,
};
pub use pipeline::{
    DisabledQuiesceClient, FailClosedPreGateHook, GitGateRuntimeConfig, GitTokenSourceConfig,
    KernelGateEndpointConfig, LivePreGateHook, PipelineError, PrGateOutcome, PrGatePipeline,
    PreGateHook, PreGateTransitionRequirements, QuiescePreGateVerifier, StandaloneNoKernel,
    WebhookSecretSourceConfig, start_git_gate_webhook_server,
    start_git_gate_webhook_server_with_kernel_watch,
    start_git_gate_webhook_server_with_kernel_watch_and_leader,
    start_git_gate_webhook_server_with_kernel_watch_leader_and_revocation_hub, stop_webhook_server,
    validate_declaration_trees,
};
