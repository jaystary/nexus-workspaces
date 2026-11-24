//! Feature: WS8a
//!
//! Pull-request kernel Gate (`kind: "code"`) client, file-reloading SPIFFE X.509 mTLS loader, and
//! fail-closed PR Gate evaluation pipeline (`SPEC.md` §§4.6, 7.2, 8.1–8.3, 10.2, 11; `K2`, `K6`,
//! `K7`, `W35`, `W41`).

pub mod client;
pub mod mtls;
pub mod pipeline;

pub use client::{
    CellKeyEntry, CellKeyKind, CellKeyList, CodeChangeBody, CodeGateRequest, CodeGateResponse,
    DEFAULT_KERNEL_GATE_TIMEOUT, FACT_BLOCK_DOMAIN, GATE_ENDPOINT_PATH, GATE_KIND_CODE,
    GATE_ROUTE_NAME, GateRuleResult, HttpKernelGateClient, KernelGateClient, KernelGateError,
    MAX_KERNEL_GATE_RESPONSE_BYTES, MtlsHttpKernelGateClient, SignedFactBlock,
    compute_fact_block_digest, sign_fact_block, verify_fact_block_signature,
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
    WebhookSecretSourceConfig, start_git_gate_webhook_server, stop_webhook_server,
    validate_declaration_trees,
};
