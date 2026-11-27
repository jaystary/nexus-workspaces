//! Dedicated non-stream scheduler model and Layer-2 kernel overlay renderer (`SPEC.md` §8.6).
//!
//! Feature: WS-ENT-3
//!
//! Renders deterministic Layer-2 `installationCalls` (`inbound`) and
//! `installationAuthority.start[]` rows from `installation.core.schedulers[]`, while keeping
//! Layer-1 `declarations.calls` and `declarations.authority` strictly closed against `spiffe://`
//! subjects (`W2`) and refusing Stream SVIDs on `POST /v1/inbound` (`403 stream-denied`).

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::SCHEDULER_NAMESPACE_PREFIX;
use crate::WORKSPACE_SCHEMA_VERSION;
use crate::adapter::{AdapterResourceSpec, AdapterResourcesSpec};
use crate::declarations::{CoreSpec, K8sToleration, TreeSide, ValidationFinding};
use crate::quantities::{
    CpuMillicores, ExactBytes, has_non_zero_sha256_digest, is_pinned_image_ref, is_scheduler_name,
    spiffe_path, spiffe_trust_domain,
};
use crate::strict_yaml::{SpanMap, join_pointer};
use serde_json::{Map, Value};

/// Fixed filename for a scheduler's runtime declaration inside `schedulers/<name>/` (`SPEC.md` §8.6).
pub const SCHEDULER_YAML_FILENAME: &str = "scheduler.yaml";

/// Installation-agnostic Gate object key emitted for changed `schedulers/<name>/scheduler.yaml`
/// paths (`SPEC.md` §8.6, mirroring `ADAPTER_YAML_GATE_OBJECT_KEY`).
pub const SCHEDULER_YAML_GATE_OBJECT_KEY: &str = "schedulers/*/scheduler.yaml";

/// Hard byte ceiling on the serialized `ConfigMap/workspace-scheduler-kernel-overlay` JSON payload
/// (`512 KiB`), leaving >500 KiB headroom below Kubernetes' `1 MiB` ConfigMap/etcd limit (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_KERNEL_OVERLAY_BYTES: usize = 524_288;

/// Maximum per-scheduler CPU quantity (`1_000_000_000m` = `1_000_000` cores), keeping Helm `int64`
/// quota arithmetic strictly overflow-free across all replica counts (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_CPU_MILLICORES: u128 = 1_000_000_000;

/// Maximum per-scheduler memory/ephemeral-storage quantity (`1 TiB` = `1024 GiB`), keeping Helm
/// `int64` quota arithmetic strictly overflow-free across all replica counts (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_BYTES: u128 = 1_099_511_627_776;

/// Parses a whole-integer `Ki`/`Mi`/`Gi` byte quantity (`^[1-9][0-9]*(?:Ki|Mi|Gi)$`, `3..=32` chars,
/// `<= MAX_SCHEDULER_BYTES`) matching `schemas/scheduler.schema.json` and `charts/scheduler` identically
/// so sub-byte rounding inversions and signed `int64` quota overflow are impossible (`SPEC.md` §8.6).
fn parse_scheduler_whole_bytes(raw: &str) -> Option<ExactBytes> {
    if raw.len() < 3 || raw.len() > 32 {
        return None;
    }
    let digits = raw
        .strip_suffix("Ki")
        .or_else(|| raw.strip_suffix("Mi"))
        .or_else(|| raw.strip_suffix("Gi"))?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed = ExactBytes::parse(raw).ok()?;
    if parsed.whole_bytes() > MAX_SCHEDULER_BYTES {
        return None;
    }
    Some(parsed)
}

/// Default non-root UID/GID/fsGroup for `Deployment/scheduler` (`SPEC.md` §8.6).
pub const DEFAULT_SCHEDULER_RUN_AS_USER: u16 = 65532;

/// Default poll interval in seconds for `Deployment/scheduler` (`SPEC.md` §8.6).
pub const DEFAULT_SCHEDULER_INTERVAL_SECONDS: u32 = 60;

/// Validated `schedulers/<name>/scheduler.yaml` runtime payload (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerFileSpec {
    pub name: String,
    pub image: String,
    pub replicas: u8,
    pub run_as_user: u16,
    pub interval_seconds: u32,
    pub resources: AdapterResourcesSpec,
}

/// Validated `schedulers/<name>/scheduler.yaml` document (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerFile {
    pub scheduler: SchedulerFileSpec,
}

/// Validates a parsed `schedulers/<expected_name>/scheduler.yaml` document strictly against
/// `schemas/scheduler.schema.json` (`SPEC.md` §8.6, `W2`, `W6`, `W21`, `W38`).
#[must_use]
pub fn validate_scheduler_yaml_value(
    expected_name: &str,
    value: &Value,
    spans: &SpanMap,
    path: &str,
    side: TreeSide,
) -> (Option<SchedulerFile>, Vec<ValidationFinding>) {
    let mut findings = Vec::new();
    let push = |findings: &mut Vec<ValidationFinding>,
                pointer: &str,
                code: &'static str,
                rule_ref: &'static str,
                msg: String| {
        let (line, col) = spans.value_span(pointer);
        findings.push(ValidationFinding::new(
            code, side, path, line, col, rule_ref, msg,
        ));
    };

    let Some(root) = value.as_object() else {
        push(
            &mut findings,
            "",
            "schema-type",
            "schema",
            "`scheduler.yaml` root must be a YAML mapping".to_owned(),
        );
        return (None, findings);
    };

    for key in root.keys() {
        if !matches!(key.as_str(), "schema" | "scheduler") {
            let ptr = join_pointer("", key);
            push(
                &mut findings,
                &ptr,
                "schema-unknown-property",
                "schema",
                format!("unexpected top-level property `{key}` in `scheduler.yaml`"),
            );
        }
    }

    match root.get("schema").and_then(Value::as_str) {
        Some(WORKSPACE_SCHEMA_VERSION) => {}
        Some(other) => push(
            &mut findings,
            "/schema",
            "schema-version",
            "W1",
            format!("unsupported schema `{other}`; expected `{WORKSPACE_SCHEMA_VERSION}`"),
        ),
        None => push(
            &mut findings,
            "/schema",
            "schema-required",
            "W1",
            "missing required `schema: workspaces/v1`".to_owned(),
        ),
    }

    let Some(sched_obj) = root.get("scheduler").and_then(Value::as_object) else {
        push(
            &mut findings,
            "/scheduler",
            "schema-required",
            "schema",
            "missing required `scheduler` mapping".to_owned(),
        );
        return (None, findings);
    };

    for key in sched_obj.keys() {
        if !matches!(
            key.as_str(),
            "name" | "image" | "replicas" | "runAsUser" | "intervalSeconds" | "resources"
        ) {
            let ptr = join_pointer("/scheduler", key);
            push(
                &mut findings,
                &ptr,
                "schema-unknown-property",
                "schema",
                format!("unexpected property `scheduler.{key}` in `scheduler.yaml`"),
            );
        }
    }

    let name = match sched_obj.get("name").and_then(Value::as_str) {
        Some(n) if is_scheduler_name(n) => {
            if n != expected_name {
                push(
                    &mut findings,
                    "/scheduler/name",
                    "scheduler-name-mismatch",
                    "W2",
                    format!(
                        "`scheduler.name` (`{n}`) must match directory name `schedulers/{expected_name}` (`SPEC.md` §8.6)"
                    ),
                );
            }
            Some(n.to_owned())
        }
        Some(n) => {
            push(
                &mut findings,
                "/scheduler/name",
                "invalid-scheduler-name",
                "W2",
                format!(
                    "`scheduler.name` (`{n}`) must be a 1..=45 char RFC 1035 DNS label (`SPEC.md` §8.6)"
                ),
            );
            None
        }
        None => {
            push(
                &mut findings,
                "/scheduler/name",
                "schema-required",
                "schema",
                "missing required `scheduler.name`".to_owned(),
            );
            None
        }
    };

    let image = match sched_obj.get("image").and_then(Value::as_str) {
        Some(img)
            if img.len() <= 512 && is_pinned_image_ref(img) && has_non_zero_sha256_digest(img) =>
        {
            Some(img.to_owned())
        }
        Some(img) => {
            push(
                &mut findings,
                "/scheduler/image",
                "scheduler-image-unpinned",
                "W31",
                format!(
                    "`scheduler.image` (`{img}`) must be digest-pinned (`@sha256:<64-hex>`, non-zero) (`SPEC.md` §8.6)"
                ),
            );
            None
        }
        None => {
            push(
                &mut findings,
                "/scheduler/image",
                "schema-required",
                "schema",
                "missing required `scheduler.image`".to_owned(),
            );
            None
        }
    };

    let replicas = match sched_obj.get("replicas").and_then(Value::as_u64) {
        Some(r @ 1..=2) => Some(r as u8),
        Some(other) => {
            push(
                &mut findings,
                "/scheduler/replicas",
                "schema-range",
                "schema",
                format!("`scheduler.replicas` must be 1..=2, got {other}"),
            );
            None
        }
        None => {
            push(
                &mut findings,
                "/scheduler/replicas",
                "schema-required",
                "schema",
                "missing required integer `scheduler.replicas` (1..=2)".to_owned(),
            );
            None
        }
    };

    let run_as_user = match sched_obj.get("runAsUser") {
        None => DEFAULT_SCHEDULER_RUN_AS_USER,
        Some(v) => match v.as_u64() {
            Some(uid @ 1..=65535) => uid as u16,
            _ => {
                push(
                    &mut findings,
                    "/scheduler/runAsUser",
                    "schema-range",
                    "W6",
                    "`scheduler.runAsUser` must be an integer in 1..=65535".to_owned(),
                );
                DEFAULT_SCHEDULER_RUN_AS_USER
            }
        },
    };

    let interval_seconds = match sched_obj.get("intervalSeconds") {
        None => DEFAULT_SCHEDULER_INTERVAL_SECONDS,
        Some(v) => match v.as_u64() {
            Some(iv @ 5..=86400) => iv as u32,
            _ => {
                push(
                    &mut findings,
                    "/scheduler/intervalSeconds",
                    "schema-range",
                    "schema",
                    "`scheduler.intervalSeconds` must be an integer in 5..=86400".to_owned(),
                );
                DEFAULT_SCHEDULER_INTERVAL_SECONDS
            }
        },
    };

    let parse_res_pair = |obj: &Map<String, Value>,
                          base_ptr: &str,
                          findings: &mut Vec<ValidationFinding>|
     -> Option<AdapterResourceSpec> {
        for key in obj.keys() {
            if !matches!(key.as_str(), "cpu" | "memory" | "ephemeralStorage") {
                push(
                    findings,
                    &join_pointer(base_ptr, key),
                    "schema-unknown-property",
                    "schema",
                    format!("unexpected property `{key}` in `{base_ptr}`"),
                );
            }
        }
        let cpu = obj
            .get("cpu")
            .and_then(Value::as_str)
            .and_then(|s| CpuMillicores::parse(s).ok())
            .filter(|c| c.as_millicores() <= MAX_SCHEDULER_CPU_MILLICORES);
        if cpu.is_none() {
            push(
                findings,
                &join_pointer(base_ptr, "cpu"),
                "invalid-quantity",
                "schema",
                format!(
                    "`{base_ptr}/cpu` must be a valid positive Kubernetes CPU quantity (<= {MAX_SCHEDULER_CPU_MILLICORES}m)"
                ),
            );
        }
        let mem = obj
            .get("memory")
            .and_then(Value::as_str)
            .and_then(parse_scheduler_whole_bytes);
        if mem.is_none() {
            push(
                findings,
                &join_pointer(base_ptr, "memory"),
                "invalid-quantity",
                "schema",
                format!(
                    "`{base_ptr}/memory` must be a whole-integer Ki/Mi/Gi quantity (<= 1024Gi)"
                ),
            );
        }
        let eph = obj
            .get("ephemeralStorage")
            .and_then(Value::as_str)
            .and_then(parse_scheduler_whole_bytes);
        if eph.is_none() {
            push(
                findings,
                &join_pointer(base_ptr, "ephemeralStorage"),
                "invalid-quantity",
                "schema",
                format!(
                    "`{base_ptr}/ephemeralStorage` must be a whole-integer Ki/Mi/Gi quantity (<= 1024Gi)"
                ),
            );
        }
        Some(AdapterResourceSpec {
            cpu: cpu?,
            memory: mem?,
            ephemeral_storage: eph?,
        })
    };

    let resources = match sched_obj.get("resources").and_then(Value::as_object) {
        Some(res_obj) => {
            for key in res_obj.keys() {
                if !matches!(key.as_str(), "requests" | "limits") {
                    push(
                        &mut findings,
                        &join_pointer("/scheduler/resources", key),
                        "schema-unknown-property",
                        "schema",
                        format!("unexpected property `scheduler.resources.{key}`"),
                    );
                }
            }
            let req = res_obj
                .get("requests")
                .and_then(Value::as_object)
                .and_then(|o| parse_res_pair(o, "/scheduler/resources/requests", &mut findings));
            if res_obj.get("requests").and_then(Value::as_object).is_none() {
                push(
                    &mut findings,
                    "/scheduler/resources/requests",
                    "schema-required",
                    "schema",
                    "missing required `scheduler.resources.requests`".to_owned(),
                );
            }
            let lim = res_obj
                .get("limits")
                .and_then(Value::as_object)
                .and_then(|o| parse_res_pair(o, "/scheduler/resources/limits", &mut findings));
            if res_obj.get("limits").and_then(Value::as_object).is_none() {
                push(
                    &mut findings,
                    "/scheduler/resources/limits",
                    "schema-required",
                    "schema",
                    "missing required `scheduler.resources.limits`".to_owned(),
                );
            }
            match (req, lim) {
                (Some(r), Some(l)) => {
                    if r.cpu > l.cpu
                        || r.memory > l.memory
                        || r.ephemeral_storage > l.ephemeral_storage
                    {
                        push(
                            &mut findings,
                            "/scheduler/resources",
                            "scheduler-requests-exceed-limits",
                            "schema",
                            "`scheduler.resources.requests` must not exceed `scheduler.resources.limits` (`SPEC.md` §8.6)".to_owned(),
                        );
                    }
                    Some(AdapterResourcesSpec {
                        requests: r,
                        limits: l,
                    })
                }
                _ => None,
            }
        }
        None => {
            push(
                &mut findings,
                "/scheduler/resources",
                "schema-required",
                "schema",
                "missing required `scheduler.resources`".to_owned(),
            );
            None
        }
    };

    if !findings.is_empty() {
        return (None, findings);
    }
    let (Some(name), Some(image), Some(replicas), Some(resources)) =
        (name, image, replicas, resources)
    else {
        return (None, findings);
    };
    (
        Some(SchedulerFile {
            scheduler: SchedulerFileSpec {
                name,
                image,
                replicas,
                run_as_user,
                interval_seconds,
                resources,
            },
        }),
        findings,
    )
}

/// Lifecycle state for a declared non-stream scheduler (`SPEC.md` §8.6).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum SchedulerLifecycle {
    #[default]
    Active,
    Disabled,
}

impl SchedulerLifecycle {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for SchedulerLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SchedulerLifecycle {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            _ => Err("scheduler lifecycle must be `active` or `disabled`"),
        }
    }
}

/// Target binding-adapter coordinate reachable from a dedicated non-stream scheduler.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SchedulerAdapterTarget {
    pub name: String,
    pub port: u16,
}

/// Installation-level isolated runtime placement and chart pins for dedicated non-stream
/// schedulers (`installation.core.schedulerRuntime`, `SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreSchedulerRuntimeSpec {
    pub scheduler_chart: String,
    pub spiffe_helper_image: String,
    pub pod_security_version: String,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<K8sToleration>,
}

/// Returns `true` iff two Kubernetes `nodeSelector` label maps are mathematically disjoint:
/// they share at least one label key mapped to conflicting values, so no node can match both.
#[must_use]
pub fn selectors_mathematically_disjoint(
    a: &BTreeMap<String, String>,
    b: &BTreeMap<String, String>,
) -> bool {
    a.iter().any(|(k, v)| b.get(k).is_some_and(|bv| bv != v))
}

/// One declared entry in `installation.core.schedulers[]` (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreSchedulerSpec {
    pub name: String,
    pub lifecycle: SchedulerLifecycle,
    pub bindings: Vec<String>,
    pub start_capabilities: Vec<String>,
    pub adapters: Vec<SchedulerAdapterTarget>,
}

/// Deterministic Layer-2 `installationCalls[]` entry consumed by `nexus-kernel` (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Layer2InstallationCall {
    pub subject: String,
    pub call: String,
    pub capability: String,
    pub object_type: String,
}

/// Deterministic Layer-2 `installationAuthority.start[]` row consumed by `nexus-kernel`
/// (`nexus_v2` `kernel/deploy/values.schema.json`: `additionalProperties: false`, required
/// `subject`/`capability`, optional `role`; `SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Layer2StartAuthorityRow {
    pub subject: String,
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Deterministic Layer-2 `installationAuthority` container (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Layer2InstallationAuthority {
    pub start: Vec<Layer2StartAuthorityRow>,
}

/// Combined Layer-2 kernel Helm overlay rendered from `installation.core.schedulers[]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Layer2SchedulerKernelOverlay {
    pub installation_calls: Vec<Layer2InstallationCall>,
    pub installation_authority: Layer2InstallationAuthority,
}

/// Typed `POST /v1/inbound` caller policy denial matching `nexus_v2` `kernel-node/src/inbound.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundPolicyDenial {
    /// HTTP `403 stream-denied`: Stream workload SVIDs (`spiffe://<td >/stream/...`) are forbidden
    /// from headless inbound triggers.
    StreamDenied,
    /// HTTP `403 forbidden`: caller SPIFFE ID is outside the installation trust domain, disabled,
    /// or lacks either Layer-2 `installationCalls` (`inbound`) or `installationAuthority.start[]`.
    Forbidden,
}

impl InboundPolicyDenial {
    #[must_use]
    pub const fn http_status(self) -> u16 {
        403
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::StreamDenied => "stream-denied",
            Self::Forbidden => "forbidden",
        }
    }
}

/// Returns the dedicated host namespace `scheduler-<name>` (`SPEC.md` §8.6).
#[must_use]
pub fn scheduler_namespace(name: &str) -> String {
    format!("{SCHEDULER_NAMESPACE_PREFIX}{name}")
}

/// Returns the SPIFFE X.509-SVID URI `spiffe://<trust_domain>/scheduler/<name>` (`SPEC.md` §8.6).
#[must_use]
pub fn scheduler_spiffe_id(trust_domain: &str, name: &str) -> String {
    format!("spiffe://{trust_domain}/scheduler/{name}")
}

/// Deterministically renders Layer-2 `installationCalls` (`inbound`) and
/// `installationAuthority.start[]` rows for every `active` entry in `core.schedulers` (`SPEC.md` §8.6).
///
/// `disabled` schedulers emit zero calls and zero start authority rows.
#[must_use]
pub fn render_scheduler_layer2_overlay(core: &CoreSpec) -> Layer2SchedulerKernelOverlay {
    let mut active_schedulers: Vec<&CoreSchedulerSpec> = core
        .schedulers
        .iter()
        .filter(|s| s.lifecycle == SchedulerLifecycle::Active)
        .collect();
    active_schedulers.sort_by(|a, b| a.name.cmp(&b.name));

    let mut calls = BTreeSet::new();
    let mut starts = BTreeSet::new();
    for sched in active_schedulers {
        let subject = scheduler_spiffe_id(&core.trust_domain, &sched.name);
        for binding in &sched.bindings {
            calls.insert(Layer2InstallationCall {
                subject: subject.clone(),
                call: "inbound".to_owned(),
                capability: String::new(),
                object_type: binding.clone(),
            });
        }
        for cap in &sched.start_capabilities {
            starts.insert(Layer2StartAuthorityRow {
                subject: subject.clone(),
                capability: cap.clone(),
                role: None,
            });
        }
    }

    Layer2SchedulerKernelOverlay {
        installation_calls: calls.into_iter().collect(),
        installation_authority: Layer2InstallationAuthority {
            start: starts.into_iter().collect(),
        },
    }
}

/// Evaluates whether `caller_spiffe_id` is authorized for `POST /v1/inbound` on `(binding, capability)`
/// under the rendered Layer-2 scheduler overlay (`SPEC.md` §8.6).
///
/// Mirrors `nexus_v2` `kernel-node/src/inbound.rs`:
/// 1. Any caller under `/stream` or `/stream/*` fails closed with `403 stream-denied`.
/// 2. Any caller outside `core.trust_domain` fails closed with `403 forbidden`.
/// 3. Admission requires BOTH a matching Layer-2 `installationCalls` `inbound` entry for `binding`
///    AND a matching Layer-2 `installationAuthority.start[]` entry for `capability`.
pub fn evaluate_inbound_caller_policy(
    core: &CoreSpec,
    caller_spiffe_id: &str,
    binding: &str,
    capability: &str,
) -> Result<(), InboundPolicyDenial> {
    if spiffe_path(caller_spiffe_id)
        .is_some_and(|path| path == "/stream" || path.starts_with("/stream/"))
    {
        return Err(InboundPolicyDenial::StreamDenied);
    }
    if spiffe_trust_domain(caller_spiffe_id) != Some(core.trust_domain.as_str()) {
        return Err(InboundPolicyDenial::Forbidden);
    }
    let overlay = render_scheduler_layer2_overlay(core);
    let has_inbound_call = overlay.installation_calls.iter().any(|c| {
        c.subject == caller_spiffe_id
            && c.call == "inbound"
            && c.capability.is_empty()
            && c.object_type == binding
    });
    let has_start_authority = overlay
        .installation_authority
        .start
        .iter()
        .any(|r| r.subject == caller_spiffe_id && r.capability == capability);
    if has_inbound_call && has_start_authority {
        Ok(())
    } else {
        Err(InboundPolicyDenial::Forbidden)
    }
}
