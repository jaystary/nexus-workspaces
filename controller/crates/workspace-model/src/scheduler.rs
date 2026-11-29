//! Dedicated non-stream scheduler model and Layer-2 kernel overlay renderer (`SPEC.md` §8.6).
//!
//! Feature: WS-ENT-3
//!
//! Renders deterministic Layer-2 `installationCalls` (`inbound` + least-privilege `project`) and
//! `installationAuthority.start[]` rows from `installation.core.schedulers[]`, while keeping
//! Layer-1 `declarations.calls` and `declarations.authority` strictly closed against `spiffe://`
//! subjects (`W2`) and refusing Stream SVIDs on `POST /v1/inbound` and `POST /v1/views`
//! (`403 stream-denied`).

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::SCHEDULER_NAMESPACE_PREFIX;
use crate::WORKSPACE_SCHEMA_VERSION;
use crate::adapter::{AdapterResourceSpec, AdapterResourcesSpec};
use crate::declarations::{CoreSpec, K8sToleration, TreeSide, ValidationFinding};
use crate::quantities::{
    CpuMillicores, ExactBytes, has_non_zero_sha256_digest, is_dns_subdomain, is_ipv4_literal_host,
    is_k8s_label_key, is_k8s_label_value, is_k8s_secret_key, is_namespaced_service_name,
    is_pinned_image_ref, is_private_vpc_cidr, is_qualified_dns_name, is_scheduler_name,
    spiffe_path, spiffe_trust_domain,
};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};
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

/// Chart-owned and Kubernetes system ConfigMaps inside `scheduler-<name>` that user declarations
/// may never reference or collide with (`SPEC.md` §8.6).
const RESERVED_SCHEDULER_CONFIGMAPS: [&str; 3] = [
    "scheduler-config",
    "scheduler-spiffe-helper",
    "kube-root-ca.crt",
];

/// Required suffix for host/ESO-provisioned PostgreSQL connection Secrets referenced by
/// `scheduler.database.secret.name` (`SPEC.md` §8.6, matched by `workspace-admission-scheduler-pods`).
pub const SCHEDULER_PG_SECRET_SUFFIX: &str = "-pg-db";

/// Maximum permitted private VPC CIDRs in `scheduler.database.target.cidrs[]` (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_DB_CIDRS: usize = 8;

/// Maximum permitted labels in `scheduler.database.target.podSelector` (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_DB_SELECTOR_LABELS: usize = 16;

/// Maximum permitted entries in `viewObjectTypes[]` on a scheduler declaration (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_VIEW_OBJECT_TYPES: usize = 16;

/// Maximum byte length of a scheduler `N21b` domain object type (`SPEC.md` §8.6).
pub const MAX_SCHEDULER_OBJECT_TYPE_LEN: usize = 96;

/// Validates a scheduler `N21b` domain object type (`^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$`,
/// 3..=96 bytes, matching `schemas/installation.schema.json`,
/// `charts/scheduler/values.schema.json`, and `nexus-enterprise` `schedule.schema.json`).
#[must_use]
pub fn is_scheduler_object_type(raw: &str) -> bool {
    if raw.len() < 3 || raw.len() > MAX_SCHEDULER_OBJECT_TYPE_LEN {
        return false;
    }
    let Some((prefix, local)) = raw.split_once(':') else {
        return false;
    };
    if local.contains(':') {
        return false;
    }
    let valid_part = |part: &str| {
        let bytes = part.as_bytes();
        let Some(&first) = bytes.first() else {
            return false;
        };
        first.is_ascii_alphabetic()
            && bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    valid_part(prefix) && valid_part(local)
}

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

/// Validated non-reserved ConfigMap `{name, key}` reference inside `scheduler-<name>` (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerConfigMapRef {
    pub name: String,
    pub key: String,
}

/// Validated `*-pg-db` Secret `{name, key}` reference supplying `SCHEDULER_PG_DSN` via `secretKeyRef`
/// (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerDatabaseSecretSpec {
    pub name: String,
    pub key: String,
}

/// Mutually exclusive PostgreSQL network egress target for a dedicated non-stream scheduler
/// (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerDatabaseTarget {
    /// External / managed private VPC PostgreSQL endpoint (FQDN + non-privileged TCP port + 1..=8
    /// canonical private VPC CIDRs).
    External {
        host: String,
        port: u16,
        cidrs: Vec<String>,
    },
    /// In-cluster Kubernetes Service PostgreSQL endpoint (`<namespace>/<service>` outside reserved
    /// system/stream/adapter/scheduler/gateway/controller/delivery namespaces + non-privileged TCP
    /// port + non-empty `podSelector` free of reserved `io.kubernetes.*`/`io.cilium.*` keys).
    InCluster {
        service: String,
        port: u16,
        pod_selector: BTreeMap<String, String>,
    },
}

/// Optional durable PostgreSQL store wiring declared in `schedulers/<name>/scheduler.yaml`
/// (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerDatabaseSpec {
    pub secret: SchedulerDatabaseSecretSpec,
    pub ca_config_map: Option<SchedulerConfigMapRef>,
    pub target: SchedulerDatabaseTarget,
}

/// Validated `schedulers/<name>/scheduler.yaml` runtime payload (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerFileSpec {
    pub name: String,
    pub image: String,
    pub replicas: u8,
    pub run_as_user: u16,
    pub interval_seconds: u32,
    pub resources: AdapterResourcesSpec,
    pub schedules_bundle_config_map: Option<SchedulerConfigMapRef>,
    pub database: Option<SchedulerDatabaseSpec>,
}

/// Validated `schedulers/<name>/scheduler.yaml` document (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerFile {
    pub scheduler: SchedulerFileSpec,
}

struct SchedulerCtx<'a> {
    spans: &'a SpanMap,
    path: &'a str,
    side: TreeSide,
    findings: Vec<ValidationFinding>,
}

impl<'a> SchedulerCtx<'a> {
    fn new(spans: &'a SpanMap, path: &'a str, side: TreeSide) -> Self {
        Self {
            spans,
            path,
            side,
            findings: Vec::new(),
        }
    }

    fn push(&mut self, pointer: &str, code: &'static str, rule_ref: &'static str, msg: String) {
        let (line, col) = self.spans.value_span(pointer);
        self.findings.push(ValidationFinding::new(
            code, self.side, self.path, line, col, rule_ref, msg,
        ));
    }
}

fn validate_scheduler_config_map_ref(
    ctx: &mut SchedulerCtx<'_>,
    value: &Value,
    base_ptr: &str,
) -> Option<SchedulerConfigMapRef> {
    let Some(obj) = value.as_object() else {
        ctx.push(
            base_ptr,
            "schema-type",
            "schema",
            format!("`{base_ptr}` must be an object with `name` and `key` (`SPEC.md` §8.6)"),
        );
        return None;
    };
    let mut ok = true;
    for key in obj.keys() {
        if !matches!(key.as_str(), "name" | "key") {
            ctx.push(
                &join_pointer(base_ptr, key),
                "schema-unknown-property",
                "schema",
                format!("unexpected property `{key}` in `{base_ptr}`"),
            );
            ok = false;
        }
    }
    let name = match obj.get("name").and_then(Value::as_str) {
        Some(n) if is_dns_subdomain(n) && !RESERVED_SCHEDULER_CONFIGMAPS.contains(&n) => {
            Some(n.to_owned())
        }
        Some(n) if RESERVED_SCHEDULER_CONFIGMAPS.contains(&n) => {
            ctx.push(
                &join_pointer(base_ptr, "name"),
                "scheduler-reserved-configmap",
                "W6",
                format!(
                    "`{base_ptr}/name` (`{n}`) collides with a chart-owned or system ConfigMap (`SPEC.md` §8.6)"
                ),
            );
            ok = false;
            None
        }
        Some(n) => {
            ctx.push(
                &join_pointer(base_ptr, "name"),
                "schema-pattern",
                "schema",
                format!("`{base_ptr}/name` (`{n}`) must be a valid RFC 1123 DNS subdomain"),
            );
            ok = false;
            None
        }
        None => {
            ctx.push(
                &join_pointer(base_ptr, "name"),
                "schema-required",
                "schema",
                format!("missing required `{base_ptr}/name`"),
            );
            ok = false;
            None
        }
    };
    let key = match obj.get("key").and_then(Value::as_str) {
        Some(k) if is_k8s_secret_key(k) => Some(k.to_owned()),
        Some(k) => {
            ctx.push(
                &join_pointer(base_ptr, "key"),
                "schema-pattern",
                "schema",
                format!("`{base_ptr}/key` (`{k}`) must be a valid Kubernetes ConfigMap key"),
            );
            ok = false;
            None
        }
        None => {
            ctx.push(
                &join_pointer(base_ptr, "key"),
                "schema-required",
                "schema",
                format!("missing required `{base_ptr}/key`"),
            );
            ok = false;
            None
        }
    };
    if !ok {
        return None;
    }
    Some(SchedulerConfigMapRef {
        name: name?,
        key: key?,
    })
}

fn validate_scheduler_database(
    ctx: &mut SchedulerCtx<'_>,
    value: &Value,
) -> Option<SchedulerDatabaseSpec> {
    let base_ptr = "/scheduler/database";
    let Some(obj) = value.as_object() else {
        ctx.push(
            base_ptr,
            "schema-type",
            "schema",
            "`/scheduler/database` must be an object (`SPEC.md` §8.6)".to_owned(),
        );
        return None;
    };
    let mut ok = true;
    for key in obj.keys() {
        if !matches!(key.as_str(), "secret" | "caConfigMap" | "target") {
            ctx.push(
                &join_pointer(base_ptr, key),
                "schema-unknown-property",
                "schema",
                format!("unexpected property `scheduler.database.{key}`"),
            );
            ok = false;
        }
    }

    let secret = match obj.get("secret").and_then(Value::as_object) {
        Some(sec_obj) => {
            let sec_ptr = "/scheduler/database/secret";
            let mut sec_ok = true;
            for key in sec_obj.keys() {
                if !matches!(key.as_str(), "name" | "key") {
                    ctx.push(
                        &join_pointer(sec_ptr, key),
                        "schema-unknown-property",
                        "schema",
                        format!("unexpected property `scheduler.database.secret.{key}`"),
                    );
                    sec_ok = false;
                }
            }
            let name = match sec_obj.get("name").and_then(Value::as_str) {
                Some(n)
                    if is_dns_subdomain(n)
                        && n.len() > SCHEDULER_PG_SECRET_SUFFIX.len()
                        && n.ends_with(SCHEDULER_PG_SECRET_SUFFIX) =>
                {
                    Some(n.to_owned())
                }
                Some(n) => {
                    ctx.push(
                        "/scheduler/database/secret/name",
                        "scheduler-database-secret-name",
                        "W6",
                        format!(
                            "`/scheduler/database/secret/name` (`{n}`) must be a valid DNS subdomain ending with `{SCHEDULER_PG_SECRET_SUFFIX}` (`SPEC.md` §8.6)"
                        ),
                    );
                    sec_ok = false;
                    None
                }
                None => {
                    ctx.push(
                        "/scheduler/database/secret/name",
                        "schema-required",
                        "schema",
                        "missing required `scheduler.database.secret.name`".to_owned(),
                    );
                    sec_ok = false;
                    None
                }
            };
            let key = match sec_obj.get("key").and_then(Value::as_str) {
                Some(k) if is_k8s_secret_key(k) => Some(k.to_owned()),
                Some(k) => {
                    ctx.push(
                        "/scheduler/database/secret/key",
                        "schema-pattern",
                        "schema",
                        format!(
                            "`/scheduler/database/secret/key` (`{k}`) must be a valid Kubernetes Secret key"
                        ),
                    );
                    sec_ok = false;
                    None
                }
                None => {
                    ctx.push(
                        "/scheduler/database/secret/key",
                        "schema-required",
                        "schema",
                        "missing required `scheduler.database.secret.key`".to_owned(),
                    );
                    sec_ok = false;
                    None
                }
            };
            if sec_ok {
                name.zip(key)
                    .map(|(n, k)| SchedulerDatabaseSecretSpec { name: n, key: k })
            } else {
                ok = false;
                None
            }
        }
        None => {
            ctx.push(
                "/scheduler/database/secret",
                "schema-required",
                "schema",
                "missing required `scheduler.database.secret` (`SPEC.md` §8.6)".to_owned(),
            );
            ok = false;
            None
        }
    };

    let ca_config_map = match obj.get("caConfigMap") {
        None => None,
        Some(v) => {
            let parsed =
                validate_scheduler_config_map_ref(ctx, v, "/scheduler/database/caConfigMap");
            if parsed.is_none() {
                ok = false;
            }
            parsed
        }
    };

    let target = match obj.get("target").and_then(Value::as_object) {
        Some(tgt_obj) => {
            let tgt_ptr = "/scheduler/database/target";
            let has_ext = tgt_obj.contains_key("host") || tgt_obj.contains_key("cidrs");
            let has_svc = tgt_obj.contains_key("service") || tgt_obj.contains_key("podSelector");
            if has_ext == has_svc {
                ctx.push(
                    tgt_ptr,
                    "scheduler-database-target-mode",
                    "W6",
                    "`/scheduler/database/target` must declare either external (`host`, `port`, `cidrs`) or in-cluster (`service`, `port`, `podSelector`), never both or neither (`SPEC.md` §8.6)".to_owned(),
                );
                ok = false;
                None
            } else if has_ext {
                let mut t_ok = true;
                for key in tgt_obj.keys() {
                    if !matches!(key.as_str(), "host" | "port" | "cidrs") {
                        ctx.push(
                            &join_pointer(tgt_ptr, key),
                            "schema-unknown-property",
                            "schema",
                            format!("unexpected property `scheduler.database.target.{key}`"),
                        );
                        t_ok = false;
                    }
                }
                let host = match tgt_obj.get("host").and_then(Value::as_str) {
                    Some(h) if is_qualified_dns_name(h) && !is_ipv4_literal_host(h) => {
                        Some(h.to_owned())
                    }
                    Some(h) => {
                        ctx.push(
                            "/scheduler/database/target/host",
                            "scheduler-database-invalid-host",
                            "W6",
                            format!(
                                "`/scheduler/database/target/host` (`{h}`) must be a qualified DNS name (no wildcards or IP literals; `SPEC.md` §8.6)"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/host",
                            "schema-required",
                            "schema",
                            "missing required `scheduler.database.target.host`".to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                let port = match tgt_obj.get("port").and_then(Value::as_u64) {
                    Some(p @ 1024..=65535) => u16::try_from(p).ok(),
                    Some(other) => {
                        ctx.push(
                            "/scheduler/database/target/port",
                            "schema-range",
                            "schema",
                            format!(
                                "`/scheduler/database/target/port` must be in 1024..=65535, got {other}"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/port",
                            "schema-required",
                            "schema",
                            "missing required integer `scheduler.database.target.port` (1024..=65535)"
                                .to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                let cidrs = match tgt_obj.get("cidrs").and_then(Value::as_array) {
                    Some(arr) if !arr.is_empty() && arr.len() <= MAX_SCHEDULER_DB_CIDRS => {
                        let mut seen = BTreeSet::new();
                        let mut out = Vec::with_capacity(arr.len());
                        for (idx, item) in arr.iter().enumerate() {
                            let cp = join_index("/scheduler/database/target/cidrs", idx);
                            match item.as_str() {
                                Some(c) if is_private_vpc_cidr(c) => {
                                    if !seen.insert(c.to_owned()) {
                                        ctx.push(
                                            &cp,
                                            "schema-duplicate-item",
                                            "schema",
                                            format!("duplicate CIDR `{c}` in `{cp}`"),
                                        );
                                        t_ok = false;
                                    } else {
                                        out.push(c.to_owned());
                                    }
                                }
                                Some(c) => {
                                    ctx.push(
                                        &cp,
                                        "scheduler-database-invalid-cidr",
                                        "W6",
                                        format!(
                                            "`{cp}` (`{c}`) must be a canonical private VPC CIDR inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, or fc00::/7 (`SPEC.md` §8.6)"
                                        ),
                                    );
                                    t_ok = false;
                                }
                                None => {
                                    ctx.push(
                                        &cp,
                                        "schema-type",
                                        "schema",
                                        format!("`{cp}` must be a CIDR string"),
                                    );
                                    t_ok = false;
                                }
                            }
                        }
                        if t_ok { Some(out) } else { None }
                    }
                    Some(_) => {
                        ctx.push(
                            "/scheduler/database/target/cidrs",
                            "schema-range",
                            "schema",
                            format!(
                                "`/scheduler/database/target/cidrs` must contain between 1 and {MAX_SCHEDULER_DB_CIDRS} private VPC CIDRs"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/cidrs",
                            "schema-required",
                            "schema",
                            "missing required `scheduler.database.target.cidrs`".to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                if t_ok {
                    match (host, port, cidrs) {
                        (Some(h), Some(p), Some(cs)) => Some(SchedulerDatabaseTarget::External {
                            host: h,
                            port: p,
                            cidrs: cs,
                        }),
                        _ => {
                            ok = false;
                            None
                        }
                    }
                } else {
                    ok = false;
                    None
                }
            } else {
                let mut t_ok = true;
                for key in tgt_obj.keys() {
                    if !matches!(key.as_str(), "service" | "port" | "podSelector") {
                        ctx.push(
                            &join_pointer(tgt_ptr, key),
                            "schema-unknown-property",
                            "schema",
                            format!("unexpected property `scheduler.database.target.{key}`"),
                        );
                        t_ok = false;
                    }
                }
                let service = match tgt_obj.get("service").and_then(Value::as_str) {
                    Some(s) if is_namespaced_service_name(s) => {
                        let ns = s.split('/').next().unwrap_or("");
                        if ns == "default"
                            || ns.starts_with("kube-")
                            || ns.starts_with("stream-")
                            || ns.starts_with("adapter-")
                            || ns.starts_with("scheduler-")
                        {
                            ctx.push(
                                "/scheduler/database/target/service",
                                "scheduler-database-forbidden-namespace",
                                "W6",
                                format!(
                                    "`/scheduler/database/target/service` (`{s}`) targets a forbidden system/stream/adapter/scheduler namespace (`SPEC.md` §8.6)"
                                ),
                            );
                            t_ok = false;
                            None
                        } else {
                            Some(s.to_owned())
                        }
                    }
                    Some(s) => {
                        ctx.push(
                            "/scheduler/database/target/service",
                            "schema-pattern",
                            "schema",
                            format!(
                                "`/scheduler/database/target/service` (`{s}`) must be `<namespace>/<service>` (`SPEC.md` §8.6)"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/service",
                            "schema-required",
                            "schema",
                            "missing required `scheduler.database.target.service`".to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                let port = match tgt_obj.get("port").and_then(Value::as_u64) {
                    Some(p @ 1024..=65535) => u16::try_from(p).ok(),
                    Some(other) => {
                        ctx.push(
                            "/scheduler/database/target/port",
                            "schema-range",
                            "schema",
                            format!(
                                "`/scheduler/database/target/port` must be in 1024..=65535, got {other}"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/port",
                            "schema-required",
                            "schema",
                            "missing required integer `scheduler.database.target.port` (1024..=65535)"
                                .to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                let pod_selector = match tgt_obj.get("podSelector").and_then(Value::as_object) {
                    Some(sel_obj)
                        if !sel_obj.is_empty()
                            && sel_obj.len() <= MAX_SCHEDULER_DB_SELECTOR_LABELS =>
                    {
                        let mut sel_map = BTreeMap::new();
                        for (k, v) in sel_obj {
                            let kp = join_pointer("/scheduler/database/target/podSelector", k);
                            if k.starts_with("io.kubernetes.") || k.starts_with("io.cilium.") {
                                ctx.push(
                                    &kp,
                                    "scheduler-database-reserved-selector-key",
                                    "W6",
                                    format!(
                                        "`{kp}` must not use reserved `io.kubernetes.*` or `io.cilium.*` identity keys (`SPEC.md` §8.6)"
                                    ),
                                );
                                t_ok = false;
                                continue;
                            }
                            if !is_k8s_label_key(k) {
                                ctx.push(
                                    &kp,
                                    "schema-pattern",
                                    "schema",
                                    format!("`{kp}` is not a valid Kubernetes label key"),
                                );
                                t_ok = false;
                                continue;
                            }
                            match v.as_str() {
                                Some(vs) if is_k8s_label_value(vs) => {
                                    sel_map.insert(k.clone(), vs.to_owned());
                                }
                                _ => {
                                    ctx.push(
                                        &kp,
                                        "schema-pattern",
                                        "schema",
                                        format!("`{kp}` must be a valid Kubernetes label value"),
                                    );
                                    t_ok = false;
                                }
                            }
                        }
                        if t_ok { Some(sel_map) } else { None }
                    }
                    Some(_) => {
                        ctx.push(
                            "/scheduler/database/target/podSelector",
                            "schema-range",
                            "schema",
                            format!(
                                "`/scheduler/database/target/podSelector` must contain between 1 and {MAX_SCHEDULER_DB_SELECTOR_LABELS} label entries"
                            ),
                        );
                        t_ok = false;
                        None
                    }
                    None => {
                        ctx.push(
                            "/scheduler/database/target/podSelector",
                            "schema-required",
                            "schema",
                            "missing required `scheduler.database.target.podSelector`".to_owned(),
                        );
                        t_ok = false;
                        None
                    }
                };
                if t_ok {
                    match (service, port, pod_selector) {
                        (Some(s), Some(p), Some(ps)) => Some(SchedulerDatabaseTarget::InCluster {
                            service: s,
                            port: p,
                            pod_selector: ps,
                        }),
                        _ => {
                            ok = false;
                            None
                        }
                    }
                } else {
                    ok = false;
                    None
                }
            }
        }
        None => {
            ctx.push(
                "/scheduler/database/target",
                "schema-required",
                "schema",
                "missing required `scheduler.database.target` (`SPEC.md` §8.6)".to_owned(),
            );
            ok = false;
            None
        }
    };

    if !ok {
        return None;
    }
    Some(SchedulerDatabaseSpec {
        secret: secret?,
        ca_config_map,
        target: target?,
    })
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
    let mut ctx = SchedulerCtx::new(spans, path, side);

    let Some(root) = value.as_object() else {
        ctx.push(
            "",
            "schema-type",
            "schema",
            "`scheduler.yaml` root must be a YAML mapping".to_owned(),
        );
        return (None, ctx.findings);
    };

    for key in root.keys() {
        if !matches!(key.as_str(), "schema" | "scheduler") {
            let ptr = join_pointer("", key);
            ctx.push(
                &ptr,
                "schema-unknown-property",
                "schema",
                format!("unexpected top-level property `{key}` in `scheduler.yaml`"),
            );
        }
    }

    match root.get("schema").and_then(Value::as_str) {
        Some(WORKSPACE_SCHEMA_VERSION) => {}
        Some(other) => ctx.push(
            "/schema",
            "schema-version",
            "W1",
            format!("unsupported schema `{other}`; expected `{WORKSPACE_SCHEMA_VERSION}`"),
        ),
        None => ctx.push(
            "/schema",
            "schema-required",
            "W1",
            "missing required `schema: workspaces/v1`".to_owned(),
        ),
    }

    let Some(sched_obj) = root.get("scheduler").and_then(Value::as_object) else {
        ctx.push(
            "/scheduler",
            "schema-required",
            "schema",
            "missing required `scheduler` mapping".to_owned(),
        );
        return (None, ctx.findings);
    };

    for key in sched_obj.keys() {
        if !matches!(
            key.as_str(),
            "name"
                | "image"
                | "replicas"
                | "runAsUser"
                | "intervalSeconds"
                | "resources"
                | "schedulesBundleConfigMap"
                | "database"
        ) {
            let ptr = join_pointer("/scheduler", key);
            ctx.push(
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
                ctx.push(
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
            ctx.push(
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
            ctx.push(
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
            ctx.push(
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
            ctx.push(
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
            ctx.push(
                "/scheduler/replicas",
                "schema-range",
                "schema",
                format!("`scheduler.replicas` must be 1..=2, got {other}"),
            );
            None
        }
        None => {
            ctx.push(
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
                ctx.push(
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
                ctx.push(
                    "/scheduler/intervalSeconds",
                    "schema-range",
                    "schema",
                    "`scheduler.intervalSeconds` must be an integer in 5..=86400".to_owned(),
                );
                DEFAULT_SCHEDULER_INTERVAL_SECONDS
            }
        },
    };

    let parse_res_pair = |ctx: &mut SchedulerCtx<'_>,
                          obj: &Map<String, Value>,
                          base_ptr: &str|
     -> Option<AdapterResourceSpec> {
        for key in obj.keys() {
            if !matches!(key.as_str(), "cpu" | "memory" | "ephemeralStorage") {
                ctx.push(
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
            ctx.push(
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
            ctx.push(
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
            ctx.push(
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
                    ctx.push(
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
                .and_then(|o| parse_res_pair(&mut ctx, o, "/scheduler/resources/requests"));
            if res_obj.get("requests").and_then(Value::as_object).is_none() {
                ctx.push(
                    "/scheduler/resources/requests",
                    "schema-required",
                    "schema",
                    "missing required `scheduler.resources.requests`".to_owned(),
                );
            }
            let lim = res_obj
                .get("limits")
                .and_then(Value::as_object)
                .and_then(|o| parse_res_pair(&mut ctx, o, "/scheduler/resources/limits"));
            if res_obj.get("limits").and_then(Value::as_object).is_none() {
                ctx.push(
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
                        ctx.push(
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
            ctx.push(
                "/scheduler/resources",
                "schema-required",
                "schema",
                "missing required `scheduler.resources`".to_owned(),
            );
            None
        }
    };

    let schedules_bundle_config_map = sched_obj.get("schedulesBundleConfigMap").and_then(|v| {
        validate_scheduler_config_map_ref(&mut ctx, v, "/scheduler/schedulesBundleConfigMap")
    });

    let database = sched_obj
        .get("database")
        .and_then(|v| validate_scheduler_database(&mut ctx, v));

    if let (Some(bundle_cm), Some(db)) = (&schedules_bundle_config_map, &database)
        && let Some(ca_cm) = &db.ca_config_map
        && bundle_cm.name == ca_cm.name
    {
        ctx.push(
            "/scheduler/database/caConfigMap/name",
            "scheduler-configmap-collision",
            "W6",
            format!(
                "`scheduler.database.caConfigMap.name` (`{}`) must be distinct from `scheduler.schedulesBundleConfigMap.name` (`SPEC.md` §8.6)",
                ca_cm.name
            ),
        );
    }

    if !ctx.findings.is_empty() {
        return (None, ctx.findings);
    }
    let (Some(name), Some(image), Some(replicas), Some(resources)) =
        (name, image, replicas, resources)
    else {
        return (None, ctx.findings);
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
                schedules_bundle_config_map,
                database,
            },
        }),
        ctx.findings,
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
    #[serde(default)]
    pub read_bindings: Vec<String>,
    pub start_capabilities: Vec<String>,
    #[serde(default)]
    pub project_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_object_types: Option<Vec<String>>,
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

/// Typed `POST /v1/inbound` and `POST /v1/views` (`call: "project"`) caller policy denial matching
/// `nexus_v2` `kernel-node`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundPolicyDenial {
    /// HTTP `403 stream-denied`: Stream workload SVIDs (`spiffe://<td >/stream/...`) are forbidden
    /// from headless inbound triggers and scheduler project grants.
    StreamDenied,
    /// HTTP `403 forbidden`: caller SPIFFE ID is outside the installation trust domain, disabled,
    /// or lacks the required Layer-2 `installationCalls` / `installationAuthority.start[]` grant.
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

/// Deterministically renders Layer-2 `installationCalls` (`inbound`, least-privilege `project`,
/// and `view` for `viewObjectTypes`) and `installationAuthority.start[]` rows for every `active`
/// entry in `core.schedulers` (`SPEC.md` §8.6).
///
/// `disabled` schedulers emit zero calls and zero start authority rows.
///
/// shortcut: omits installationAuthority.stockView[] for stockOnly views, replace when paired stockViewGrants lands.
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
        for cap in &sched.project_capabilities {
            calls.insert(Layer2InstallationCall {
                subject: subject.clone(),
                call: "project".to_owned(),
                capability: cap.clone(),
                object_type: String::new(),
            });
        }
        if let Some(ref view_ots) = sched.view_object_types {
            for ot in view_ots {
                calls.insert(Layer2InstallationCall {
                    subject: subject.clone(),
                    call: "view".to_owned(),
                    capability: String::new(),
                    object_type: ot.clone(),
                });
            }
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

/// Evaluates whether `caller_spiffe_id` is authorized for least-privilege `call: "project"` on
/// `capability` (e.g. `POST /v1/views` `runs` prerequisite checks) under the rendered Layer-2
/// scheduler overlay (`SPEC.md` §8.6).
pub fn evaluate_project_caller_policy(
    core: &CoreSpec,
    caller_spiffe_id: &str,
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
    let has_project_call = overlay.installation_calls.iter().any(|c| {
        c.subject == caller_spiffe_id
            && c.call == "project"
            && c.capability == capability
            && c.object_type.is_empty()
    });
    if has_project_call {
        Ok(())
    } else {
        Err(InboundPolicyDenial::Forbidden)
    }
}
