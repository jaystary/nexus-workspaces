//! Read-only detached prune-status reporter (`SPEC.md` §§4.6, 5.6; `W36`).
//!
//! Feature: WS7, WS-ENT-4
//!
//! Before a `detached` Stream's deletion pull request can pass Gate (`WS8a`/`WS8b`), every
//! cluster-scoped, cross-namespace, and external object belonging to the Stream (`NodePool`,
//! `FlowSchema`, `ClusterSPIFFEID`, syncer `ClusterRole`/`ClusterRoleBinding`, `TLSRoute`,
//! gateway settings, delivery root `Application`, delivery `AppProject`, and identity-service
//! issuer registration) must already be absent.
//!
//! This module performs strictly read-only inspection and fails closed: `ready_for_deletion` is
//! `true` ONLY when `lifecycle == Lifecycle::Detached`, `remaining_objects` is empty, AND
//! `unverified_checks` is empty (any unconfigured category — such as gateway settings in
//! kernel-integrated mode without a configured gateway namespace, or identity issuer registration
//! when no live `WS6` identity checker is attached — is explicitly recorded in `unverified_checks`
//! and forces `ready_for_deletion: false`).

use core::future::Future;
use std::collections::BTreeSet;
use std::sync::Arc;

use k8s_openapi::api::core::v1::{Namespace, Pod};
use k8s_openapi::api::flowcontrol::v1::FlowSchema;
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
use kube::Api;
use kube::api::{ApiResource, DynamicObject, GroupVersionKind, ListParams};
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use serde::{Deserialize, Serialize};
use workspace_model::domain::{Lifecycle, StreamName};
use workspace_model::quantities::is_adapter_name;
use workspace_model::{
    ADAPTER_NAMESPACE_PREFIX, LOCAL_OPERATIONAL_TASK_LABEL, SCHEDULER_NAMESPACE_PREFIX,
};

use crate::lifecycle::cleanup::{
    LifecycleConfig, LifecycleError, LifecycleStreamDiscovery, LifecycleStreamSnapshot,
    classify_lifecycle_kube_error, span_ids,
};

/// Unverified check marker emitted in kernel-integrated mode when no declarative gateway settings
/// resource descriptors (`WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE`) are configured.
pub const UNVERIFIED_CHECK_GATEWAY_SETTINGS: &str = "gateway-settings";

/// Unverified check marker emitted when no live `WS6` identity-service issuer checker is attached.
pub const UNVERIFIED_CHECK_IDENTITY_REGISTRATION: &str = "identity-issuer-registration";

/// Argo CD cascading deletion finalizer forbidden on the ApplicationSet parent `Application`
/// (`preserveResourcesOnDeletion: true`, `SPEC.md` §4.6, `W37`).
const ARGOCD_RESOURCES_FINALIZER: &str = "resources-finalizer.argocd.argoproj.io";

/// Host cluster API destination server targeted by the ApplicationSet parent `Application`
/// (`charts/installation/templates/applicationset.yaml`).
const IN_CLUSTER_KUBE_SERVER: &str = "https://kubernetes.default.svc";

/// Deterministic identifier for a remaining cluster-scoped, cross-namespace, or external object
/// blocking deletion of a `detached` Stream (`SPEC.md` §4.6, `W36`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRef {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
}

impl ObjectRef {
    /// Creates a cluster-scoped [`ObjectRef`].
    #[must_use]
    pub fn cluster(kind: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            namespace: None,
            name: name.into(),
        }
    }

    /// Creates a namespaced [`ObjectRef`].
    #[must_use]
    pub fn namespaced(
        kind: impl Into<String>,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            namespace: Some(namespace.into()),
            name: name.into(),
        }
    }
}

/// Raw result returned by a [`DetachedPruneInspector`] combining detected remaining objects with
/// any mandatory §4.6 check categories that could not be inspected (forcing fail-closed readiness).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetachedPruneInspection {
    pub remaining_objects: Vec<ObjectRef>,
    pub unverified_checks: Vec<String>,
}

/// Deterministic read-only prune readiness report for a Stream (`SPEC.md` §4.6, `W36`).
///
/// Consumed by structured operational logs and later Gate verification (`WS8a`/`WS8b`).
/// `ready_for_deletion` is `true` ONLY when `lifecycle == Lifecycle::Detached`,
/// `remaining_objects.is_empty()`, AND `unverified_checks.is_empty()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedPruneReport {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    pub ready_for_deletion: bool,
    pub remaining_objects: Vec<ObjectRef>,
    pub unverified_checks: Vec<String>,
}

/// Deterministic read-only prune readiness report for a binding-adapter deletion PR
/// (`SPEC.md` §8.5, `WS-ENT-1`).
///
/// `ready_for_deletion` is `true` ONLY when `ClusterSPIFFEID/workspace-adapter-<name>` AND every
/// `Pod` in `adapter-<name>` (`binding-adapter` and `reference-pg-db`) are absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterPruneReport {
    pub adapter: String,
    pub ready_for_deletion: bool,
    pub remaining_objects: Vec<ObjectRef>,
}

/// Read-only deletion readiness report for removing `installation.core.schedulerRuntime`
/// (`SPEC.md` §8.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulerRuntimePruneReport {
    pub ready_for_deletion: bool,
    pub remaining_objects: Vec<ObjectRef>,
}

/// Optional custom-resource descriptor for declarative gateway settings inspected during detached
/// prune verification (`SPEC.md` §§4.4 item 6, 4.6; `WS2c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResourceDescriptor {
    pub group: String,
    pub version: String,
    pub kind: String,
    pub plural: String,
    pub namespace: Option<String>,
}

/// Returns the standard `agentgateway v1.7.0` per-Stream declarative resource descriptors
/// (`HTTPRoute` and `AgentgatewayPolicy` in `installation.core.gateway.service`'s namespace;
/// `SPEC.md` §§4.4 item 6, 4.6; `WS2c`).
#[must_use]
pub fn agentgateway_stream_resources(gateway_namespace: &str) -> Vec<GatewayResourceDescriptor> {
    vec![
        GatewayResourceDescriptor {
            group: "gateway.networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "HTTPRoute".to_owned(),
            plural: "httproutes".to_owned(),
            namespace: Some(gateway_namespace.to_owned()),
        },
        GatewayResourceDescriptor {
            group: "agentgateway.dev".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "AgentgatewayPolicy".to_owned(),
            plural: "agentgatewaypolicies".to_owned(),
            namespace: Some(gateway_namespace.to_owned()),
        },
    ]
}

/// Read-only callback verifying whether a Stream's external identity-service issuer registration
/// (`SPEC.md` §§4.6, 5.7, `WS6`) is still present.
///
/// Returns `Ok(Some(object_ref))` if the external registration still exists, `Ok(None)` if absent,
/// or `Err` if the identity service could not answer (failing closed).
pub type IdentityPruneCheckFn = Arc<
    dyn Fn(
            StreamName,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<ObjectRef>, LifecycleError>> + Send>,
        > + Send
        + Sync,
>;

/// Strictly read-only inspection boundary for remaining cluster-scoped, cross-namespace, and
/// external objects of a `detached` Stream (`SPEC.md` §§4.6, 5.6) or a `disabled` binding adapter
/// being deleted (`SPEC.md` §8.5).
pub trait DetachedPruneInspector: Send + Sync {
    /// Inspects every §4.6 cluster-scoped, cross-namespace, and external object category belonging
    /// to `stream`. Implementations must never mutate or delete any object and must report any
    /// unconfigured/skipped category in [`DetachedPruneInspection::unverified_checks`].
    fn inspect_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<DetachedPruneInspection, LifecycleError>> + Send;

    /// Inspects whether binding adapter `adapter` is ready for deletion (`SPEC.md` §8.5):
    /// `ClusterSPIFFEID/workspace-adapter-<adapter>` and all pods in `adapter-<adapter>` must
    /// already be absent. Defaults to failing closed (`ready_for_deletion: false`).
    fn inspect_adapter(
        &self,
        adapter: &str,
    ) -> impl Future<Output = Result<AdapterPruneReport, LifecycleError>> + Send {
        let adapter = adapter.to_owned();
        async move {
            Ok(AdapterPruneReport {
                adapter: adapter.clone(),
                ready_for_deletion: false,
                remaining_objects: vec![ObjectRef::cluster(
                    "AdapterPruneUnverified",
                    format!("{ADAPTER_NAMESPACE_PREFIX}{adapter}"),
                )],
            })
        }
    }

    /// Inspects whether `installation.core.schedulerRuntime` can be safely removed (`SPEC.md` §8.6):
    /// zero live `Application/scheduler-*`, zero `ClusterSPIFFEID/workspace-scheduler-*`, and zero
    /// `Pod`s in any `scheduler-*` namespace may remain. Defaults to failing closed.
    fn inspect_scheduler_runtime(
        &self,
    ) -> impl Future<Output = Result<SchedulerRuntimePruneReport, LifecycleError>> + Send {
        async move {
            Ok(SchedulerRuntimePruneReport {
                ready_for_deletion: false,
                remaining_objects: vec![ObjectRef::cluster(
                    "SchedulerPruneUnverified",
                    "scheduler-runtime",
                )],
            })
        }
    }
}

/// Production read-only [`DetachedPruneInspector`] backed by `kube::Client` (`SPEC.md` §5.6 items
/// 2 & 3 read-only permissions — zero `get`/`list` calls on `delivery.namespace` Secrets).
///
/// Queries each category by BOTH label selector (`<labelPrefix>/stream=<name>` / Helm release
/// labels) AND deterministic object names so unlabelled leftover objects are never silently missed.
/// Fails closed via `unverified_checks` whenever gateway settings (Part 3) or external identity
/// registration (`WS6`) checks are not attached.
#[derive(Clone)]
pub struct KubeDetachedPruneInspector {
    client: kube::Client,
    config: LifecycleConfig,
    gateway_resources: Vec<GatewayResourceDescriptor>,
    identity_checker: Option<IdentityPruneCheckFn>,
}

impl KubeDetachedPruneInspector {
    /// Creates a read-only detached-prune inspector for `config`.
    ///
    /// When `config.gateway_namespace()` is set, automatically configures read-only inspection of
    /// `agentgateway v1.7.0` per-Stream `HTTPRoute` and `AgentgatewayPolicy` resources in that
    /// namespace (`WS2c`).
    #[must_use]
    pub fn new(client: kube::Client, config: LifecycleConfig) -> Self {
        let gateway_resources = config
            .gateway_namespace()
            .map(|ns| agentgateway_stream_resources(ns.as_str()))
            .unwrap_or_default();
        Self {
            client,
            config,
            gateway_resources,
            identity_checker: None,
        }
    }

    /// Configures a declarative gateway-settings resource descriptor (`SPEC.md` §4.4 item 6).
    #[must_use]
    pub fn with_gateway_resource(mut self, descriptor: GatewayResourceDescriptor) -> Self {
        self.gateway_resources.push(descriptor);
        self
    }

    /// Replaces the declarative gateway-settings resource descriptors (`SPEC.md` §4.4 item 6).
    #[must_use]
    pub fn with_gateway_resources(mut self, descriptors: Vec<GatewayResourceDescriptor>) -> Self {
        self.gateway_resources = descriptors;
        self
    }

    /// Returns the configured declarative gateway-settings descriptors.
    #[must_use]
    pub fn gateway_resources(&self) -> &[GatewayResourceDescriptor] {
        &self.gateway_resources
    }

    /// Attaches the read-only identity-service issuer registration check (`SPEC.md` §4.6, `WS6`).
    #[must_use]
    pub fn with_identity_checker(mut self, checker: IdentityPruneCheckFn) -> Self {
        self.identity_checker = Some(checker);
        self
    }

    async fn list_dynamic_cluster(
        &self,
        gvk: &GroupVersionKind,
        plural: &str,
        label_selector: &str,
        candidate_names: &[&str],
        operation: &'static str,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let mut ar = ApiResource::from_gvk(gvk);
        ar.plural = plural.to_owned();
        let api: Api<DynamicObject> = Api::all_with(self.client.clone(), &ar);
        let mut found = BTreeSet::new();

        match api
            .list(&ListParams::default().labels(label_selector))
            .await
        {
            Ok(list) => {
                for obj in list.items {
                    if let Some(name) = obj.metadata.name {
                        found.insert(ObjectRef::cluster(&gvk.kind, name));
                    }
                }
            }
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() =>
            {
                return Ok(Vec::new());
            }
            Err(err) => return Err(classify_lifecycle_kube_error(operation, &err)),
        }

        for &name in candidate_names {
            match api.get_opt(name).await {
                Ok(Some(obj)) => {
                    let obj_name = obj.metadata.name.unwrap_or_else(|| name.to_owned());
                    found.insert(ObjectRef::cluster(&gvk.kind, obj_name));
                }
                Ok(None) => {}
                Err(kube::Error::Api(status))
                    if status.is_not_found() && self.config.allow_missing_crds() => {}
                Err(err) => return Err(classify_lifecycle_kube_error(operation, &err)),
            }
        }

        Ok(found.into_iter().collect())
    }

    async fn list_dynamic_namespaced(
        &self,
        gvk: &GroupVersionKind,
        plural: &str,
        namespace: &str,
        label_selectors: &[&str],
        candidate_names: &[&str],
        operation: &'static str,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let mut ar = ApiResource::from_gvk(gvk);
        ar.plural = plural.to_owned();
        let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), namespace, &ar);
        let mut found = BTreeSet::new();

        for &selector in label_selectors {
            match api.list(&ListParams::default().labels(selector)).await {
                Ok(list) => {
                    for obj in list.items {
                        if let Some(name) = obj.metadata.name {
                            found.insert(ObjectRef::namespaced(&gvk.kind, namespace, name));
                        }
                    }
                }
                Err(kube::Error::Api(status))
                    if status.is_not_found() && self.config.allow_missing_crds() =>
                {
                    return Ok(Vec::new());
                }
                Err(err) => return Err(classify_lifecycle_kube_error(operation, &err)),
            }
        }

        for &name in candidate_names {
            match api.get_opt(name).await {
                Ok(Some(obj)) => {
                    let obj_name = obj.metadata.name.unwrap_or_else(|| name.to_owned());
                    found.insert(ObjectRef::namespaced(&gvk.kind, namespace, obj_name));
                }
                Ok(None) => {}
                Err(kube::Error::Api(status))
                    if status.is_not_found() && self.config.allow_missing_crds() => {}
                Err(err) => return Err(classify_lifecycle_kube_error(operation, &err)),
            }
        }

        Ok(found.into_iter().collect())
    }

    /// Returns `true` iff `obj` in `delivery.namespace` matches an ApplicationSet-managed parent
    /// `Application` that legitimately persists while `streams/<name>.yaml` is `detached` until
    /// deletion (`charts/installation/templates/{applicationset,gateway-applicationset}.yaml`):
    /// 1. Stream parent (`Application/stream-<name>`): host cluster destination `stream-<name>`,
    ///    non-empty host `AppProject` distinct from `stream-<name>`.
    /// 2. Gateway parent (`Application/gateway-stream-<name>`, when gateway resources are
    ///    configured): host cluster destination `<core.gateway.namespace>`, `project: workspace-gateway`.
    ///
    /// Both require this installation's `<labelPrefix>/installation` label and ZERO
    /// `resources-finalizer.argocd.argoproj.io` cascading finalizer (`W37`).
    ///
    /// Any other `Application` — including `stream-<name>-root`, any `Application` targeting the
    /// virtual cluster, any foreign-installation `Application`, or a parent `Application` carrying
    /// a cascading deletion finalizer — fails closed and blocks deletion.
    fn is_applicationset_parent_app(
        &self,
        obj: &DynamicObject,
        stream: &StreamName,
        stream_ns: &str,
    ) -> bool {
        if obj
            .metadata
            .finalizers
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|f| f == ARGOCD_RESOURCES_FINALIZER)
        {
            return false;
        }
        let inst_label_matches = obj
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(&self.config.installation_label_key()))
            .map(String::as_str)
            == Some(self.config.installation_name().as_str());
        if !inst_label_matches {
            return false;
        }
        let Some(spec) = obj.data.get("spec").and_then(serde_json::Value::as_object) else {
            return false;
        };
        let project = spec.get("project").and_then(serde_json::Value::as_str);
        let dest = spec
            .get("destination")
            .and_then(serde_json::Value::as_object);
        let server_ok = dest
            .and_then(|d| d.get("server"))
            .and_then(serde_json::Value::as_str)
            == Some(IN_CLUSTER_KUBE_SERVER);
        if !server_ok {
            return false;
        }
        let dest_ns = dest
            .and_then(|d| d.get("namespace"))
            .and_then(serde_json::Value::as_str);

        if obj.metadata.name.as_deref() == Some(stream_ns) {
            let project_ok = project.is_some_and(|p| !p.is_empty() && p != stream_ns);
            return project_ok && dest_ns == Some(stream_ns);
        }

        let gateway_app_name = format!("gateway-stream-{}", stream.as_str());
        if obj.metadata.name.as_deref() == Some(gateway_app_name.as_str()) {
            let configured_gw_ns = self
                .gateway_resources
                .iter()
                .find_map(|g| g.namespace.as_deref());
            return project == Some("workspace-gateway")
                && configured_gw_ns.is_some()
                && dest_ns == configured_gw_ns;
        }

        false
    }

    async fn list_remaining_delivery_applications(
        &self,
        delivery_ns: &str,
        stream_selector: &str,
        stream: &StreamName,
        stream_ns: &str,
        root_app_name: &str,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let app_gvk = GroupVersionKind::gvk("argoproj.io", "v1alpha1", "Application");
        let mut ar = ApiResource::from_gvk(&app_gvk);
        ar.plural = "applications".to_owned();
        let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), delivery_ns, &ar);
        let mut found = BTreeSet::new();

        match api
            .list(&ListParams::default().labels(stream_selector))
            .await
        {
            Ok(list) => {
                for obj in list.items {
                    if self.is_applicationset_parent_app(&obj, stream, stream_ns) {
                        continue;
                    }
                    if let Some(name) = obj.metadata.name {
                        found.insert(ObjectRef::namespaced("Application", delivery_ns, name));
                    }
                }
            }
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() =>
            {
                return Ok(Vec::new());
            }
            Err(err) => {
                return Err(classify_lifecycle_kube_error(
                    "list_delivery_applications",
                    &err,
                ));
            }
        }

        // Direct deterministic lookup for the boundary-rendered delivery root Application so an
        // unlabelled `stream-<name>-root` is never silently missed.
        match api.get_opt(root_app_name).await {
            Ok(Some(obj)) => {
                let obj_name = obj
                    .metadata
                    .name
                    .unwrap_or_else(|| root_app_name.to_owned());
                found.insert(ObjectRef::namespaced("Application", delivery_ns, obj_name));
            }
            Ok(None) => {}
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() => {}
            Err(err) => {
                return Err(classify_lifecycle_kube_error(
                    "list_delivery_applications",
                    &err,
                ));
            }
        }

        Ok(found.into_iter().collect())
    }
}

impl DetachedPruneInspector for KubeDetachedPruneInspector {
    async fn inspect_stream(
        &self,
        stream: &StreamName,
    ) -> Result<DetachedPruneInspection, LifecycleError> {
        let stream_selector = format!("{}={}", self.config.stream_label_key(), stream.as_str());
        let release = stream.vcluster_release();
        let release_selector = format!("release={release}");
        let instance_selector = format!("app.kubernetes.io/instance={release}");
        let stream_ns = stream.namespace();
        let syncer_cr_name = format!("{release}-{stream_ns}");
        let root_app_name = format!("{stream_ns}-root");

        let mut remaining = BTreeSet::new();
        let mut unverified = BTreeSet::new();

        // 1. FlowSchema (cluster-scoped; label + deterministic names).
        let flow_schemas: Api<FlowSchema> = Api::all(self.client.clone());
        let fs_list = flow_schemas
            .list(&ListParams::default().labels(&stream_selector))
            .await
            .map_err(|err| classify_lifecycle_kube_error("list_flowschemas", &err))?;
        for item in fs_list.items {
            if let Some(name) = item.metadata.name {
                remaining.insert(ObjectRef::cluster("FlowSchema", name));
            }
        }
        for name in [stream_ns.as_str(), release.as_str()] {
            if flow_schemas
                .get_opt(name)
                .await
                .map_err(|err| classify_lifecycle_kube_error("get_flowschema", &err))?
                .is_some()
            {
                remaining.insert(ObjectRef::cluster("FlowSchema", name));
            }
        }

        // 2. Syncer ClusterRole & ClusterRoleBinding (cluster-scoped; labels + deterministic names).
        let cluster_roles: Api<ClusterRole> = Api::all(self.client.clone());
        for selector in [&stream_selector, &release_selector, &instance_selector] {
            let list = cluster_roles
                .list(&ListParams::default().labels(selector))
                .await
                .map_err(|err| classify_lifecycle_kube_error("list_cluster_roles", &err))?;
            for item in list.items {
                if let Some(name) = item.metadata.name {
                    remaining.insert(ObjectRef::cluster("ClusterRole", name));
                }
            }
        }
        for name in [
            release.as_str(),
            syncer_cr_name.as_str(),
            stream_ns.as_str(),
        ] {
            if cluster_roles
                .get_opt(name)
                .await
                .map_err(|err| classify_lifecycle_kube_error("get_cluster_role", &err))?
                .is_some()
            {
                remaining.insert(ObjectRef::cluster("ClusterRole", name));
            }
        }

        let cluster_role_bindings: Api<ClusterRoleBinding> = Api::all(self.client.clone());
        for selector in [&stream_selector, &release_selector, &instance_selector] {
            let list = cluster_role_bindings
                .list(&ListParams::default().labels(selector))
                .await
                .map_err(|err| classify_lifecycle_kube_error("list_cluster_role_bindings", &err))?;
            for item in list.items {
                if let Some(name) = item.metadata.name {
                    remaining.insert(ObjectRef::cluster("ClusterRoleBinding", name));
                }
            }
        }
        for name in [
            release.as_str(),
            syncer_cr_name.as_str(),
            stream_ns.as_str(),
        ] {
            if cluster_role_bindings
                .get_opt(name)
                .await
                .map_err(|err| classify_lifecycle_kube_error("get_cluster_role_binding", &err))?
                .is_some()
            {
                remaining.insert(ObjectRef::cluster("ClusterRoleBinding", name));
            }
        }

        // 3. Karpenter NodePool (cluster-scoped; label + deterministic name).
        let nodepool_gvk = GroupVersionKind::gvk("karpenter.sh", "v1", "NodePool");
        for obj in self
            .list_dynamic_cluster(
                &nodepool_gvk,
                "nodepools",
                &stream_selector,
                &[stream_ns.as_str(), stream.as_str()],
                "list_nodepools",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 4. SPIRE ClusterSPIFFEID (cluster-scoped; label + deterministic name).
        //    Omitted in standalone mode (`installation.core` absent, where no `ClusterSPIFFEID` is
        //    rendered and standalone controller RBAC grants zero `spire.spiffe.io` permissions).
        if self.config.spire_enabled() {
            let spiffe_gvk =
                GroupVersionKind::gvk("spire.spiffe.io", "v1alpha1", "ClusterSPIFFEID");
            for obj in self
                .list_dynamic_cluster(
                    &spiffe_gvk,
                    "clusterspiffeids",
                    &stream_selector,
                    &[stream_ns.as_str(), stream.as_str()],
                    "list_clusterspiffeids",
                )
                .await?
            {
                remaining.insert(obj);
            }
        }

        // 5. Gateway API TLSRoute (in `stream-<name>`, attached cross-namespace to `entry.gateway`).
        //    `gateway.networking.k8s.io/v1alpha2` is *(unverified)* until U22 validates the host's
        //    installed Gateway API CRD version.
        let tlsroute_gvk =
            GroupVersionKind::gvk("gateway.networking.k8s.io", "v1alpha2", "TLSRoute");
        for obj in self
            .list_dynamic_namespaced(
                &tlsroute_gvk,
                "tlsroutes",
                &stream_ns,
                &[&stream_selector, &release_selector, &instance_selector],
                &[release.as_str(), stream_ns.as_str()],
                "list_tlsroutes",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 6. Declarative gateway settings (`SPEC.md` §4.4 item 6; `WS2c`): inspect every
        //    configured gateway CRD (`HTTPRoute` + `AgentgatewayPolicy` in `<core.gateway.namespace>`)
        //    by label selector AND deterministic candidate names. In kernel-integrated mode without
        //    configured gateway descriptors, fail closed via `unverified_checks`; in standalone mode
        //    (`spire_enabled() == false`, no `installation.core`), no gateway exists to prune.
        if !self.gateway_resources.is_empty() {
            let gw_route_name = format!("workspace-stream-{}-models", stream.as_str());
            let gw_internal_route_name = format!("workspace-internal-{}-models", stream.as_str());
            let gw_policy_name = format!("workspace-stream-{}", stream.as_str());
            let gw_internal_policy_name = format!("workspace-internal-stream-{}", stream.as_str());
            let gw_hosted_deny_name = format!("workspace-{}-hosted-deny", stream.as_str());
            let gw_internal_hosted_deny_name =
                format!("workspace-internal-deny-{}", stream.as_str());
            let gw_budget_policy_name = format!("workspace-budget-stream-{}", stream.as_str());
            let gw_internal_budget_policy_name =
                format!("workspace-budget-internal-{}", stream.as_str());
            for gw in &self.gateway_resources {
                let gw_gvk = GroupVersionKind::gvk(&gw.group, &gw.version, &gw.kind);
                let candidate_names: Vec<&str> = match gw.kind.as_str() {
                    "HTTPRoute" => {
                        vec![
                            gw_route_name.as_str(),
                            gw_internal_route_name.as_str(),
                            stream_ns.as_str(),
                            stream.as_str(),
                        ]
                    }
                    "AgentgatewayPolicy" => vec![
                        gw_policy_name.as_str(),
                        gw_internal_policy_name.as_str(),
                        gw_hosted_deny_name.as_str(),
                        gw_internal_hosted_deny_name.as_str(),
                        gw_budget_policy_name.as_str(),
                        gw_internal_budget_policy_name.as_str(),
                        stream_ns.as_str(),
                        stream.as_str(),
                    ],
                    _ => vec![
                        gw_route_name.as_str(),
                        gw_internal_route_name.as_str(),
                        gw_policy_name.as_str(),
                        gw_internal_policy_name.as_str(),
                        gw_hosted_deny_name.as_str(),
                        gw_internal_hosted_deny_name.as_str(),
                        gw_budget_policy_name.as_str(),
                        gw_internal_budget_policy_name.as_str(),
                        stream_ns.as_str(),
                        stream.as_str(),
                    ],
                };
                let objs = match gw.namespace.as_deref() {
                    Some(ns) => {
                        self.list_dynamic_namespaced(
                            &gw_gvk,
                            &gw.plural,
                            ns,
                            &[&stream_selector],
                            &candidate_names,
                            "list_gateway_settings",
                        )
                        .await?
                    }
                    None => {
                        self.list_dynamic_cluster(
                            &gw_gvk,
                            &gw.plural,
                            &stream_selector,
                            &candidate_names,
                            "list_gateway_settings",
                        )
                        .await?
                    }
                };
                for obj in objs {
                    remaining.insert(obj);
                }
            }
        } else if self.config.spire_enabled() {
            unverified.insert(UNVERIFIED_CHECK_GATEWAY_SETTINGS.to_owned());
        }

        // 7. Delivery Application & AppProject in `delivery.namespace` (`SPEC.md` §§4.6, 5.6 item 3).
        //    Note: `delivery.namespace` cluster Secrets (`workspace-cluster-<name>`) are NOT read
        //    here because §5.6 item (3) intentionally omits `get`/`list` on Secrets in
        //    `delivery.namespace`; their absence is verified by the deletion runbook (§4.6).
        //    The ApplicationSet-managed parent `Application` (`stream-<name>`) remains alive while
        //    `streams/<name>.yaml` exists and is removed by Delivery only AFTER the tombstone PR
        //    merges (§4.6: "Delivery then removes the Application and keeps its resources"), so it
        //    is excluded here while the delivery root `Application` (`stream-<name>-root`) and any
        //    stray Stream-labeled `Application` continue to block deletion.
        let delivery_ns = self.config.delivery_namespace().as_str();
        for obj in self
            .list_remaining_delivery_applications(
                delivery_ns,
                &stream_selector,
                stream,
                &stream_ns,
                &root_app_name,
            )
            .await?
        {
            remaining.insert(obj);
        }

        let proj_gvk = GroupVersionKind::gvk("argoproj.io", "v1alpha1", "AppProject");
        for obj in self
            .list_dynamic_namespaced(
                &proj_gvk,
                "appprojects",
                delivery_ns,
                &[&stream_selector],
                &[stream_ns.as_str(), stream.as_str()],
                "list_delivery_appprojects",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 8. External identity-service issuer registration (`SPEC.md` §4.6, `WS6`): fail closed
        //    via `unverified_checks` whenever no live identity-service checker is attached.
        if let Some(ref checker) = self.identity_checker {
            if let Some(obj) = checker(stream.clone()).await? {
                remaining.insert(obj);
            }
        } else {
            unverified.insert(UNVERIFIED_CHECK_IDENTITY_REGISTRATION.to_owned());
        }

        Ok(DetachedPruneInspection {
            remaining_objects: remaining.into_iter().collect(),
            unverified_checks: unverified.into_iter().collect(),
        })
    }

    async fn inspect_adapter(&self, adapter: &str) -> Result<AdapterPruneReport, LifecycleError> {
        let adapter_ns = format!("{ADAPTER_NAMESPACE_PREFIX}{adapter}");
        if !is_adapter_name(adapter) {
            return Err(LifecycleError::ScopeViolation {
                namespace: adapter_ns,
                reason: "invalid binding-adapter name",
            });
        }
        let spiffe_name = format!("workspace-adapter-{adapter}");
        if !self.config.spire_enabled() {
            return Ok(AdapterPruneReport {
                adapter: adapter.to_owned(),
                ready_for_deletion: false,
                remaining_objects: vec![ObjectRef::cluster("ClusterSPIFFEID", spiffe_name)],
            });
        }

        let mut remaining = BTreeSet::new();

        // 1. ClusterSPIFFEID/workspace-adapter-<adapter> (plus any <labelPrefix>/adapter=<adapter>).
        let adapter_selector = format!("{}/adapter={adapter}", self.config.label_prefix());
        let spiffe_gvk = GroupVersionKind::gvk("spire.spiffe.io", "v1alpha1", "ClusterSPIFFEID");
        for obj in self
            .list_dynamic_cluster(
                &spiffe_gvk,
                "clusterspiffeids",
                &adapter_selector,
                &[spiffe_name.as_str()],
                "list_adapter_clusterspiffeids",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 2. All Pods inside `adapter-<adapter>` (`binding-adapter` and `reference-pg-db`).
        //    Reuses the controller's existing read-only ClusterRole (zero new RBAC verbs).
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &adapter_ns);
        match pods.list(&ListParams::default()).await {
            Ok(list) => {
                for pod in list.items {
                    let pod_name = pod
                        .metadata
                        .name
                        .unwrap_or_else(|| "<unnamed-pod>".to_owned());
                    remaining.insert(ObjectRef::namespaced("Pod", &adapter_ns, pod_name));
                }
            }
            Err(kube::Error::Api(status)) if status.is_not_found() => {}
            Err(err) => {
                return Err(classify_lifecycle_kube_error("list_adapter_pods", &err));
            }
        }

        let remaining_objects: Vec<ObjectRef> = remaining.into_iter().collect();
        let ready_for_deletion = remaining_objects.is_empty();
        Ok(AdapterPruneReport {
            adapter: adapter.to_owned(),
            ready_for_deletion,
            remaining_objects,
        })
    }

    async fn inspect_scheduler_runtime(
        &self,
    ) -> Result<SchedulerRuntimePruneReport, LifecycleError> {
        if !self.config.spire_enabled() {
            return Ok(SchedulerRuntimePruneReport {
                ready_for_deletion: false,
                remaining_objects: vec![ObjectRef::cluster(
                    "ClusterSPIFFEID",
                    "workspace-scheduler-*",
                )],
            });
        }

        let mut remaining = BTreeSet::new();
        let sched_label_key = format!("{}/scheduler", self.config.label_prefix());

        // 1. Live Argo CD `Application/scheduler-*` (or `<labelPrefix>/scheduler`-labeled Applications)
        //    in `delivery.namespace` so wave -1 AppProject never drops `scheduler-*` mid-finalization.
        let delivery_ns = self.config.delivery_namespace().as_str();
        let app_gvk = GroupVersionKind::gvk("argoproj.io", "v1alpha1", "Application");
        let mut app_ar = ApiResource::from_gvk(&app_gvk);
        app_ar.plural = "applications".to_owned();
        let app_api: Api<DynamicObject> =
            Api::namespaced_with(self.client.clone(), delivery_ns, &app_ar);
        match app_api.list(&ListParams::default()).await {
            Ok(list) => {
                for item in list.items {
                    let name = item.metadata.name.unwrap_or_default();
                    let has_sched_label = item
                        .metadata
                        .labels
                        .as_ref()
                        .is_some_and(|l| l.contains_key(&sched_label_key));
                    if name.starts_with(SCHEDULER_NAMESPACE_PREFIX) || has_sched_label {
                        remaining.insert(ObjectRef::namespaced("Application", delivery_ns, name));
                    }
                }
            }
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() => {}
            Err(err) => {
                return Err(classify_lifecycle_kube_error(
                    "list_scheduler_applications",
                    &err,
                ));
            }
        }

        // 2. Live `ClusterSPIFFEID/workspace-scheduler-*` (or `<labelPrefix>/scheduler`-labeled).
        let spiffe_gvk = GroupVersionKind::gvk("spire.spiffe.io", "v1alpha1", "ClusterSPIFFEID");
        let mut spiffe_ar = ApiResource::from_gvk(&spiffe_gvk);
        spiffe_ar.plural = "clusterspiffeids".to_owned();
        let spiffe_api: Api<DynamicObject> = Api::all_with(self.client.clone(), &spiffe_ar);
        match spiffe_api.list(&ListParams::default()).await {
            Ok(list) => {
                for item in list.items {
                    let name = item.metadata.name.unwrap_or_default();
                    let has_sched_label = item
                        .metadata
                        .labels
                        .as_ref()
                        .is_some_and(|l| l.contains_key(&sched_label_key));
                    if name.starts_with("workspace-scheduler-") || has_sched_label {
                        remaining.insert(ObjectRef::cluster("ClusterSPIFFEID", name));
                    }
                }
            }
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() => {}
            Err(err) => {
                return Err(classify_lifecycle_kube_error(
                    "list_scheduler_clusterspiffeids",
                    &err,
                ));
            }
        }

        // 3. All live Pods inside any `scheduler-*` namespace (or `<labelPrefix>/scheduler`-labeled namespace).
        let ns_api: Api<Namespace> = Api::all(self.client.clone());
        let namespaces = ns_api
            .list(&ListParams::default())
            .await
            .map_err(|err| classify_lifecycle_kube_error("list_scheduler_namespaces", &err))?;
        for ns in namespaces.items {
            let ns_name = ns.metadata.name.unwrap_or_default();
            let has_sched_label = ns
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(&sched_label_key));
            if !ns_name.starts_with(SCHEDULER_NAMESPACE_PREFIX) && !has_sched_label {
                continue;
            }
            let pods: Api<Pod> = Api::namespaced(self.client.clone(), &ns_name);
            match pods.list(&ListParams::default()).await {
                Ok(list) => {
                    for pod in list.items {
                        let pod_name = pod
                            .metadata
                            .name
                            .unwrap_or_else(|| "<unnamed-pod>".to_owned());
                        remaining.insert(ObjectRef::namespaced("Pod", &ns_name, pod_name));
                    }
                }
                Err(kube::Error::Api(status)) if status.is_not_found() => {}
                Err(err) => {
                    return Err(classify_lifecycle_kube_error("list_scheduler_pods", &err));
                }
            }
        }

        let remaining_objects: Vec<ObjectRef> = remaining.into_iter().collect();
        let ready_for_deletion = remaining_objects.is_empty();
        Ok(SchedulerRuntimePruneReport {
            ready_for_deletion,
            remaining_objects,
        })
    }
}

/// Read-only reporter producing deterministic [`DetachedPruneReport`] values for `detached`
/// Streams (`SPEC.md` §4.6, `W36`).
pub struct DetachedPruneReporter<D, I> {
    discovery: D,
    inspector: I,
}

impl<D, I> DetachedPruneReporter<D, I>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
{
    /// Constructs a new read-only [`DetachedPruneReporter`].
    #[must_use]
    pub const fn new(discovery: D, inspector: I) -> Self {
        Self {
            discovery,
            inspector,
        }
    }

    /// Inspects a single Stream by name. Returns `Ok(None)` if the Stream namespace is absent.
    pub async fn report_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<DetachedPruneReport>, LifecycleError> {
        let Some(snapshot) = self.discovery.get_stream(stream).await? else {
            return Ok(None);
        };
        self.report_snapshot(&snapshot).await.map(Some)
    }

    /// Inspects a discovered [`LifecycleStreamSnapshot`], emitting an OpenTelemetry span and
    /// structured JSON log.
    ///
    /// Fails closed:
    /// - Any Stream not in [`Lifecycle::Detached`] always yields `ready_for_deletion: false`.
    /// - Any remaining object OR any entry in `unverified_checks` forces `ready_for_deletion: false`.
    /// - Any API error from [`DetachedPruneInspector::inspect_stream`] returns `Err` rather than
    ///   reporting readiness.
    /// - Both `remaining_objects` and `unverified_checks` are deduplicated and deterministically
    ///   sorted.
    pub async fn report_snapshot(
        &self,
        snapshot: &LifecycleStreamSnapshot,
    ) -> Result<DetachedPruneReport, LifecycleError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("lifecycle.detached_prune_status")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", snapshot.name.as_str().to_owned()),
                KeyValue::new(
                    "workspace.lifecycle",
                    snapshot.lifecycle.as_str().to_owned(),
                ),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let inspection = match self.inspector.inspect_stream(&snapshot.name).await {
            Ok(res) => res,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "detached_prune_status_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %snapshot.name,
                    lifecycle = snapshot.lifecycle.as_str(),
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(err);
            }
        };

        let remaining_objects: Vec<ObjectRef> = inspection
            .remaining_objects
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let unverified_checks: Vec<String> = inspection
            .unverified_checks
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ready_for_deletion = snapshot.lifecycle == Lifecycle::Detached
            && remaining_objects.is_empty()
            && unverified_checks.is_empty();

        span.set_attribute(KeyValue::new(
            "workspace.prune.ready_for_deletion",
            ready_for_deletion,
        ));
        span.set_attribute(KeyValue::new(
            "workspace.prune.remaining_count",
            i64::try_from(remaining_objects.len()).unwrap_or(i64::MAX),
        ));
        span.set_attribute(KeyValue::new(
            "workspace.prune.unverified_count",
            i64::try_from(unverified_checks.len()).unwrap_or(i64::MAX),
        ));

        let remaining_json =
            serde_json::to_string(&remaining_objects).unwrap_or_else(|_| "[]".to_owned());
        let unverified_json =
            serde_json::to_string(&unverified_checks).unwrap_or_else(|_| "[]".to_owned());
        tracing::info!(
            event = "detached_prune_status",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            stream = %snapshot.name,
            lifecycle = snapshot.lifecycle.as_str(),
            ready_for_deletion = ready_for_deletion,
            remaining_count = remaining_objects.len(),
            remaining_objects = %remaining_json,
            unverified_count = unverified_checks.len(),
            unverified_checks = %unverified_json,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();

        Ok(DetachedPruneReport {
            stream: snapshot.name.clone(),
            lifecycle: snapshot.lifecycle,
            ready_for_deletion,
            remaining_objects,
            unverified_checks,
        })
    }

    /// Inspects all discovered Streams currently in [`Lifecycle::Detached`].
    pub async fn report_all_detached(
        &self,
    ) -> Result<(Vec<DetachedPruneReport>, Vec<(StreamName, LifecycleError)>), LifecycleError> {
        let streams = self.discovery.list_streams().await?;
        let mut reports = Vec::new();
        let mut errors = Vec::new();

        for snapshot in &streams {
            if snapshot.lifecycle != Lifecycle::Detached {
                continue;
            }
            match self.report_snapshot(snapshot).await {
                Ok(report) => reports.push(report),
                Err(err) => errors.push((snapshot.name.clone(), err)),
            }
        }

        Ok((reports, errors))
    }

    /// Read-only binding-adapter deletion readiness check (`SPEC.md` §8.5, `WS-ENT-1`).
    ///
    /// Fails closed whenever `ClusterSPIFFEID/workspace-adapter-<adapter>` or any `Pod` in
    /// `adapter-<adapter>` remains, or when Kubernetes API inspection fails.
    pub async fn report_adapter_deletion(
        &self,
        adapter: &str,
    ) -> Result<AdapterPruneReport, LifecycleError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("lifecycle.adapter_prune_status")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.adapter", adapter.to_owned()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let report = match self.inspector.inspect_adapter(adapter).await {
            Ok(rep) => rep,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "adapter_prune_status_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    adapter = adapter,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(err);
            }
        };

        span.set_attribute(KeyValue::new(
            "workspace.prune.ready_for_deletion",
            report.ready_for_deletion,
        ));
        span.set_attribute(KeyValue::new(
            "workspace.prune.remaining_count",
            i64::try_from(report.remaining_objects.len()).unwrap_or(i64::MAX),
        ));
        let remaining_json =
            serde_json::to_string(&report.remaining_objects).unwrap_or_else(|_| "[]".to_owned());
        tracing::info!(
            event = "adapter_prune_status",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            adapter = %report.adapter,
            ready_for_deletion = report.ready_for_deletion,
            remaining_count = report.remaining_objects.len(),
            remaining_objects = %remaining_json,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();
        Ok(report)
    }

    /// Evaluates whether `installation.core.schedulerRuntime` can be safely removed (`SPEC.md` §8.6).
    ///
    /// Fails closed whenever any `Application/scheduler-*`, `ClusterSPIFFEID/workspace-scheduler-*`,
    /// or `Pod` in any `scheduler-*` namespace remains, or when Kubernetes API inspection fails.
    pub async fn report_scheduler_runtime_deletion(
        &self,
    ) -> Result<SchedulerRuntimePruneReport, LifecycleError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("lifecycle.scheduler_prune_status")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![KeyValue::new(
                "workspace.task_id",
                LOCAL_OPERATIONAL_TASK_LABEL,
            )])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let report = match self.inspector.inspect_scheduler_runtime().await {
            Ok(rep) => rep,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "scheduler_prune_status_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(err);
            }
        };

        span.set_attribute(KeyValue::new(
            "workspace.prune.ready_for_deletion",
            report.ready_for_deletion,
        ));
        span.set_attribute(KeyValue::new(
            "workspace.prune.remaining_count",
            i64::try_from(report.remaining_objects.len()).unwrap_or(i64::MAX),
        ));
        let remaining_json =
            serde_json::to_string(&report.remaining_objects).unwrap_or_else(|_| "[]".to_owned());
        tracing::info!(
            event = "scheduler_prune_status",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            ready_for_deletion = report.ready_for_deletion,
            remaining_count = report.remaining_objects.len(),
            remaining_objects = %remaining_json,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();
        Ok(report)
    }
}
