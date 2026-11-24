//! Read-only detached prune-status reporter (`SPEC.md` §§4.6, 5.6; `W36`, `A-09`).
//!
//! Feature: WS7
//!
//! Before a `detached` Stream's deletion pull request can pass Gate (`WS8a`/`WS8b`), every
//! cluster-scoped and cross-namespace object belonging to the Stream (`NodePool`, `FlowSchema`,
//! `ClusterSPIFFEID`, syncer `ClusterRole`/`ClusterRoleBinding`, `TLSRoute`, gateway settings,
//! delivery root `Application`, delivery `AppProject`, and where readable delivery cluster Secret)
//! must already be absent. This module performs strictly read-only inspection and emits a
//! deterministic [`DetachedPruneReport`].

use core::future::Future;
use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::api::flowcontrol::v1::FlowSchema;
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
use kube::Api;
use kube::api::{ApiResource, DynamicObject, GroupVersionKind, ListParams};
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use serde::{Deserialize, Serialize};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::{Lifecycle, StreamName};

use crate::lifecycle::cleanup::{
    LifecycleConfig, LifecycleError, LifecycleStreamDiscovery, LifecycleStreamSnapshot,
    classify_lifecycle_kube_error, span_ids,
};

/// Deterministic identifier for a remaining cluster-scoped, cross-namespace, or external object
/// blocking deletion of a `detached` Stream (`SPEC.md` §4.6, `A-09`).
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

/// Deterministic read-only prune readiness report for a Stream (`SPEC.md` §4.6, `A-09`, `W36`).
///
/// Consumed by structured operational logs and later Gate verification (`WS8a`/`WS8b`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedPruneReport {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    pub ready_for_deletion: bool,
    pub remaining_objects: Vec<ObjectRef>,
}

/// Optional custom-resource descriptor for declarative gateway settings inspected during detached
/// prune verification (`SPEC.md` §§4.4 item 6, 4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResourceDescriptor {
    pub group: String,
    pub version: String,
    pub kind: String,
    pub plural: String,
    pub namespace: Option<String>,
}

/// Strictly read-only inspection boundary for remaining cluster-scoped, cross-namespace, and
/// external objects of a `detached` Stream (`SPEC.md` §§4.6, 5.6).
pub trait DetachedPruneInspector: Send + Sync {
    /// Lists every remaining cluster-scoped, cross-namespace, or external object belonging to
    /// `stream`. Implementations must never mutate or delete any object.
    fn list_remaining_objects(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Vec<ObjectRef>, LifecycleError>> + Send;
}

/// Production read-only [`DetachedPruneInspector`] backed by `kube::Client` (`SPEC.md` §5.6 item
/// 2 & item 3 read-only permissions).
#[derive(Clone)]
pub struct KubeDetachedPruneInspector {
    client: kube::Client,
    config: LifecycleConfig,
    gateway_resource: Option<GatewayResourceDescriptor>,
    delivery_secret_prefix: String,
}

impl KubeDetachedPruneInspector {
    /// Creates a read-only detached-prune inspector for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: LifecycleConfig) -> Self {
        Self {
            client,
            config,
            gateway_resource: None,
            delivery_secret_prefix: "workspace-cluster-".to_owned(),
        }
    }

    /// Configures an optional gateway-settings resource descriptor (`SPEC.md` §4.4 item 6).
    #[must_use]
    pub fn with_gateway_resource(mut self, descriptor: GatewayResourceDescriptor) -> Self {
        self.gateway_resource = Some(descriptor);
        self
    }

    /// Overrides the delivery cluster Secret prefix checked when
    /// `config.check_delivery_cluster_secret()` is enabled.
    #[must_use]
    pub fn with_delivery_secret_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.delivery_secret_prefix = prefix.into();
        self
    }

    async fn list_dynamic_cluster(
        &self,
        gvk: &GroupVersionKind,
        plural: &str,
        label_selector: &str,
        operation: &'static str,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let mut ar = ApiResource::from_gvk(gvk);
        ar.plural = plural.to_owned();
        let api: Api<DynamicObject> = Api::all_with(self.client.clone(), &ar);
        match api
            .list(&ListParams::default().labels(label_selector))
            .await
        {
            Ok(list) => Ok(list
                .items
                .into_iter()
                .filter_map(|obj| obj.metadata.name)
                .map(|name| ObjectRef::cluster(&gvk.kind, name))
                .collect()),
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(classify_lifecycle_kube_error(operation, &err)),
        }
    }

    async fn list_dynamic_namespaced(
        &self,
        gvk: &GroupVersionKind,
        plural: &str,
        namespace: &str,
        label_selector: &str,
        operation: &'static str,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let mut ar = ApiResource::from_gvk(gvk);
        ar.plural = plural.to_owned();
        let api: Api<DynamicObject> = Api::namespaced_with(self.client.clone(), namespace, &ar);
        match api
            .list(&ListParams::default().labels(label_selector))
            .await
        {
            Ok(list) => Ok(list
                .items
                .into_iter()
                .filter_map(|obj| obj.metadata.name)
                .map(|name| ObjectRef::namespaced(&gvk.kind, namespace, name))
                .collect()),
            Err(kube::Error::Api(status))
                if status.is_not_found() && self.config.allow_missing_crds() =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(classify_lifecycle_kube_error(operation, &err)),
        }
    }
}

impl DetachedPruneInspector for KubeDetachedPruneInspector {
    async fn list_remaining_objects(
        &self,
        stream: &StreamName,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        let stream_selector = format!("{}={}", self.config.stream_label_key(), stream.as_str());
        let release = stream.vcluster_release();
        let release_selector = format!("release={release}");
        let instance_selector = format!("app.kubernetes.io/instance={release}");
        let stream_ns = stream.namespace();

        let mut remaining = BTreeSet::new();

        // 1. FlowSchema (cluster-scoped).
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

        // 2. Syncer ClusterRole & ClusterRoleBinding (cluster-scoped; check both layer stream
        //    label and vCluster Helm release/instance labels).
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

        // 3. Karpenter NodePool (cluster-scoped).
        let nodepool_gvk = GroupVersionKind::gvk("karpenter.sh", "v1", "NodePool");
        for obj in self
            .list_dynamic_cluster(
                &nodepool_gvk,
                "nodepools",
                &stream_selector,
                "list_nodepools",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 4. SPIRE ClusterSPIFFEID (cluster-scoped).
        let spiffe_gvk = GroupVersionKind::gvk("spire.spiffe.io", "v1alpha1", "ClusterSPIFFEID");
        for obj in self
            .list_dynamic_cluster(
                &spiffe_gvk,
                "clusterspiffeids",
                &stream_selector,
                "list_clusterspiffeids",
            )
            .await?
        {
            remaining.insert(obj);
        }

        // 5. Gateway API TLSRoute (in `stream-<name>`, attached cross-namespace to `entry.gateway`).
        let tlsroute_gvk =
            GroupVersionKind::gvk("gateway.networking.k8s.io", "v1alpha2", "TLSRoute");
        for selector in [&stream_selector, &release_selector, &instance_selector] {
            for obj in self
                .list_dynamic_namespaced(
                    &tlsroute_gvk,
                    "tlsroutes",
                    &stream_ns,
                    selector,
                    "list_tlsroutes",
                )
                .await?
            {
                remaining.insert(obj);
            }
        }

        // 6. Optional gateway settings object (`SPEC.md` §4.4 item 6).
        if let Some(ref gw) = self.gateway_resource {
            let gw_gvk = GroupVersionKind::gvk(&gw.group, &gw.version, &gw.kind);
            let objs = match gw.namespace.as_deref() {
                Some(ns) => {
                    self.list_dynamic_namespaced(
                        &gw_gvk,
                        &gw.plural,
                        ns,
                        &stream_selector,
                        "list_gateway_settings",
                    )
                    .await?
                }
                None => {
                    self.list_dynamic_cluster(
                        &gw_gvk,
                        &gw.plural,
                        &stream_selector,
                        "list_gateway_settings",
                    )
                    .await?
                }
            };
            for obj in objs {
                remaining.insert(obj);
            }
        }

        // 7. Delivery Application & AppProject in `delivery.namespace` (`SPEC.md` §5.6 item 3).
        if let Some(delivery_ns) = self.config.delivery_namespace() {
            let app_gvk = GroupVersionKind::gvk("argoproj.io", "v1alpha1", "Application");
            for obj in self
                .list_dynamic_namespaced(
                    &app_gvk,
                    "applications",
                    delivery_ns.as_str(),
                    &stream_selector,
                    "list_delivery_applications",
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
                    delivery_ns.as_str(),
                    &stream_selector,
                    "list_delivery_appprojects",
                )
                .await?
            {
                remaining.insert(obj);
            }

            // Optional delivery cluster Secret check (disabled by default under strict §5.6 item 3
            // write-only RBAC, where absence is verified by the deletion runbook).
            if self.config.check_delivery_cluster_secret() {
                let secret_name = format!("{}{}", self.delivery_secret_prefix, stream.as_str());
                let secrets: Api<Secret> =
                    Api::namespaced(self.client.clone(), delivery_ns.as_str());
                if secrets
                    .get_opt(&secret_name)
                    .await
                    .map_err(|err| {
                        classify_lifecycle_kube_error("get_delivery_cluster_secret", &err)
                    })?
                    .is_some()
                {
                    remaining.insert(ObjectRef::namespaced(
                        "Secret",
                        delivery_ns.as_str(),
                        secret_name,
                    ));
                }
            }
        }

        Ok(remaining.into_iter().collect())
    }
}

/// Read-only reporter producing deterministic [`DetachedPruneReport`] values for `detached`
/// Streams (`SPEC.md` §4.6, `W36`, `A-09`).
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
    /// - Any API error from [`DetachedPruneInspector::list_remaining_objects`] returns `Err`
    ///   rather than reporting readiness.
    /// - `remaining_objects` is always deduplicated and sorted deterministically.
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

        let raw_remaining = match self.inspector.list_remaining_objects(&snapshot.name).await {
            Ok(objs) => objs,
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

        let remaining_objects: Vec<ObjectRef> = raw_remaining
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let ready_for_deletion =
            snapshot.lifecycle == Lifecycle::Detached && remaining_objects.is_empty();

        span.set_attribute(KeyValue::new(
            "workspace.prune.ready_for_deletion",
            ready_for_deletion,
        ));
        span.set_attribute(KeyValue::new(
            "workspace.prune.remaining_count",
            i64::try_from(remaining_objects.len()).unwrap_or(i64::MAX),
        ));

        let remaining_json =
            serde_json::to_string(&remaining_objects).unwrap_or_else(|_| "[]".to_owned());
        tracing::info!(
            event = "detached_prune_status",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            stream = %snapshot.name,
            lifecycle = snapshot.lifecycle.as_str(),
            ready_for_deletion = ready_for_deletion,
            remaining_count = remaining_objects.len(),
            remaining_objects = %remaining_json,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();

        Ok(DetachedPruneReport {
            stream: snapshot.name.clone(),
            lifecycle: snapshot.lifecycle,
            ready_for_deletion,
            remaining_objects,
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
}
