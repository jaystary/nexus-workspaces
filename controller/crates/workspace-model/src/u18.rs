//! Host-to-virtual Kubernetes compatibility matrix (`SPEC.md` §10.3, `U18`, `W40`).
//!
//! Feature: WS4b
//!
//! Defaults mirror `charts/pins/vcluster-ring-defaults.yaml` (`WS1a`), and callers may also pass
//! an explicit `--u18-matrix` YAML file (either `charts/pins/vcluster-ring-defaults.yaml` directly
//! or a standalone matrix file).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::error::ModelError;
use crate::quantities::parse_k8s_minor;
use crate::strict_yaml::parse_strict_yaml;

/// Admitted compatibility tier between a host Kubernetes minor and a virtual Kubernetes minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatibilityStatus {
    Tested,
    Compatible,
}

impl CompatibilityStatus {
    fn parse(raw: &str) -> Result<Self, ModelError> {
        match raw {
            "tested" => Ok(Self::Tested),
            "compatible" => Ok(Self::Compatible),
            _ => Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "compatibility status must be `tested` or `compatible`",
            }),
        }
    }
}

/// `(major, minor)` Kubernetes version tuple.
pub type K8sMinor = (u64, u64);

/// Mapping of host Kubernetes minor to admitted virtual minors and their compatibility status.
pub type HostToVirtualMap = BTreeMap<K8sMinor, BTreeMap<K8sMinor, CompatibilityStatus>>;

/// Admitted virtual Kubernetes minor versions, admitted vCluster chart versions, and
/// host-to-virtual compatibility table (`U18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct U18Matrix {
    host_to_virtual: HostToVirtualMap,
    admitted_virtual_minors: BTreeSet<K8sMinor>,
    admitted_vcluster_versions: Option<BTreeSet<String>>,
}

impl Default for U18Matrix {
    fn default() -> Self {
        Self::default_pins()
    }
}

impl U18Matrix {
    /// Default admitted matrix matching `charts/pins/vcluster-ring-defaults.yaml` (`WS1a`,
    /// vCluster OSS `0.37.7` / `0.38.0`, virtual minors `1.34`, `1.35`, `1.36`).
    #[must_use]
    pub fn default_pins() -> Self {
        let mut host_to_virtual = BTreeMap::new();
        for host in [(1, 34), (1, 35), (1, 36)] {
            let mut row = BTreeMap::new();
            for virt in [(1, 34), (1, 35), (1, 36)] {
                let status = if host == virt {
                    CompatibilityStatus::Tested
                } else {
                    CompatibilityStatus::Compatible
                };
                row.insert(virt, status);
            }
            host_to_virtual.insert(host, row);
        }
        let admitted_virtual_minors = BTreeSet::from([(1, 34), (1, 35), (1, 36)]);
        let admitted_vcluster_versions =
            Some(BTreeSet::from(["0.37.7".to_owned(), "0.38.0".to_owned()]));
        Self {
            host_to_virtual,
            admitted_virtual_minors,
            admitted_vcluster_versions,
        }
    }

    /// Loads a [`U18Matrix`] from strict YAML.
    ///
    /// Supports:
    /// 1. Full `charts/pins/vcluster-ring-defaults.yaml` (`vclusterChart` + `kubernetesCompatibilityMatrix.hostToVirtual`)
    /// 2. Standalone `hostToVirtual` mapping (with optional `vclusterVersions`)
    /// 3. Standalone `admittedVirtualMinors` list (with optional `vclusterVersions`)
    pub fn from_strict_yaml(yaml: &str) -> Result<Self, ModelError> {
        let root = parse_strict_yaml(yaml)?;
        let Some(root_obj) = root.as_object() else {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "U18 matrix YAML root must be a mapping",
            });
        };

        let admitted_vcluster_versions = parse_vcluster_versions(root_obj)?;

        let container = match root_obj.get("kubernetesCompatibilityMatrix") {
            Some(Value::Object(inner)) => inner,
            Some(_) => {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`kubernetesCompatibilityMatrix` must be a mapping",
                });
            }
            None => root_obj,
        };

        let admitted_vcluster_versions = match admitted_vcluster_versions {
            Some(set) => Some(set),
            None => parse_vcluster_versions(container)?,
        };

        if let Some(h2v_val) = container.get("hostToVirtual") {
            let Some(h2v_obj) = h2v_val.as_object() else {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`hostToVirtual` must be a mapping of host minor to virtual minor map",
                });
            };
            if h2v_obj.is_empty() {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`hostToVirtual` must not be empty",
                });
            }
            let mut host_to_virtual = BTreeMap::new();
            let mut admitted_virtual_minors = BTreeSet::new();
            for (host_key, row_val) in h2v_obj {
                let host_minor =
                    parse_k8s_minor(host_key).map_err(|_| ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "host minor keys in `hostToVirtual` must use MAJOR.MINOR syntax",
                    })?;
                let Some(row_obj) = row_val.as_object() else {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "each `hostToVirtual` host entry must map virtual minor to status",
                    });
                };
                let mut row = BTreeMap::new();
                for (virt_key, status_val) in row_obj {
                    let virt_minor =
                        parse_k8s_minor(virt_key).map_err(|_| ModelError::ConfigInvalid {
                            field: "u18Matrix",
                            reason: "virtual minor keys in `hostToVirtual` must use MAJOR.MINOR syntax",
                        })?;
                    let Some(status_str) = status_val.as_str() else {
                        return Err(ModelError::ConfigInvalid {
                            field: "u18Matrix",
                            reason: "compatibility status values must be strings",
                        });
                    };
                    let status = CompatibilityStatus::parse(status_str)?;
                    admitted_virtual_minors.insert(virt_minor);
                    row.insert(virt_minor, status);
                }
                if row.is_empty() {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "each `hostToVirtual` host entry must admit at least one virtual minor",
                    });
                }
                host_to_virtual.insert(host_minor, row);
            }
            return Ok(Self {
                host_to_virtual,
                admitted_virtual_minors,
                admitted_vcluster_versions,
            });
        }

        if let Some(list_val) = container.get("admittedVirtualMinors") {
            let Some(items) = list_val.as_array() else {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`admittedVirtualMinors` must be a list of MAJOR.MINOR strings",
                });
            };
            if items.is_empty() {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`admittedVirtualMinors` must not be empty",
                });
            }
            let mut admitted_virtual_minors = BTreeSet::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "`admittedVirtualMinors` entries must be strings",
                    });
                };
                let minor = parse_k8s_minor(raw).map_err(|_| ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`admittedVirtualMinors` entries must use MAJOR.MINOR syntax",
                })?;
                admitted_virtual_minors.insert(minor);
            }
            return Ok(Self {
                host_to_virtual: BTreeMap::new(),
                admitted_virtual_minors,
                admitted_vcluster_versions,
            });
        }

        Err(ModelError::ConfigInvalid {
            field: "u18Matrix",
            reason: "U18 matrix must define `hostToVirtual` or `admittedVirtualMinors`",
        })
    }

    /// Returns the host-to-virtual compatibility map (empty for standalone virtual-only matrices).
    #[must_use]
    pub fn host_to_virtual(&self) -> &HostToVirtualMap {
        &self.host_to_virtual
    }

    /// Returns all admitted virtual Kubernetes minor versions.
    #[must_use]
    pub fn admitted_virtual_minors(&self) -> &BTreeSet<(u64, u64)> {
        &self.admitted_virtual_minors
    }

    /// Returns `true` if `vcluster_version` is admitted by this U18 matrix (or if the matrix
    /// file is a standalone virtual-minor-only override).
    #[must_use]
    pub fn is_vcluster_version_admitted(&self, vcluster_version: &str) -> bool {
        match &self.admitted_vcluster_versions {
            Some(set) => set.contains(vcluster_version),
            None => true,
        }
    }

    /// Returns `true` if `host_minor` is present in `hostToVirtual`.
    #[must_use]
    pub fn is_host_minor_known(&self, host_minor: (u64, u64)) -> bool {
        self.host_to_virtual.contains_key(&host_minor)
    }

    /// Returns `true` if `virtual_minor` is admitted overall (when `host_minor` is `None`) or
    /// supported on the specified `host_minor` (when `host_minor` is `Some`).
    #[must_use]
    pub fn is_virtual_minor_admitted(
        &self,
        virtual_minor: (u64, u64),
        host_minor: Option<(u64, u64)>,
    ) -> bool {
        match host_minor {
            Some(host) => self
                .host_to_virtual
                .get(&host)
                .is_some_and(|row| row.contains_key(&virtual_minor)),
            None => self.admitted_virtual_minors.contains(&virtual_minor),
        }
    }
}

fn parse_vcluster_versions(
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<BTreeSet<String>>, ModelError> {
    if let Some(chart_val) = obj.get("vclusterChart") {
        let Some(chart_obj) = chart_val.as_object() else {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "`vclusterChart` must be a mapping",
            });
        };
        let Some(ver) = chart_obj.get("version").and_then(Value::as_str) else {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "`vclusterChart.version` must be a string",
            });
        };
        if ver.is_empty() {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "`vclusterChart.version` must be non-empty",
            });
        }
        let mut set = BTreeSet::from([ver.to_owned()]);
        for related_key in ["nextEligibleRelease", "previousSupportedRelease"] {
            if let Some(rel_val) = chart_obj.get(related_key)
                && !rel_val.is_null()
            {
                let Some(rel_obj) = rel_val.as_object() else {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "`vclusterChart` related release entry must be a mapping",
                    });
                };
                let Some(rel_ver) = rel_obj.get("version").and_then(Value::as_str) else {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "`vclusterChart` related release `version` must be a string",
                    });
                };
                if rel_ver.is_empty() {
                    return Err(ModelError::ConfigInvalid {
                        field: "u18Matrix",
                        reason: "`vclusterChart` related release `version` must be non-empty",
                    });
                }
                set.insert(rel_ver.to_owned());
            }
        }
        return Ok(Some(set));
    }

    if let Some(list_val) = obj.get("vclusterVersions") {
        let Some(items) = list_val.as_array() else {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "`vclusterVersions` must be a list of chart version strings",
            });
        };
        if items.is_empty() {
            return Err(ModelError::ConfigInvalid {
                field: "u18Matrix",
                reason: "`vclusterVersions` must not be empty",
            });
        }
        let mut set = BTreeSet::new();
        for item in items {
            let Some(v) = item.as_str() else {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`vclusterVersions` entries must be strings",
                });
            };
            if v.is_empty() {
                return Err(ModelError::ConfigInvalid {
                    field: "u18Matrix",
                    reason: "`vclusterVersions` entries must be non-empty",
                });
            }
            set.insert(v.to_owned());
        }
        return Ok(Some(set));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_u18_matrix_admits_1_34_through_1_36_and_rejects_others() {
        let matrix = U18Matrix::default_pins();
        assert!(matrix.is_virtual_minor_admitted((1, 34), None));
        assert!(matrix.is_virtual_minor_admitted((1, 35), None));
        assert!(matrix.is_virtual_minor_admitted((1, 36), None));
        assert!(!matrix.is_virtual_minor_admitted((1, 33), None));
        assert!(!matrix.is_virtual_minor_admitted((1, 37), None));
        assert!(matrix.is_virtual_minor_admitted((1, 35), Some((1, 36))));
        assert!(!matrix.is_virtual_minor_admitted((1, 35), Some((1, 33))));
        assert!(matrix.is_vcluster_version_admitted("0.37.7"));
        assert!(matrix.is_vcluster_version_admitted("0.38.0"));
        assert!(!matrix.is_vcluster_version_admitted("0.20.0"));
    }

    #[test]
    fn loads_standalone_and_nested_u18_yaml_and_rejects_bad_status() {
        let nested = r#"
kubernetesCompatibilityMatrix:
  hostToVirtual:
    "1.35":
      "1.35": tested
      "1.34": compatible
"#;
        let parsed = U18Matrix::from_strict_yaml(nested).unwrap();
        assert!(parsed.is_virtual_minor_admitted((1, 35), Some((1, 35))));
        assert!(parsed.is_virtual_minor_admitted((1, 34), Some((1, 35))));
        assert!(!parsed.is_virtual_minor_admitted((1, 36), Some((1, 35))));

        let simple = "admittedVirtualMinors:\n  - \"1.35\"\n  - \"1.36\"\n";
        let simple_m = U18Matrix::from_strict_yaml(simple).unwrap();
        assert!(simple_m.is_virtual_minor_admitted((1, 35), None));
        assert!(!simple_m.is_virtual_minor_admitted((1, 34), None));

        let bad_status = "hostToVirtual:\n  \"1.35\":\n    \"1.35\": unsupported\n";
        assert_eq!(
            U18Matrix::from_strict_yaml(bad_status).unwrap_err().code(),
            "config-invalid"
        );

        let with_prev = r#"
vclusterChart:
  version: "0.38.0"
  previousSupportedRelease:
    version: "0.37.7"
kubernetesCompatibilityMatrix:
  hostToVirtual:
    "1.34":
      "1.35": compatible
      "1.36": compatible
    "1.35":
      "1.35": tested
      "1.36": compatible
    "1.36":
      "1.35": compatible
      "1.36": tested
"#;
        let parsed_prev = U18Matrix::from_strict_yaml(with_prev).unwrap();
        assert!(parsed_prev.is_vcluster_version_admitted("0.38.0"));
        assert!(parsed_prev.is_vcluster_version_admitted("0.37.7"));
        assert!(!parsed_prev.is_vcluster_version_admitted("0.36.0"));
        assert!(parsed_prev.is_virtual_minor_admitted((1, 36), Some((1, 34))));
        assert!(parsed_prev.is_virtual_minor_admitted((1, 35), Some((1, 36))));

        for bad_prev in [
            "vclusterChart:\n  version: \"0.38.0\"\n  previousSupportedRelease: \"0.37.7\"\n",
            "vclusterChart:\n  version: \"0.38.0\"\n  previousSupportedRelease:\n    version: \"\"\n",
            "vclusterChart:\n  version: \"0.38.0\"\n  nextEligibleRelease: {}\n",
        ] {
            assert_eq!(
                U18Matrix::from_strict_yaml(bad_prev).unwrap_err().code(),
                "config-invalid",
                "malformed related release must fail closed: {bad_prev}"
            );
        }
    }
}
