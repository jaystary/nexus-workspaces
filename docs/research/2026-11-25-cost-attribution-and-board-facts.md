# Cost attribution and board: product facts read on 2026-11-25

Facts that `SPEC.md` section 9 relies on, read in the products' documentation on 2026-11-25 and not tried on an installation. Each stays a fact to try (`SPEC.md` section 14.1, U13 and U28 to U31) until the probe of `WS-COST-4` reads it back.

| Fact | Source |
|---|---|
| Split cost allocation data adds line items per pod; the shared resource's own line item keeps its total usage and cost, so pod lines distribute the instance's cost and are not added to it. | AWS, "Understanding split cost allocation data", <https://docs.aws.amazon.com/cur/latest/userguide/split-cost-allocation-data.html> |
| For EKS it creates the cost-allocation tags `aws:eks:cluster-name`, `aws:eks:namespace`, `aws:eks:node`, `aws:eks:workload-name`, `aws:eks:workload-type` and `aws:eks:deployment`; they are enabled by default unless a key was disabled before. | same page, section "Cost allocation tags" |
| `split_line_item_split_usage` is the larger of `split_line_item_reserved_usage` (configured) and `split_line_item_actual_usage`; `split_line_item_split_cost` is the cost allocated to the pod; `split_line_item_unused_cost` is the instance's unused cost allocated to the pod; `split_line_item_parent_resource_id` is the instance; net forms appear only when the account has a discount. | AWS, "Split line item columns" (CUR 2.0), <https://docs.aws.amazon.com/cur/latest/userguide/table-dictionary-cur2-split-line-item.html> |
| Split cost allocation data covers ECS, EKS, PCS, S3 prefixes and networking (NAT gateway, instance transfer, VPC peering) with a policy; EBS volumes are not split and keep their own lines. | both pages above |
| Karpenter tags every instance it launches with `karpenter.sh/nodepool: <nodepool-name>`, `karpenter.sh/nodeclaim`, `karpenter.k8s.aws/ec2nodeclass`, `eks:eks-cluster-name` and `kubernetes.io/cluster/<cluster-name>`; tags in the `karpenter.sh` domain cannot be overridden. | Karpenter, "NodeClasses" (v1.15 docs), <https://karpenter.sh/docs/concepts/nodeclasses/> |
| A StorageClass parameter `tagSpecification_<n>` tags each provisioned volume and may use `.PVCNamespace`, `.PVCName` and `.PVName`, which needs `--extra-create-metadata` on the external provisioner. | aws-ebs-csi-driver, `docs/tagging.md`, <https://github.com/kubernetes-sigs/aws-ebs-csi-driver/blob/master/docs/tagging.md> |
| A CUR 2.0 export refreshes at least once a day; after a billing period ends AWS may update it within the first two weeks. | AWS Data Exports, "Understanding export delivery", <https://docs.aws.amazon.com/cur/latest/userguide/dataexports-export-delivery.html> |

Not read: Forgejo's issue API answer and its scoped exclusive labels (U28, U29), whether the EBS CSI driver's snapshot class takes a namespace template (U30), and whether a data-transfer line of an instance carries the instance's tags (U31).
