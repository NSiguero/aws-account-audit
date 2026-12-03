"""ECS services that do not propagate tags, so cost shows up untagged."""

from __future__ import annotations

from typing import Any

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

DESCRIBE_BATCH = 10  # DescribeServices accepts at most 10 services per call.


def _chunks(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


class EcsTagPropagation(Check):
    name = "ecs"
    description = "ECS services without propagateTags / managed tags (untagged Fargate cost)"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        ecs = ctx.client("ecs", region)
        findings: list[Finding] = []
        for page in ecs.get_paginator("list_clusters").paginate():
            for cluster in page["clusterArns"]:
                findings += self._cluster(ecs, cluster, region)
        return findings

    def _cluster(self, ecs: Any, cluster: str, region: str) -> list[Finding]:
        arns: list[str] = []
        for page in ecs.get_paginator("list_services").paginate(cluster=cluster):
            arns += page["serviceArns"]
        out: list[Finding] = []
        for batch in _chunks(arns, DESCRIBE_BATCH):
            for svc in ecs.describe_services(cluster=cluster, services=batch)["services"]:
                finding = self._service(svc, cluster, region)
                if finding:
                    out.append(finding)
        return out

    def _service(self, svc: dict[str, Any], cluster: str, region: str) -> Finding | None:
        propagate = svc.get("propagateTags") or "NONE"
        managed = bool(svc.get("enableECSManagedTags"))
        if propagate != "NONE" and managed:
            return None
        cluster_name = cluster.rsplit("/", 1)[-1]
        problems = []
        if propagate == "NONE":
            problems.append("propagateTags is NONE")
        if not managed:
            problems.append("enableECSManagedTags is off")
        return Finding(
            check=self.name,
            severity=Severity.MEDIUM if propagate == "NONE" else Severity.LOW,
            resource=svc["serviceArn"],
            region=region,
            title=f"Service {svc['serviceName']} on {cluster_name}: {' and '.join(problems)}",
            why=(
                "Tasks start without the service tags, so their Fargate cost has no project tag in "
                "Cost Explorer. Only tasks started after the change are tagged, hence the forced deployment."
            ),
            fix=(
                f"aws ecs update-service --cluster {cluster_name} --service {svc['serviceName']} "
                f"--propagate-tags SERVICE --enable-ecs-managed-tags --force-new-deployment --region {region}"
                '  # Terraform: propagate_tags = "SERVICE", enable_ecs_managed_tags = true '
                "(and activate the tag key as a cost allocation tag in Billing)."
            ),
        )
