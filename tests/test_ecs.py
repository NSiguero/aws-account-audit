from __future__ import annotations

from typing import Any

import boto3

from aws_audit.checks.ecs import EcsTagPropagation
from aws_audit.models import Severity
from conftest import REGION, MakeCtx


class ManagedTagsEcs:
    """moto omits enableECSManagedTags from DescribeServices (real AWS returns it), so add it back."""

    def __init__(self, real: Any, managed: set[str]) -> None:
        self._real, self._managed = real, managed

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def describe_services(self, **kwargs: Any) -> dict[str, Any]:
        resp = self._real.describe_services(**kwargs)
        for svc in resp["services"]:
            svc["enableECSManagedTags"] = svc["serviceName"] in self._managed
        return resp


def _service(ecs: object, name: str, **kwargs: object) -> None:
    ecs.create_service(cluster="main", serviceName=name, taskDefinition="web", **kwargs)  # type: ignore[attr-defined]


def _setup() -> object:
    ecs = boto3.client("ecs", REGION)
    ecs.create_cluster(clusterName="main")
    ecs.register_task_definition(family="web", containerDefinitions=[{"name": "n", "image": "i", "memory": 8}])
    return ecs


def test_flags_services_that_do_not_propagate_tags(aws: None, make_ctx: MakeCtx) -> None:
    ecs = _setup()
    _service(ecs, "untagged")
    _service(ecs, "explicit-none", propagateTags="NONE")
    _service(ecs, "managed-only", propagateTags="SERVICE")
    _service(ecs, "good", propagateTags="SERVICE")
    stub = ManagedTagsEcs(ecs, managed={"explicit-none", "good"})

    findings = {f.title.split()[1]: f for f in EcsTagPropagation().run(make_ctx(ecs=stub), REGION)}

    assert set(findings) == {"untagged", "explicit-none", "managed-only"}
    assert findings["untagged"].severity is Severity.MEDIUM
    assert findings["managed-only"].severity is Severity.LOW
    assert "--propagate-tags SERVICE" in findings["untagged"].fix
    assert "--cluster main" in findings["untagged"].fix


def test_handles_more_than_one_describe_batch(aws: None, make_ctx: MakeCtx) -> None:
    ecs = _setup()
    for i in range(23):
        _service(ecs, f"svc-{i:02d}")
    assert len(EcsTagPropagation().run(make_ctx(), REGION)) == 23
