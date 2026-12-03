"""Shared fixtures. Every test runs against moto or a hand-written stub, never real AWS."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import boto3
import pytest
from moto import mock_aws

from aws_audit.context import AuditContext

REGION = "eu-west-1"
FIXED_NOW = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


@dataclass
class StubContext(AuditContext):
    """AuditContext where chosen services are replaced by hand-written stubs."""

    overrides: dict[str, Any] = field(default_factory=dict)

    def client(self, service: str, region: str) -> Any:
        return self.overrides.get(service) or super().client(service, region)


MakeCtx = Callable[..., StubContext]


@pytest.fixture
def make_ctx() -> MakeCtx:
    def build(now: datetime = FIXED_NOW, regions: list[str] | None = None, **overrides: Any) -> StubContext:
        return StubContext(
            session=boto3.Session(region_name=REGION),
            regions=regions or [REGION],
            now=lambda: now,
            overrides=overrides,
        )

    return build
