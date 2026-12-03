"""Shared run context: session, regions, prices, clock."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import boto3

from aws_audit.config import GLOBAL_REGION, Prices, Settings


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class AuditContext:
    session: boto3.Session
    regions: list[str]
    prices: Prices = field(default_factory=Prices)
    settings: Settings = field(default_factory=Settings)
    now: Callable[[], datetime] = _utcnow
    global_region: str = GLOBAL_REGION
    _account_id: str | None = None

    def client(self, service: str, region: str) -> Any:
        return self.session.client(service, region_name=region)

    def account_id(self) -> str:
        if self._account_id is None:
            sts = self.client("sts", self.global_region)
            self._account_id = sts.get_caller_identity()["Account"]
        return self._account_id
