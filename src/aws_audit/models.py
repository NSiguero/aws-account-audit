"""Core types shared by every check."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:
    from aws_audit.context import AuditContext


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (valid: {valid})") from exc


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    resource: str
    title: str
    why: str
    fix: str = ""
    region: str | None = None
    monthly_cost_usd: float | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label
        return data


@dataclass(frozen=True)
class Skipped:
    check: str
    region: str | None
    reason: str


class CheckSkipped(Exception):
    """Raised by a check that cannot run here (feature off, no permission)."""


class Check(ABC):
    """One audit check. Add a subclass, register it in checks/__init__.py, done.

    Regional checks run once per requested region. Global checks (Budgets,
    Cost Explorer) run once against the global endpoint region and report region=None.
    """

    name: ClassVar[str]
    description: ClassVar[str]
    regional: ClassVar[bool] = True

    @abstractmethod
    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        """Return findings. Must be read-only."""
