from __future__ import annotations

from botocore.exceptions import ClientError, NoCredentialsError

from aws_audit.context import AuditContext
from aws_audit.models import Check, CheckSkipped, Finding, Severity
from aws_audit.runner import run_checks
from conftest import MakeCtx


class _Boom(Check):
    name, description = "boom", "always denied"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "Op")


class _NoCreds(Check):
    name, description = "nocreds", "no credentials"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        raise NoCredentialsError()


class _Skips(Check):
    name, description, regional = "skips", "skips itself", False

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        raise CheckSkipped("not enabled")


class _Fine(Check):
    name, description = "fine", "one finding per region"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        return [Finding("fine", Severity.LOW, f"r-{region}", "t", "w", region=region)]


def test_one_failing_check_does_not_stop_the_others(make_ctx: MakeCtx) -> None:
    ctx = make_ctx(regions=["eu-west-1", "us-east-1"])
    result = run_checks(ctx, [_Boom(), _NoCreds(), _Skips(), _Fine()])

    assert [f.resource for f in result.findings] == ["r-eu-west-1", "r-us-east-1"]
    reasons = {(s.check, s.region): s.reason for s in result.skipped}
    assert reasons[("boom", "eu-west-1")].startswith("AccessDenied: nope")
    assert ("boom", "us-east-1") in reasons
    assert "NoCredentialsError" in reasons[("nocreds", "eu-west-1")]
    assert reasons[("skips", None)] == "not enabled"


class _Odd(Check):
    name, description = "odd", "unexpected response shape"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        raise KeyError("Subscriptions")


def test_unexpected_exception_is_skipped_not_fatal(make_ctx: MakeCtx) -> None:
    result = run_checks(make_ctx(), [_Odd(), _Fine()])
    assert [f.check for f in result.findings] == ["fine"]
    assert "unexpected KeyError" in result.skipped[0].reason
    assert not result.all_skipped


def test_all_skipped_is_detected(make_ctx: MakeCtx) -> None:
    result = run_checks(make_ctx(), [_NoCreds(), _Boom()])
    assert result.all_skipped
