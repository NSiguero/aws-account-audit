from __future__ import annotations

import boto3

from aws_audit.checks.ipv4 import PublicIpv4, public_ips
from aws_audit.models import Severity
from conftest import REGION, MakeCtx


def test_counts_addresses_and_flags_idle_elastic_ips(aws: None, make_ctx: MakeCtx) -> None:
    ec2 = boto3.client("ec2", REGION)
    ec2.allocate_address(Domain="vpc")
    ec2.allocate_address(Domain="vpc")
    ctx = make_ctx()

    findings = PublicIpv4().run(ctx, REGION)

    summary, *idle = findings
    assert summary.title.startswith("2 public IPv4 addresses")
    assert summary.severity is Severity.MEDIUM  # idle IPs lift the total so it ranks above them
    assert summary.monthly_cost_usd == round(2 * ctx.prices.public_ipv4_per_month, 2)
    assert "2 idle Elastic IP" in summary.why
    assert len(idle) == 2 and all("not attached" in f.title for f in idle)
    assert all(f.monthly_cost_usd is None for f in idle)  # already in the total, no double count


def test_addresses_on_network_interfaces_are_counted(aws: None, make_ctx: MakeCtx) -> None:
    ec2 = boto3.client("ec2", REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.0.0/24")["Subnet"]["SubnetId"]
    eni = ec2.create_network_interface(SubnetId=subnet, Description="ELB app/shop/abc")["NetworkInterface"]
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.associate_address(AllocationId=alloc, NetworkInterfaceId=eni["NetworkInterfaceId"])

    summary, *idle = PublicIpv4().run(make_ctx(), REGION)

    assert idle == []
    assert summary.title.startswith("1 public IPv4 addresses")
    assert "1 load balancer" in summary.why


def test_many_addresses_raise_severity(aws: None, make_ctx: MakeCtx) -> None:
    ec2 = boto3.client("ec2", REGION)
    for _ in range(11):
        ec2.allocate_address(Domain="vpc")
    assert PublicIpv4().run(make_ctx(), REGION)[0].severity is Severity.MEDIUM


def test_nothing_to_report_without_addresses(aws: None, make_ctx: MakeCtx) -> None:
    assert PublicIpv4().run(make_ctx(), REGION) == []


def test_total_ranks_above_idle_findings_and_survives_min_severity(aws: None, make_ctx: MakeCtx) -> None:
    from aws_audit.runner import AuditResult

    boto3.client("ec2", REGION).allocate_address(Domain="vpc")
    result = AuditResult(findings=PublicIpv4().run(make_ctx(), REGION))
    kept = result.ranked(Severity.MEDIUM)
    assert kept[0].monthly_cost_usd and kept[0].title.startswith("1 public IPv4")


def test_public_ips_include_secondary_private_addresses() -> None:
    eni = {
        "Association": {"PublicIp": "203.0.113.1"},
        "PrivateIpAddresses": [
            {"Primary": True, "Association": {"PublicIp": "203.0.113.1"}},
            {"Primary": False, "Association": {"PublicIp": "203.0.113.2"}},
            {"Primary": False},
        ],
    }
    assert public_ips(eni) == ["203.0.113.1", "203.0.113.2"]
    assert public_ips({}) == []
