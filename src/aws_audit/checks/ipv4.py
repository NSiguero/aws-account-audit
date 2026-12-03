"""Public IPv4 addresses: every one is billed hourly since 2024, attached or not."""

from __future__ import annotations

from collections import Counter
from typing import Any

from aws_audit.context import AuditContext
from aws_audit.models import Check, Finding, Severity

MANY_IPS = 10  # this many public IPv4 addresses in a region is MEDIUM, fewer is LOW.
# Any idle Elastic IP also makes the regional total MEDIUM, so it never ranks below its own idle findings.


def _owner(eni: dict[str, Any]) -> str:
    description = eni.get("Description", "")
    if eni.get("InterfaceType") == "nat_gateway":
        return "NAT gateway"
    if description.startswith("ELB"):
        return "load balancer"
    if eni.get("Attachment", {}).get("InstanceId"):
        return "EC2 instance"
    return "other"


def public_ips(eni: dict[str, Any]) -> list[str]:
    """Every public IPv4 on the interface: the primary one and any on secondary private IPs."""
    ips = [eni.get("Association", {}).get("PublicIp")]
    ips += [p.get("Association", {}).get("PublicIp") for p in eni.get("PrivateIpAddresses", [])]
    return list(dict.fromkeys(ip for ip in ips if ip))


class PublicIpv4(Check):
    name = "ipv4"
    description = "Public IPv4 addresses in use (count x hourly price)"

    def run(self, ctx: AuditContext, region: str) -> list[Finding]:
        ec2 = ctx.client("ec2", region)
        owners: dict[str, str] = {}
        for page in ec2.get_paginator("describe_network_interfaces").paginate():
            for eni in page["NetworkInterfaces"]:
                for ip in public_ips(eni):
                    owners[ip] = _owner(eni)
        idle: list[dict[str, Any]] = []
        for addr in ec2.describe_addresses()["Addresses"]:
            ip = addr["PublicIp"]
            if not (addr.get("AssociationId") or addr.get("NetworkInterfaceId")):
                idle.append(addr)
                owners[ip] = "idle Elastic IP"
            else:
                owners.setdefault(ip, "Elastic IP")
        if not owners:
            return []

        per_ip = ctx.prices.public_ipv4_per_month
        breakdown = ", ".join(f"{n} {kind}" for kind, n in Counter(owners.values()).most_common())
        findings = [
            Finding(
                check=self.name,
                severity=Severity.MEDIUM if (len(owners) >= MANY_IPS or idle) else Severity.LOW,
                resource=f"{len(owners)} public IPv4 addresses in {region}",
                region=region,
                title=f"{len(owners)} public IPv4 addresses at {per_ip:.2f} USD each",
                why=(
                    f"Breakdown: {breakdown}. Each one bills 24/7. Load balancer and NAT addresses are "
                    "often avoidable: fewer subnets or AZs per LB, one NAT per VPC, IPv6 or private "
                    "endpoints for internal traffic."
                ),
                fix=(
                    "Terraform: reduce aws_lb subnets, use ipv4 only where needed (ip_address_type), "
                    "or one shared NAT. Inventory: aws ec2 describe-network-interfaces "
                    f"--query 'NetworkInterfaces[?Association.PublicIp].[Association.PublicIp,Description]' "
                    f"--region {region}"
                ),
                monthly_cost_usd=round(len(owners) * per_ip, 2),
            )
        ]
        for addr in idle:
            findings.append(
                Finding(
                    check=self.name,
                    severity=Severity.MEDIUM,
                    resource=addr.get("AllocationId", addr["PublicIp"]),
                    region=region,
                    title=f"Elastic IP {addr['PublicIp']} is not attached to anything",
                    why="Allocated but idle. It is already counted in the regional total above.",
                    fix=(
                        f"aws ec2 release-address --allocation-id {addr.get('AllocationId', '<id>')} --region {region}"
                    ),
                )
            )
        return findings
