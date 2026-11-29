from src.security.finding import SecurityFinding


def scan_subnets(subnets):
    """Flag subnets configured to auto-assign public IPv4 addresses."""
    findings = []

    for subnet in subnets:
        if subnet.get("MapPublicIpOnLaunch") is not True:
            continue

        subnet_id = subnet.get("SubnetId")
        if not subnet_id:
            continue

        findings.append(
            SecurityFinding(
                resource_id=subnet_id,
                issue="Subnet automatically assigns public IPv4 addresses",
                severity="MEDIUM",
                description=(
                    "Instances launched in this subnet may receive a public "
                    "IPv4 address automatically. Review whether this setting "
                    "is required. A public IP alone does not prove internet "
                    "reachability; routing, security groups and network ACLs "
                    "also apply."
                ),
            )
        )

    return findings
