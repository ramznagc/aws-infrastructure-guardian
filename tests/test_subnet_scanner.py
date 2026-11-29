from src.security.subnet_scanner import scan_subnets


def test_flags_subnet_with_automatic_public_ipv4_assignment():
    findings = scan_subnets(
        [{"SubnetId": "subnet-public-ip", "MapPublicIpOnLaunch": True}]
    )

    assert len(findings) == 1
    assert findings[0].resource_id == "subnet-public-ip"
    assert findings[0].issue == "Subnet automatically assigns public IPv4 addresses"
    assert findings[0].severity == "MEDIUM"


def test_ignores_subnet_without_automatic_public_ipv4_assignment():
    assert scan_subnets(
        [{"SubnetId": "subnet-private", "MapPublicIpOnLaunch": False}]
    ) == []


def test_missing_setting_is_not_treated_as_exposed():
    assert scan_subnets([{"SubnetId": "subnet-unknown"}]) == []


def test_missing_subnet_id_is_ignored_safely():
    assert scan_subnets([{"MapPublicIpOnLaunch": True}]) == []


def test_empty_inventory_has_no_findings():
    assert scan_subnets([]) == []
