from unittest.mock import MagicMock, patch

from src.aws.vpc import list_subnets


def test_lists_subnets_across_all_pages():
    client = MagicMock()
    paginator = MagicMock()
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [
        {"Subnets": [{"SubnetId": "subnet-1", "MapPublicIpOnLaunch": True}]},
        {"Subnets": [{"SubnetId": "subnet-2", "MapPublicIpOnLaunch": False}]},
    ]
    session = MagicMock()
    session.client.return_value = client

    with patch("src.aws.vpc.get_session", return_value=session) as get_session:
        result = list_subnets(region_name="eu-central-1")

    assert result == [
        {"SubnetId": "subnet-1", "MapPublicIpOnLaunch": True},
        {"SubnetId": "subnet-2", "MapPublicIpOnLaunch": False},
    ]
    get_session.assert_called_once_with("eu-central-1")
    session.client.assert_called_once_with("ec2")
    client.get_paginator.assert_called_once_with("describe_subnets")


def test_handles_empty_subnet_inventory():
    client = MagicMock()
    paginator = MagicMock()
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"Subnets": []}, {}]
    session = MagicMock()
    session.client.return_value = client

    with patch("src.aws.vpc.get_session", return_value=session):
        assert list_subnets() == []
