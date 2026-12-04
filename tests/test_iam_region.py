from unittest.mock import MagicMock, patch

from src.aws.iam import list_iam_users, scan_iam_users


@patch("src.aws.iam.get_session")
def test_list_iam_users_uses_requested_session_region(mock_get_session):
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    mock_get_session.return_value = session
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"Users": [{"UserName": "alice"}]}]

    assert list_iam_users("eu-central-1") == [{"UserName": "alice"}]
    mock_get_session.assert_called_once_with("eu-central-1")
    session.client.assert_called_once_with("iam")


@patch("src.aws.iam.get_user_security_details")
@patch("src.aws.iam.list_iam_users")
@patch("src.aws.iam.get_session")
def test_scan_iam_users_passes_region_to_session(
    mock_get_session, mock_list_users, mock_details
):
    session = MagicMock()
    client = MagicMock()
    mock_get_session.return_value = session
    session.client.return_value = client
    mock_list_users.return_value = [{"UserName": "alice"}]
    mock_details.return_value = {
        "mfa_enabled": True,
        "attached_policies": [],
        "inline_policies": [],
        "access_keys": [],
    }

    assert len(scan_iam_users("eu-central-1")) == 1
    mock_get_session.assert_called_once_with("eu-central-1")
    mock_list_users.assert_called_once_with("eu-central-1")
