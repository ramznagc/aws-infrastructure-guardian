from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from src.aws.iam import scan_iam_users
from src.security.iam_scanner import scan_iam_security


def _access_denied():
    return ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "not authorized"}},
        "ListMFADevices",
    )


@patch("src.aws.iam.get_session")
@patch("src.aws.iam.get_user_security_details")
@patch("src.aws.iam.list_iam_users")
def test_user_access_denied_is_preserved_and_other_users_continue(
    mock_list_users, mock_details, mock_session
):
    mock_list_users.return_value = [
        {"UserName": "alice"}, {"UserName": "bob"}
    ]
    mock_details.side_effect = [_access_denied(), {
        "mfa_enabled": True,
        "attached_policies": [],
        "inline_policies": [],
        "access_keys": [],
    }]

    result = scan_iam_users()

    assert result[0] == {"username": "alice", "scan_error": "AccessDenied"}
    assert result[1]["username"] == "bob"
    assert "scan_error" not in result[1]


@patch("src.security.iam_scanner.scan_iam_users")
def test_access_denied_is_reported_as_incomplete_not_secure(mock_scan):
    mock_scan.return_value = [
        {"username": "alice", "scan_error": "AccessDenied"}
    ]

    findings = scan_iam_security()

    assert len(findings) == 1
    assert findings[0].issue == "IAM_SCAN_INCOMPLETE"
    assert findings[0].severity == "MEDIUM"
    assert "AccessDenied" in findings[0].description


@patch("src.security.iam_scanner.scan_iam_users")
def test_account_level_access_denied_is_reported(mock_scan):
    mock_scan.side_effect = _access_denied()

    findings = scan_iam_security()

    assert len(findings) == 1
    assert findings[0].resource_id == "IAM account"
    assert findings[0].issue == "IAM_SCAN_INCOMPLETE"
    assert findings[0].severity == "MEDIUM"
