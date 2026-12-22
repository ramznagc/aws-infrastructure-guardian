import pytest

from src.guardian import has_finding_at_or_above
from src.security.finding import SecurityFinding


def finding(severity):
    return SecurityFinding(
        resource_id="resource-test",
        issue="TEST_FINDING",
        severity=severity,
        description="A finding used to test CLI severity thresholds.",
    )


@pytest.mark.parametrize(
    ("threshold", "expected"),
    [
        ("CRITICAL", False),
        ("HIGH", True),
        ("MEDIUM", True),
        ("LOW", True),
    ],
)
def test_threshold_matches_high_finding(threshold, expected):
    assert has_finding_at_or_above([finding("HIGH")], threshold) is expected


def test_threshold_does_not_match_lower_severity():
    assert not has_finding_at_or_above([finding("LOW")], "HIGH")


def test_threshold_matches_critical_findings():
    assert has_finding_at_or_above([finding("CRITICAL")], "HIGH")


def test_threshold_is_false_for_empty_findings():
    assert not has_finding_at_or_above([], "LOW")
