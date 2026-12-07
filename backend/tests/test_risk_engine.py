import pytest

from backend.app.services.risk_engine import RiskEngine


@pytest.fixture
def engine():
    return RiskEngine()


def make_finding(
    severity="HIGH",
    confidence="HIGH",
    category="Code Injection",
    rule_id="SEC001",
    title="Test security finding",
    file_path="app.py",
    line_number=10,
):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "file_path": file_path,
        "line_number": line_number,
    }


def test_empty_findings_produce_zero_risk(engine):
    result = engine.assess([])

    assert result.risk_score == 0
    assert result.risk_level == "LOW"
    assert result.total_findings == 0
    assert result.finding_risks == []
    assert result.score_breakdown["highest_finding_severity"] == "LOW"


def test_single_high_confidence_critical_finding(engine):
    result = engine.assess([make_finding("CRITICAL", "HIGH")])

    assert result.risk_score == 10.0
    assert result.risk_level == "CRITICAL"
    assert result.total_findings == 1
    assert result.score_breakdown["score_based_risk_level"] == "LOW"
    assert result.score_breakdown["highest_finding_severity"] == "CRITICAL"
    assert result.score_breakdown["severity_floor_applied"] is True


def test_single_high_finding_cannot_be_classified_as_low(engine):
    result = engine.assess([make_finding("HIGH", "LOW")])

    assert result.risk_score == 3.5
    assert result.risk_level == "HIGH"
    assert result.score_breakdown["score_based_risk_level"] == "LOW"
    assert result.score_breakdown["severity_floor_applied"] is True


def test_single_medium_finding_cannot_be_classified_as_low(engine):
    result = engine.assess([make_finding("MEDIUM", "LOW")])

    assert result.risk_score == 2.0
    assert result.risk_level == "MEDIUM"
    assert result.score_breakdown["severity_floor_applied"] is True


def test_severity_weighting(engine):
    findings = [
        make_finding("CRITICAL"),
        make_finding("HIGH"),
        make_finding("MEDIUM"),
        make_finding("LOW"),
    ]

    result = engine.assess(findings)

    assert result.risk_score == 22.5
    assert result.risk_level == "CRITICAL"
    assert result.severity_counts == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
    }


def test_confidence_changes_risk_contribution(engine):
    findings = [
        make_finding("HIGH", "HIGH"),
        make_finding("HIGH", "MEDIUM"),
        make_finding("HIGH", "LOW"),
    ]

    result = engine.assess(findings)

    contributions = [item.risk_contribution for item in result.finding_risks]

    assert contributions == [7.0, 5.25, 3.5]
    assert result.risk_score == 15.75
    assert result.risk_level == "HIGH"


def test_risk_score_is_capped_at_100(engine):
    findings = [make_finding("CRITICAL", "HIGH") for _ in range(15)]

    result = engine.assess(findings)

    assert result.risk_score == 100.0
    assert result.score_breakdown["raw_score"] == 150.0
    assert result.score_breakdown["score_capped"] is True
    assert result.risk_level == "CRITICAL"


@pytest.mark.parametrize(
    ("score", "expected_level"),
    [
        (0, "LOW"),
        (24.99, "LOW"),
        (25, "MEDIUM"),
        (49.99, "MEDIUM"),
        (50, "HIGH"),
        (74.99, "HIGH"),
        (75, "CRITICAL"),
        (100, "CRITICAL"),
    ],
)
def test_risk_classification(score, expected_level):
    assert RiskEngine._classify_risk(score) == expected_level


def test_category_counts(engine):
    findings = [
        make_finding(category="Code Injection"),
        make_finding(category="Code Injection"),
        make_finding(category="SQL Injection"),
    ]

    result = engine.assess(findings)

    assert result.category_counts == {
        "Code Injection": 2,
        "SQL Injection": 1,
    }


def test_highest_risk_categories_are_ranked(engine):
    findings = [
        make_finding("HIGH", category="Code Injection"),
        make_finding("HIGH", category="Code Injection"),
        make_finding("MEDIUM", category="SQL Injection"),
        make_finding("LOW", category="Cryptography"),
    ]

    result = engine.assess(findings)

    assert result.highest_risk_categories[0] == "Code Injection"
    assert len(result.highest_risk_categories) == 3


def test_recommendations_prioritize_critical_findings(engine):
    result = engine.assess(
        [
            make_finding("CRITICAL"),
            make_finding("HIGH"),
            make_finding("MEDIUM"),
        ]
    )

    assert any(
        "CRITICAL" in recommendation for recommendation in result.recommendations
    )
    assert any("HIGH" in recommendation for recommendation in result.recommendations)


def test_result_serializes_to_dictionary(engine):
    result = engine.assess([make_finding("HIGH")])

    data = result.to_dict()

    assert isinstance(data, dict)
    assert data["risk_score"] == 7.0
    assert data["risk_level"] == "HIGH"
    assert len(data["finding_risks"]) == 1
    assert "score_breakdown" in data
    assert "recommendations" in data
    assert data["score_breakdown"]["score_based_risk_level"] == "LOW"
    assert data["score_breakdown"]["highest_finding_severity"] == "HIGH"


def test_severity_floor_does_not_override_higher_score_classification(engine):
    findings = [
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
        make_finding("LOW", category="Configuration"),
    ]

    result = engine.assess(findings)

    assert result.risk_score == 25.5
    assert result.risk_level == "MEDIUM"
    assert result.score_breakdown["score_based_risk_level"] == "MEDIUM"
    assert result.score_breakdown["highest_finding_severity"] == "LOW"
    assert result.score_breakdown["severity_floor_applied"] is False


def test_accepts_security_finding_objects(engine):
    from backend.app.analyzers.security_analyzer import SecurityFinding

    finding = SecurityFinding(
        rule_id="SEC001",
        title="Dangerous dynamic code execution",
        severity="HIGH",
        confidence="HIGH",
        category="Code Injection",
        file_path="app.py",
        line_number=12,
        column=4,
        evidence="eval(user_input)",
        description="Dynamic execution detected.",
        remediation="Avoid eval().",
        cwe="CWE-95",
    )

    result = engine.assess([finding])

    assert result.total_findings == 1
    assert result.finding_risks[0].rule_id == "SEC001"
    assert result.risk_level == "HIGH"


def test_rejects_unknown_severity(engine):
    with pytest.raises(ValueError, match="Unsupported finding severity"):
        engine.assess([make_finding("UNKNOWN")])


def test_rejects_unknown_confidence(engine):
    with pytest.raises(ValueError, match="Unsupported finding confidence"):
        engine.assess([make_finding("HIGH", "UNKNOWN")])


def test_findings_are_ranked_deterministically(engine):
    findings = [
        make_finding("MEDIUM", category="SQL Injection"),
        make_finding("HIGH", category="Code Injection"),
        make_finding("HIGH", category="Code Injection"),
    ]

    first = engine.assess(findings)
    second = engine.assess(findings)

    assert first.to_dict() == second.to_dict()
