
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.core.database import Database
from app.services.scan_history_service import ScanHistoryService


@pytest.fixture
def history_service(tmp_path: Path) -> ScanHistoryService:
    database = Database(tmp_path / "test_reposentry.db")
    return ScanHistoryService(database)


def make_report(
    repository_path: str,
    risk_score: float = 10.0,
    risk_level: str = "LOW",
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a representative repository analysis report."""
    findings = findings or []

    return {
        "repository_path": repository_path,
        "success": True,
        "summary": {
            "total_python_files": 5,
            "analyzed_python_files": 5,
            "failed_python_files": 0,
            "total_security_findings": len(findings),
            "risk_score": risk_score,
            "risk_level": risk_level,
        },
        "scan": {
            "total_files": 12,
            "total_size_bytes": 5000,
            "language_breakdown": {
                "Python": 5,
                "JavaScript": 7,
            },
        },
        "python_analyses": [],
        "security_findings": findings,
        "risk_assessment": {
            "risk_score": risk_score,
            "risk_level": risk_level,
        },
        "analysis_errors": [],
        "errors": [],
    }


def make_finding(
    rule_id: str,
    file_path: str,
    line_number: int,
    title: str,
) -> dict[str, Any]:
    """Build a representative security finding."""
    return {
        "rule_id": rule_id,
        "file_path": file_path,
        "line_number": line_number,
        "title": title,
        "severity": "HIGH",
        "message": title,
    }


def test_save_scan_returns_identifier(
    history_service: ScanHistoryService,
) -> None:
    report = make_report("sample-repository")

    metadata = history_service.save_scan(report)

    assert metadata["scan_id"] > 0
    assert metadata["scanned_at"]


def test_saved_scan_can_be_retrieved(
    history_service: ScanHistoryService,
) -> None:
    report = make_report("sample-repository", risk_score=35.0)

    metadata = history_service.save_scan(report)

    retrieved = history_service.get_scan(metadata["scan_id"])

    assert retrieved is not None
    assert retrieved["repository_path"] == "sample-repository"
    assert retrieved["summary"]["risk_score"] == 35.0
    assert retrieved["scan_id"] == metadata["scan_id"]


def test_missing_scan_returns_none(
    history_service: ScanHistoryService,
) -> None:
    assert history_service.get_scan(9999) is None


def test_history_lists_saved_scans(
    history_service: ScanHistoryService,
) -> None:
    history_service.save_scan(make_report("repository-one"))
    history_service.save_scan(make_report("repository-two"))

    history = history_service.list_history()

    assert history["total"] == 2
    assert len(history["items"]) == 2


def test_history_filters_by_repository(
    history_service: ScanHistoryService,
) -> None:
    history_service.save_scan(make_report("repository-one"))
    history_service.save_scan(make_report("repository-two"))
    history_service.save_scan(make_report("repository-one"))

    history = history_service.list_history(
        repository_path="repository-one",
    )

    assert history["total"] == 2
    assert all(
        item["repository_path"] == "repository-one"
        for item in history["items"]
    )


def test_history_supports_pagination(
    history_service: ScanHistoryService,
) -> None:
    for _ in range(5):
        history_service.save_scan(make_report("sample-repository"))

    first_page = history_service.list_history(limit=2, offset=0)
    second_page = history_service.list_history(limit=2, offset=2)

    assert first_page["total"] == 5
    assert len(first_page["items"]) == 2
    assert len(second_page["items"]) == 2

    first_ids = {item["id"] for item in first_page["items"]}
    second_ids = {item["id"] for item in second_page["items"]}

    assert first_ids.isdisjoint(second_ids)


def test_history_rejects_invalid_pagination(
    history_service: ScanHistoryService,
) -> None:
    with pytest.raises(ValueError):
        history_service.list_history(limit=0)

    with pytest.raises(ValueError):
        history_service.list_history(offset=-1)


def test_repository_listing(
    history_service: ScanHistoryService,
) -> None:
    history_service.save_scan(make_report("repository-one"))
    history_service.save_scan(make_report("repository-one"))
    history_service.save_scan(make_report("repository-two"))

    repositories = history_service.list_repositories()

    assert len(repositories) == 2

    repository_one = next(
        item for item in repositories
        if item["repository_path"] == "repository-one"
    )

    assert repository_one["total_scans"] == 2


def test_compare_detects_added_and_resolved_findings(
    history_service: ScanHistoryService,
) -> None:
    original = make_finding(
        "SEC001",
        "app.py",
        10,
        "Unsafe dynamic execution",
    )

    resolved = make_finding(
        "SEC002",
        "database.py",
        20,
        "Weak hash algorithm",
    )

    added = make_finding(
        "SEC003",
        "routes.py",
        30,
        "Unsafe shell execution",
    )

    baseline = history_service.save_scan(
        make_report(
            "sample-repository",
            risk_score=20.0,
            risk_level="LOW",
            findings=[original, resolved],
        )
    )

    target = history_service.save_scan(
        make_report(
            "sample-repository",
            risk_score=55.0,
            risk_level="HIGH",
            findings=[original, added],
        )
    )

    comparison = history_service.compare_scans(
        baseline["scan_id"],
        target["scan_id"],
    )

    assert comparison is not None
    assert comparison["risk_score_change"] == 35.0
    assert comparison["risk_level_before"] == "LOW"
    assert comparison["risk_level_after"] == "HIGH"
    assert len(comparison["findings_added"]) == 1
    assert len(comparison["findings_resolved"]) == 1
    assert comparison["findings_unchanged"] == 1

    assert comparison["findings_added"][0]["rule_id"] == "SEC003"
    assert comparison["findings_resolved"][0]["rule_id"] == "SEC002"


def test_compare_detects_metric_changes(
    history_service: ScanHistoryService,
) -> None:
    baseline = history_service.save_scan(
        make_report("sample-repository")
    )

    updated_report = make_report("sample-repository")
    updated_report["scan"]["total_files"] = 15
    updated_report["summary"]["total_python_files"] = 7

    target = history_service.save_scan(updated_report)

    comparison = history_service.compare_scans(
        baseline["scan_id"],
        target["scan_id"],
    )

    assert comparison is not None
    assert comparison["metrics"]["total_files"]["change"] == 3
    assert comparison["metrics"]["total_python_files"]["change"] == 2


def test_compare_rejects_different_repositories(
    history_service: ScanHistoryService,
) -> None:
    first = history_service.save_scan(make_report("repository-one"))
    second = history_service.save_scan(make_report("repository-two"))

    with pytest.raises(ValueError, match="different repositories"):
        history_service.compare_scans(
            first["scan_id"],
            second["scan_id"],
        )


def test_compare_rejects_same_scan(
    history_service: ScanHistoryService,
) -> None:
    saved = history_service.save_scan(make_report("sample-repository"))

    with pytest.raises(ValueError, match="different scans"):
        history_service.compare_scans(
            saved["scan_id"],
            saved["scan_id"],
        )


def test_compare_returns_none_for_missing_scan(
    history_service: ScanHistoryService,
) -> None:
    saved = history_service.save_scan(make_report("sample-repository"))

    assert history_service.compare_scans(
        saved["scan_id"],
        9999,
    ) is None


def test_save_rejects_missing_repository_path(
    history_service: ScanHistoryService,
) -> None:
    with pytest.raises(ValueError, match="no repository path"):
        history_service.save_scan({"summary": {}})


def test_save_rejects_invalid_risk_score(
    history_service: ScanHistoryService,
) -> None:
    report = make_report("sample-repository", risk_score=150.0)

    with pytest.raises(ValueError, match="invalid risk score"):
        history_service.save_scan(report)


def test_save_rejects_invalid_risk_level(
    history_service: ScanHistoryService,
) -> None:
    report = make_report("sample-repository")
    report["summary"]["risk_level"] = "UNKNOWN"

    with pytest.raises(ValueError, match="invalid risk level"):
        history_service.save_scan(report)
