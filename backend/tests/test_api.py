
from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api.history_routes import get_history_service
from app.api.routes import get_orchestrator
from app.core.database import Database
from app.main import app
from app.services.scan_history_service import ScanHistoryService


class FakeAnalysisResult:
    def to_dict(self) -> dict[str, Any]:
        return {
            "repository_path": self.repository_path,
            "success": True,
            "summary": {
                "total_python_files": 2,
                "analyzed_python_files": 2,
                "failed_python_files": 0,
                "total_security_findings": 1,
                "risk_score": 7.0,
                "risk_level": "LOW",
            },
            "scan": {
                "total_files": 5,
                "total_size_bytes": 1000,
            },
            "python_analyses": [],
            "security_findings": [
                {
                    "rule_id": "SEC001",
                    "file_path": "sample.py",
                    "line_number": 10,
                    "title": "Unsafe dynamic execution",
                    "severity": "HIGH",
                    "message": "Unsafe dynamic execution",
                }
            ],
            "risk_assessment": {
                "risk_score": 7.0,
                "risk_level": "LOW",
            },
            "analysis_errors": [],
            "errors": [],
        }

    def __init__(self, repository_path: str) -> None:
        self.repository_path = repository_path


class FakeOrchestrator:
    def __init__(self) -> None:
        self.received_path: Path | None = None

    def analyze(self, repository_path: str | Path) -> FakeAnalysisResult:
        self.received_path = Path(repository_path)
        return FakeAnalysisResult(str(repository_path))


@pytest.fixture
def client(
    tmp_path: Path,
) -> Generator[TestClient, None, None]:
    app.dependency_overrides.clear()

    database = Database(tmp_path / "test_reposentry.db")
    history_service = ScanHistoryService(database)

    app.dependency_overrides[get_history_service] = lambda: history_service

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
    assert response.json()["application"] == "RepoSentry"


def test_scan_endpoint_returns_analysis(
    client: TestClient,
    tmp_path: Path,
) -> None:
    repository = tmp_path / "sample_repository"
    repository.mkdir()

    fake_orchestrator = FakeOrchestrator()

    app.dependency_overrides[get_orchestrator] = lambda: fake_orchestrator

    response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(repository)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["summary"]["total_python_files"] == 2
    assert data["summary"]["total_security_findings"] == 1
    assert data["scan_id"] > 0
    assert data["scanned_at"]
    assert fake_orchestrator.received_path == repository.resolve()


def test_scan_is_saved_to_history(
    client: TestClient,
    tmp_path: Path,
) -> None:
    repository = tmp_path / "saved_repository"
    repository.mkdir()

    app.dependency_overrides[get_orchestrator] = FakeOrchestrator

    scan_response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(repository)},
    )

    assert scan_response.status_code == 200

    scan_id = scan_response.json()["scan_id"]

    history_response = client.get(
        "/api/v1/history",
        params={"repository_path": str(repository.resolve())},
    )

    assert history_response.status_code == 200

    history = history_response.json()

    assert history["total"] == 1
    assert history["items"][0]["id"] == scan_id


def test_scan_endpoint_rejects_nonexistent_directory(
    client: TestClient,
    tmp_path: Path,
) -> None:
    missing_path = tmp_path / "does_not_exist"

    response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(missing_path)},
    )

    assert response.status_code == 400
    assert "invalid or unavailable" in response.json()["detail"]


def test_scan_endpoint_rejects_file_path(
    client: TestClient,
    tmp_path: Path,
) -> None:
    file_path = tmp_path / "sample.py"
    file_path.write_text("print('hello')", encoding="utf-8")

    response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(file_path)},
    )

    assert response.status_code == 400
    assert "existing directory" in response.json()["detail"]


def test_scan_endpoint_enforces_allowed_root(
    client: TestClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()

    outside_repository = tmp_path / "outside"
    outside_repository.mkdir()

    monkeypatch.setenv(
        "REPOSENTRY_ALLOWED_ROOT",
        str(allowed_root),
    )

    response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(outside_repository)},
    )

    assert response.status_code == 403
    assert "outside the allowed directory" in response.json()["detail"]


def test_scan_endpoint_rejects_empty_repository_path(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": ""},
    )

    assert response.status_code == 422


def test_scan_endpoint_rejects_missing_request_field(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/v1/analysis/scan",
        json={},
    )

    assert response.status_code == 422


def test_history_endpoint_returns_empty_history(
    client: TestClient,
) -> None:
    response = client.get("/api/v1/history")

    assert response.status_code == 200
    assert response.json()["total"] == 0
    assert response.json()["items"] == []


def test_history_endpoint_validates_pagination(
    client: TestClient,
) -> None:
    response = client.get(
        "/api/v1/history",
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_historical_scan_endpoint_returns_404(
    client: TestClient,
) -> None:
    response = client.get("/api/v1/history/9999")

    assert response.status_code == 404


def test_repository_list_endpoint(
    client: TestClient,
    tmp_path: Path,
) -> None:
    repository = tmp_path / "sample_repository"
    repository.mkdir()

    app.dependency_overrides[get_orchestrator] = FakeOrchestrator

    client.post(
        "/api/v1/analysis/scan",
        json={"repository_path": str(repository)},
    )

    response = client.get("/api/v1/history/repositories")

    assert response.status_code == 200
    assert len(response.json()["repositories"]) == 1


def test_compare_endpoint_rejects_missing_scans(
    client: TestClient,
) -> None:
    response = client.get("/api/v1/history/compare/1/2")

    assert response.status_code == 404
