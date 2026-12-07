
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.api.history_routes import get_history_service
from app.core.config import get_settings
from app.services.repository_analysis import RepositoryAnalysisOrchestrator
from app.services.scan_history_service import ScanHistoryService

router = APIRouter(
    prefix="/api/v1/analysis",
    tags=["Repository Analysis"],
)


class RepositoryScanRequest(BaseModel):
    repository_path: Annotated[
        str,
        Field(
            min_length=1,
            max_length=4096,
            description="Absolute or relative path to a local repository directory.",
            examples=["C:/Projects/MyRepository"],
        ),
    ]


def get_orchestrator() -> RepositoryAnalysisOrchestrator:
    """Provide the repository analysis orchestrator."""
    return RepositoryAnalysisOrchestrator()


def validate_repository_path(repository_path: str) -> Path:
    """Resolve and validate a repository directory."""
    try:
        resolved_path = Path(repository_path).expanduser().resolve(
            strict=True
        )
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The requested repository path is invalid or unavailable.",
        ) from None

    if not resolved_path.is_dir():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The requested path must be an existing directory.",
        )

    allowed_root = get_settings().allowed_repository_root

    if allowed_root is not None:
        try:
            resolved_root = allowed_root.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="The configured repository access root is unavailable.",
            ) from None

        try:
            resolved_path.relative_to(resolved_root)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The requested repository is outside the allowed directory.",
            ) from None

    return resolved_path


@router.post(
    "/scan",
    summary="Analyze a local repository",
    description=(
        "Scans a local repository and performs Python code intelligence, "
        "static security analysis, and risk assessment. Repository code "
        "is never executed. Successful scan reports are saved to local "
        "scan history."
    ),
)
def scan_repository(
    request: RepositoryScanRequest,
    orchestrator: Annotated[
        RepositoryAnalysisOrchestrator,
        Depends(get_orchestrator),
    ],
    history_service: Annotated[
        ScanHistoryService,
        Depends(get_history_service),
    ],
) -> dict[str, Any]:
    """Analyze a local repository and persist its completed report."""
    repository_path = validate_repository_path(request.repository_path)

    try:
        result = orchestrator.analyze(repository_path)
        report = result.to_dict()

        history_metadata = history_service.save_scan(report)

        report["scan_id"] = history_metadata["scan_id"]
        report["scanned_at"] = history_metadata["scanned_at"]

        return report

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None
