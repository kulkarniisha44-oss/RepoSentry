
from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import get_settings
from app.core.database import Database
from app.services.scan_history_service import ScanHistoryService

router = APIRouter(
    prefix="/api/v1/history",
    tags=["Scan History"],
)


def get_history_service() -> ScanHistoryService:
    """Provide the scan history service."""
    settings = get_settings()
    database = Database(settings.database_path)
    return ScanHistoryService(database)


HistoryServiceDependency = Annotated[
    ScanHistoryService,
    Depends(get_history_service),
]


@router.get(
    "",
    summary="List repository scan history",
)
def list_scan_history(
    service: HistoryServiceDependency,
    repository_path: Annotated[
        str | None,
        Query(description="Filter history by exact repository path."),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    """Return paginated historical scan records."""
    try:
        return service.list_history(
            repository_path=repository_path,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None


@router.get(
    "/repositories",
    summary="List tracked repositories",
)
def list_repositories(
    service: HistoryServiceDependency,
) -> dict[str, Any]:
    """Return repositories with saved scan history."""
    return {
        "repositories": service.list_repositories(),
    }


@router.get(
    "/compare/{baseline_scan_id}/{target_scan_id}",
    summary="Compare two repository scans",
)
def compare_scans(
    baseline_scan_id: int,
    target_scan_id: int,
    service: HistoryServiceDependency,
) -> dict[str, Any]:
    """Compare two scans of the same repository."""
    try:
        comparison = service.compare_scans(
            baseline_scan_id=baseline_scan_id,
            target_scan_id=target_scan_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None

    if comparison is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or both scan records were not found.",
        )

    return comparison


@router.get(
    "/{scan_id}",
    summary="Retrieve a historical scan report",
)
def get_historical_scan(
    scan_id: int,
    service: HistoryServiceDependency,
) -> dict[str, Any]:
    """Return the complete saved report for a scan."""
    if scan_id < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scan ID must be a positive integer.",
        )

    report = service.get_scan(scan_id)

    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan record was not found.",
        )

    return report
