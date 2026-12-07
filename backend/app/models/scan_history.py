
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class ScanHistoryRecord:
    """Represent one persisted repository scan."""

    id: int
    repository_path: str
    repository_name: str
    scanned_at: str
    success: bool
    risk_score: float
    risk_level: str
    total_files: int
    total_python_files: int
    analyzed_python_files: int
    failed_python_files: int
    total_security_findings: int

    def to_dict(self) -> dict[str, Any]:
        """Convert the record into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class ScanComparison:
    """Represent changes between two repository scans."""

    baseline_scan_id: int
    target_scan_id: int
    repository_path: str
    risk_score_change: float
    risk_level_before: str
    risk_level_after: str
    metrics: dict[str, dict[str, int]]
    findings_added: list[dict[str, Any]]
    findings_resolved: list[dict[str, Any]]
    findings_unchanged: int

    def to_dict(self) -> dict[str, Any]:
        """Convert the comparison into a JSON-compatible dictionary."""
        return asdict(self)
