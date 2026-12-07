
from __future__ import annotations

import json
import math
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.database import Database
from app.models.scan_history import ScanComparison, ScanHistoryRecord


class ScanHistoryService:
    """Persist and compare repository analysis results."""

    def __init__(self, database: Database) -> None:
        self.database = database

    @staticmethod
    def _finding_identity(finding: dict[str, Any]) -> tuple[str, str, str]:
        """Build a stable finding identity without relying on line numbers."""
        rule_id = str(finding.get("rule_id", "")).strip().upper()
        file_path = str(
            finding.get("file_path", finding.get("file", ""))
        ).strip()
        normalized_path = file_path.replace("\\", "/").casefold()
        title = str(
            finding.get("title", finding.get("message", ""))
        ).strip().casefold()
        return rule_id, normalized_path, title

    @staticmethod
    def _match_findings(
        baseline_findings: list[dict[str, Any]],
        target_findings: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
        """Match findings across scans while preserving duplicate occurrences."""
        baseline_groups: dict[
            tuple[str, str, str], list[dict[str, Any]]
        ] = defaultdict(list)
        target_groups: dict[
            tuple[str, str, str], list[dict[str, Any]]
        ] = defaultdict(list)

        for finding in baseline_findings:
            baseline_groups[
                ScanHistoryService._finding_identity(finding)
            ].append(finding)

        for finding in target_findings:
            target_groups[
                ScanHistoryService._finding_identity(finding)
            ].append(finding)

        added: list[dict[str, Any]] = []
        resolved: list[dict[str, Any]] = []
        unchanged_count = 0

        for identity in sorted(set(baseline_groups) | set(target_groups)):
            baseline_group = baseline_groups.get(identity, [])
            target_group = target_groups.get(identity, [])
            matched_count = min(len(baseline_group), len(target_group))

            unchanged_count += matched_count
            resolved.extend(baseline_group[matched_count:])
            added.extend(target_group[matched_count:])

        return added, resolved, unchanged_count

    @staticmethod
    def _record_from_row(row: Any) -> ScanHistoryRecord:
        """Convert a database row into a history record."""
        return ScanHistoryRecord(
            id=row["id"],
            repository_path=row["repository_path"],
            repository_name=row["repository_name"],
            scanned_at=row["scanned_at"],
            success=bool(row["success"]),
            risk_score=row["risk_score"],
            risk_level=row["risk_level"],
            total_files=row["total_files"],
            total_python_files=row["total_python_files"],
            analyzed_python_files=row["analyzed_python_files"],
            failed_python_files=row["failed_python_files"],
            total_security_findings=row["total_security_findings"],
        )

    @staticmethod
    def _quality_metrics(
        report: dict[str, Any],
    ) -> dict[str, int | float | None]:
        """Extract quality metrics using the Code Quality dashboard's precedence."""
        quality = report.get("code_quality") or {}
        summary = report.get("summary") or {}
        issues = report.get("quality_issues") or []

        quality_score: float | None = None

        for value in (
            quality.get("quality_score"),
            quality.get("score"),
            summary.get("quality_score"),
        ):
            if value is None or isinstance(value, bool):
                continue

            try:
                parsed = float(value)
            except (TypeError, ValueError, OverflowError):
                continue

            if math.isfinite(parsed):
                quality_score = round(parsed, 2)
                break

        total_issues: int | None = None

        for value in (
            quality.get("total_issues"),
            quality.get("total_quality_issues"),
            summary.get("total_quality_issues"),
        ):
            if value is None or isinstance(value, bool):
                continue

            try:
                parsed = int(value)
            except (TypeError, ValueError, OverflowError):
                continue

            if parsed >= 0:
                total_issues = parsed
                break

        if total_issues is None:
            total_issues = len(issues) if isinstance(issues, list) else 0

        return {
            "quality_score": quality_score,
            "total_quality_issues": total_issues,
        }

    def save_scan(self, result: dict[str, Any]) -> dict[str, Any]:
        """Persist a completed analysis report and return its identifiers."""
        repository_path = str(result.get("repository_path", "")).strip()

        if not repository_path:
            raise ValueError("Analysis result has no repository path.")

        summary = result.get("summary") or {}
        scan = result.get("scan") or {}
        risk_assessment = result.get("risk_assessment") or {}

        try:
            risk_score = float(
                summary.get(
                    "risk_score",
                    risk_assessment.get("risk_score", 0.0),
                )
            )
            if not 0 <= risk_score <= 100:
                raise ValueError
        except (TypeError, ValueError, OverflowError):
            raise ValueError(
                "Analysis result contains an invalid risk score."
            ) from None

        risk_level = str(
            summary.get(
                "risk_level",
                risk_assessment.get("risk_level", "LOW"),
            )
        ).upper()

        if risk_level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("Analysis result contains an invalid risk level.")

        scanned_at = datetime.now(UTC).isoformat()
        repository_name = Path(repository_path).name or repository_path

        snapshot = json.dumps(
            result,
            ensure_ascii=False,
            allow_nan=False,
        )

        metrics = {
            "total_files": int(scan.get("total_files", 0)),
            "total_python_files": int(summary.get("total_python_files", 0)),
            "analyzed_python_files": int(
                summary.get("analyzed_python_files", 0)
            ),
            "failed_python_files": int(
                summary.get("failed_python_files", 0)
            ),
            "total_security_findings": int(
                summary.get("total_security_findings", 0)
            ),
        }

        if any(value < 0 for value in metrics.values()):
            raise ValueError(
                "Analysis result contains negative scan metrics."
            )

        with self.database.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO scan_records (
                    repository_path,
                    repository_name,
                    scanned_at,
                    success,
                    risk_score,
                    risk_level,
                    total_files,
                    total_python_files,
                    analyzed_python_files,
                    failed_python_files,
                    total_security_findings,
                    result_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    repository_path,
                    repository_name,
                    scanned_at,
                    int(bool(result.get("success", False))),
                    risk_score,
                    risk_level,
                    metrics["total_files"],
                    metrics["total_python_files"],
                    metrics["analyzed_python_files"],
                    metrics["failed_python_files"],
                    metrics["total_security_findings"],
                    snapshot,
                ),
            )
            scan_id = cursor.lastrowid

        return {
            "scan_id": scan_id,
            "scanned_at": scanned_at,
        }

    def list_history(
        self,
        repository_path: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return paginated scan history with saved quality metrics."""
        if not 1 <= limit <= 100:
            raise ValueError("Limit must be between 1 and 100.")

        if offset < 0:
            raise ValueError("Offset cannot be negative.")

        with self.database.connection() as connection:
            if repository_path:
                count_row = connection.execute(
                    """
                    SELECT COUNT(*) AS total
                    FROM scan_records
                    WHERE repository_path = ?
                    """,
                    (repository_path,),
                ).fetchone()

                rows = connection.execute(
                    """
                    SELECT *
                    FROM scan_records
                    WHERE repository_path = ?
                    ORDER BY scanned_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (repository_path, limit, offset),
                ).fetchall()
            else:
                count_row = connection.execute(
                    "SELECT COUNT(*) AS total FROM scan_records"
                ).fetchone()

                rows = connection.execute(
                    """
                    SELECT *
                    FROM scan_records
                    ORDER BY scanned_at DESC, id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()

        items = []

        for row in rows:
            item = self._record_from_row(row).to_dict()

            try:
                report = json.loads(row["result_json"])
                if not isinstance(report, dict):
                    report = {}
            except (TypeError, json.JSONDecodeError):
                report = {}

            item.update(self._quality_metrics(report))
            items.append(item)

        return {
            "items": items,
            "total": count_row["total"],
            "limit": limit,
            "offset": offset,
        }

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        """Retrieve a complete historical analysis report."""
        with self.database.connection() as connection:
            row = connection.execute(
                "SELECT result_json FROM scan_records WHERE id = ?",
                (scan_id,),
            ).fetchone()

        if row is None:
            return None

        result = json.loads(row["result_json"])
        result["scan_id"] = scan_id
        return result

    def list_repositories(self) -> list[dict[str, Any]]:
        """List repositories with their most recent scan information."""
        with self.database.connection() as connection:
            rows = connection.execute(
                """
                SELECT
                    repository_path,
                    repository_name,
                    COUNT(*) AS total_scans,
                    MAX(scanned_at) AS last_scanned_at
                FROM scan_records
                GROUP BY repository_path, repository_name
                ORDER BY last_scanned_at DESC
                """
            ).fetchall()

        return [dict(row) for row in rows]

    def compare_scans(
        self,
        baseline_scan_id: int,
        target_scan_id: int,
    ) -> dict[str, Any] | None:
        """Compare two scans belonging to the same repository."""
        if baseline_scan_id == target_scan_id:
            raise ValueError("Select two different scans to compare.")

        with self.database.connection() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM scan_records
                WHERE id IN (?, ?)
                """,
                (baseline_scan_id, target_scan_id),
            ).fetchall()

        records = {row["id"]: row for row in rows}

        if (
            baseline_scan_id not in records
            or target_scan_id not in records
        ):
            return None

        baseline = records[baseline_scan_id]
        target = records[target_scan_id]

        if baseline["repository_path"] != target["repository_path"]:
            raise ValueError(
                "Cannot compare scans from different repositories."
            )

        baseline_report = json.loads(baseline["result_json"])
        target_report = json.loads(target["result_json"])

        baseline_findings = baseline_report.get("security_findings") or []
        target_findings = target_report.get("security_findings") or []

        (
            findings_added,
            findings_resolved,
            findings_unchanged,
        ) = self._match_findings(
            baseline_findings,
            target_findings,
        )

        metrics = {
            "total_files": {
                "before": baseline["total_files"],
                "after": target["total_files"],
                "change": target["total_files"] - baseline["total_files"],
            },
            "total_python_files": {
                "before": baseline["total_python_files"],
                "after": target["total_python_files"],
                "change": (
                    target["total_python_files"]
                    - baseline["total_python_files"]
                ),
            },
            "analyzed_python_files": {
                "before": baseline["analyzed_python_files"],
                "after": target["analyzed_python_files"],
                "change": (
                    target["analyzed_python_files"]
                    - baseline["analyzed_python_files"]
                ),
            },
            "total_security_findings": {
                "before": baseline["total_security_findings"],
                "after": target["total_security_findings"],
                "change": (
                    target["total_security_findings"]
                    - baseline["total_security_findings"]
                ),
            },
        }

        comparison = ScanComparison(
            baseline_scan_id=baseline_scan_id,
            target_scan_id=target_scan_id,
            repository_path=target["repository_path"],
            risk_score_change=round(
                target["risk_score"] - baseline["risk_score"],
                2,
            ),
            risk_level_before=baseline["risk_level"],
            risk_level_after=target["risk_level"],
            metrics=metrics,
            findings_added=findings_added,
            findings_resolved=findings_resolved,
            findings_unchanged=findings_unchanged,
        )

        return comparison.to_dict()
