
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from app.analyzers.python_analyzer import PythonAnalyzer
from app.analyzers.security_analyzer import SecurityAnalyzer
from app.services.repository_scanner import RepositoryScanner
from app.services.risk_engine import RiskEngine


@dataclass
class FileAnalysisError:
    file_path: str
    stage: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class RepositoryAnalysisResult:
    repository_path: str
    success: bool
    scan_summary: dict[str, Any]
    total_python_files: int = 0
    analyzed_python_files: int = 0
    failed_python_files: int = 0
    total_security_findings: int = 0
    total_quality_issues: int = 0
    quality_score: float = 0.0
    python_analyses: list[dict[str, Any]] = field(default_factory=list)
    security_findings: list[dict[str, Any]] = field(default_factory=list)
    quality_issues: list[dict[str, Any]] = field(default_factory=list)
    risk_assessment: dict[str, Any] = field(default_factory=dict)
    analysis_errors: list[FileAnalysisError] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository_path": self.repository_path,
            "success": self.success,
            "summary": {
                "total_python_files": self.total_python_files,
                "analyzed_python_files": self.analyzed_python_files,
                "failed_python_files": self.failed_python_files,
                "total_security_findings": self.total_security_findings,
                "total_quality_issues": self.total_quality_issues,
                "quality_score": self.quality_score,
                "risk_score": self.risk_assessment.get("risk_score", 0.0),
                "risk_level": self.risk_assessment.get("risk_level", "LOW"),
            },
            "scan": self.scan_summary,
            "python_analyses": self.python_analyses,
            "security_findings": self.security_findings,
            "code_quality": {
                "quality_score": self.quality_score,
                "total_issues": self.total_quality_issues,
                "issues": self.quality_issues,
            },
            "quality_issues": self.quality_issues,
            "risk_assessment": self.risk_assessment,
            "analysis_errors": [
                error.to_dict() for error in self.analysis_errors
            ],
            "errors": list(self.errors),
        }


class RepositoryAnalysisOrchestrator:
    """
    Coordinates repository scanning, Python structural analysis,
    code-quality analysis, security analysis, and risk assessment.

    Repository code is read as text and parsed statically.
    No repository code is executed and no remote services are contacted.
    """

    def __init__(
        self,
        scanner: RepositoryScanner | None = None,
        python_analyzer: PythonAnalyzer | None = None,
        security_analyzer: SecurityAnalyzer | None = None,
        risk_engine: RiskEngine | None = None,
    ) -> None:
        self.scanner = scanner or RepositoryScanner()
        self.python_analyzer = python_analyzer or PythonAnalyzer()
        self.security_analyzer = security_analyzer or SecurityAnalyzer()
        self.risk_engine = risk_engine or RiskEngine()

    def _read_scanned_file(
        self,
        root: Path,
        relative_path: str,
    ) -> tuple[str | None, str | None]:
        """
        Reads a scanned file only after checking containment and size.

        Returns (source, error_message). A missing source indicates
        that the file could not safely be read.
        """
        relative = Path(relative_path)

        if relative.is_absolute() or ".." in relative.parts:
            return None, "Rejected unsafe relative file path."

        candidate = root / relative

        try:
            if candidate.is_symlink():
                return None, "Symbolic links are not analyzed."

            resolved = candidate.resolve(strict=True)

            try:
                resolved.relative_to(root)
            except ValueError:
                return None, "File resolves outside the repository."

            if not resolved.is_file():
                return None, "Scanned path is no longer a regular file."

            file_size = resolved.stat().st_size

            if file_size > self.scanner.limits.max_file_size_bytes:
                return None, "File exceeds the configured size limit."

            source = resolved.read_text(encoding="utf-8")

        except UnicodeDecodeError:
            return None, "File is not valid UTF-8 text."
        except (OSError, RuntimeError, ValueError):
            return None, "File could not be safely read."

        return source, None

    def analyze(
        self,
        repository_path: str | Path,
    ) -> RepositoryAnalysisResult:
        """
        Runs the complete static analysis pipeline on a local repository.

        Scanner-level failures raise ValueError. Individual file failures
        are recorded so that the remaining repository can still be analyzed.
        """
        scan_result = self.scanner.scan(repository_path)
        root = Path(scan_result.root_path).resolve(strict=True)

        result = RepositoryAnalysisResult(
            repository_path=str(root),
            success=True,
            scan_summary=scan_result.to_dict(),
            errors=list(scan_result.errors),
        )

        python_files = [
            scanned_file
            for scanned_file in scan_result.files
            if scanned_file.language == "Python"
            and scanned_file.extension.lower() == ".py"
        ]

        result.total_python_files = len(python_files)

        all_findings: list[Any] = []
        quality_scores: list[float] = []

        for scanned_file in python_files:
            relative_path = scanned_file.path

            source, read_error = self._read_scanned_file(
                root,
                relative_path,
            )

            if source is None:
                result.failed_python_files += 1
                result.analysis_errors.append(
                    FileAnalysisError(
                        file_path=relative_path,
                        stage="file_read",
                        message=read_error or "Unknown file read error.",
                    )
                )
                continue

            python_result = self.python_analyzer.analyze_source(
                source,
                file_path=relative_path,
            )

            security_result = self.security_analyzer.analyze_source(
                source,
                file_path=relative_path,
            )

            result.analyzed_python_files += 1
            result.python_analyses.append(python_result.to_dict())

            if python_result.success:
                quality_scores.append(python_result.quality_score)
                result.quality_issues.extend(
                    issue.to_dict()
                    for issue in python_result.quality_issues
                )
            else:
                result.analysis_errors.append(
                    FileAnalysisError(
                        file_path=relative_path,
                        stage="python_analysis",
                        message="; ".join(python_result.errors)
                        or "Python structural analysis failed.",
                    )
                )

            if not security_result.success:
                result.analysis_errors.append(
                    FileAnalysisError(
                        file_path=relative_path,
                        stage="security_analysis",
                        message="; ".join(security_result.errors)
                        or "Security analysis failed.",
                    )
                )

            file_findings = list(security_result.findings)
            all_findings.extend(file_findings)

            result.security_findings.extend(
                finding.to_dict() for finding in file_findings
            )

        result.total_security_findings = len(all_findings)
        result.total_quality_issues = len(result.quality_issues)

        if quality_scores:
            result.quality_score = round(
                sum(quality_scores) / len(quality_scores),
                2,
            )

        assessment = self.risk_engine.assess(all_findings)
        result.risk_assessment = assessment.to_dict()

        return result
