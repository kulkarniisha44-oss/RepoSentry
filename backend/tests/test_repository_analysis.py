from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.repository_analysis import (
    RepositoryAnalysisOrchestrator,
)


def create_repository(
    tmp_path: Path,
    files: dict[str, str],
) -> Path:
    for relative_path, content in files.items():
        file_path = tmp_path / relative_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")

    return tmp_path


def test_orchestrator_analyzes_python_repository(
    tmp_path: Path,
) -> None:
    repository = create_repository(
        tmp_path,
        {
            "main.py": (
                "def calculate(value):\n"
                "    if value > 10:\n"
                "        return eval(str(value))\n"
                "    return value\n"
            ),
            "README.md": "# Example repository\n",
            "config.json": '{"enabled": true}\n',
        },
    )

    result = RepositoryAnalysisOrchestrator().analyze(repository)

    assert result.success is True
    assert result.total_python_files == 1
    assert result.analyzed_python_files == 1
    assert result.failed_python_files == 0
    assert result.total_security_findings >= 1

    assert result.python_analyses[0]["success"] is True
    assert result.python_analyses[0]["metrics"]["total_functions"] == 1

    assert any(finding["rule_id"] == "SEC001" for finding in result.security_findings)

    assert result.risk_assessment["total_findings"] >= 1
    assert result.risk_assessment["risk_score"] > 0


def test_orchestrator_handles_empty_repository(
    tmp_path: Path,
) -> None:
    result = RepositoryAnalysisOrchestrator().analyze(tmp_path)

    assert result.success is True
    assert result.total_python_files == 0
    assert result.analyzed_python_files == 0
    assert result.total_security_findings == 0
    assert result.risk_assessment["risk_score"] == 0
    assert result.risk_assessment["risk_level"] == "LOW"


def test_orchestrator_ignores_non_python_files(
    tmp_path: Path,
) -> None:
    repository = create_repository(
        tmp_path,
        {
            "index.js": "eval('console.log(1)')\n",
            "README.md": "# Documentation\n",
            "settings.json": '{"debug": false}\n',
        },
    )

    result = RepositoryAnalysisOrchestrator().analyze(repository)

    assert result.total_python_files == 0
    assert result.analyzed_python_files == 0
    assert result.total_security_findings == 0


def test_orchestrator_handles_invalid_python_syntax(
    tmp_path: Path,
) -> None:
    repository = create_repository(
        tmp_path,
        {
            "broken.py": "def broken(:\n    pass\n",
        },
    )

    result = RepositoryAnalysisOrchestrator().analyze(repository)

    assert result.success is True
    assert result.total_python_files == 1
    assert result.analyzed_python_files == 1
    assert result.python_analyses[0]["success"] is False
    assert result.python_analyses[0]["syntax_error"] is not None
    assert any(error.stage == "python_analysis" for error in result.analysis_errors)


def test_orchestrator_aggregates_findings_across_files(
    tmp_path: Path,
) -> None:
    repository = create_repository(
        tmp_path,
        {
            "first.py": "result = eval('1 + 1')\n",
            "nested/second.py": "exec('print(2)')\n",
            "safe.py": "def add(a, b):\n    return a + b\n",
        },
    )

    result = RepositoryAnalysisOrchestrator().analyze(repository)

    assert result.total_python_files == 3
    assert result.analyzed_python_files == 3
    assert result.total_security_findings >= 2

    finding_paths = {finding["file_path"] for finding in result.security_findings}

    assert "first.py" in finding_paths
    assert "nested/second.py" in finding_paths

    assert result.risk_assessment["total_findings"] == result.total_security_findings


def test_result_serializes_to_json(
    tmp_path: Path,
) -> None:
    repository = create_repository(
        tmp_path,
        {
            "app.py": "def greet():\n    return 'hello'\n",
        },
    )

    result = RepositoryAnalysisOrchestrator().analyze(repository)

    serialized = json.dumps(result.to_dict())
    restored = json.loads(serialized)

    assert restored["success"] is True
    assert restored["summary"]["total_python_files"] == 1
    assert "risk_assessment" in restored
    assert "security_findings" in restored


def test_orchestrator_rejects_nonexistent_repository(
    tmp_path: Path,
) -> None:
    missing_path = tmp_path / "does-not-exist"

    with pytest.raises(ValueError):
        RepositoryAnalysisOrchestrator().analyze(missing_path)


def test_orchestrator_rejects_file_as_repository(
    tmp_path: Path,
) -> None:
    file_path = tmp_path / "not_a_directory.py"
    file_path.write_text("print('hello')", encoding="utf-8")

    with pytest.raises(ValueError):
        RepositoryAnalysisOrchestrator().analyze(file_path)
