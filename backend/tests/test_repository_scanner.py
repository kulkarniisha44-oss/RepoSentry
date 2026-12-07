from pathlib import Path

import pytest

from backend.app.services.repository_scanner import (
    RepositoryScanner,
    ScannerLimits,
)


def test_scanner_detects_supported_files(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / "app.ts").write_text("const value = 1;", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Demo", encoding="utf-8")

    result = RepositoryScanner().scan(tmp_path)

    assert result.total_files == 3
    assert result.language_breakdown["Python"] == 1
    assert result.language_breakdown["TypeScript"] == 1
    assert result.language_breakdown["Markdown"] == 1


def test_scanner_ignores_virtual_environments(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")

    virtual_env = tmp_path / ".venv"
    virtual_env.mkdir()
    (virtual_env / "ignored.py").write_text("print('ignored')", encoding="utf-8")

    result = RepositoryScanner().scan(tmp_path)

    assert result.total_files == 1
    assert result.files[0].path == "main.py"
    assert result.skipped_directories == 1


def test_scanner_skips_sensitive_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / ".env").write_text("API_KEY=example", encoding="utf-8")
    (tmp_path / "private.pem").write_text("private material", encoding="utf-8")
    (tmp_path / ".env.example").write_text("API_KEY=replace-me", encoding="utf-8")

    result = RepositoryScanner().scan(tmp_path)

    scanned_paths = {item.path for item in result.files}

    assert "main.py" in scanned_paths
    assert ".env.example" in scanned_paths
    assert ".env" not in scanned_paths
    assert "private.pem" not in scanned_paths


def test_scanner_respects_file_size_limit(
    tmp_path: Path,
) -> None:
    (tmp_path / "small.py").write_text("x = 1", encoding="utf-8")
    (tmp_path / "large.py").write_text("x" * 100, encoding="utf-8")

    scanner = RepositoryScanner(ScannerLimits(max_file_size_bytes=20))

    result = scanner.scan(tmp_path)

    assert result.total_files == 1
    assert result.files[0].name == "small.py"
    assert result.skipped_files == 1


def test_scanner_respects_maximum_file_count(
    tmp_path: Path,
) -> None:
    for index in range(5):
        (tmp_path / f"file_{index}.py").write_text("x = 1", encoding="utf-8")

    scanner = RepositoryScanner(ScannerLimits(max_files=2))

    result = scanner.scan(tmp_path)

    assert result.total_files == 2
    assert any("Maximum file count reached" in error for error in result.errors)


def test_scanner_rejects_nonexistent_directory(
    tmp_path: Path,
) -> None:
    scanner = RepositoryScanner()

    with pytest.raises(ValueError):
        scanner.scan(tmp_path / "does-not-exist")


def test_scanner_rejects_file_as_repository(
    tmp_path: Path,
) -> None:
    file_path = tmp_path / "not_a_directory.py"
    file_path.write_text("x = 1", encoding="utf-8")

    with pytest.raises(ValueError):
        RepositoryScanner().scan(file_path)


def test_scan_result_can_be_converted_to_dictionary(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")

    result = RepositoryScanner().scan(tmp_path)
    report = result.to_dict()

    assert report["total_files"] == 1
    assert report["files"][0]["path"] == "main.py"
    assert report["language_breakdown"]["Python"] == 1
