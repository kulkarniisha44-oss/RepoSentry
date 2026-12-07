from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

LANGUAGE_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".sql": "SQL",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "Sass",
    ".json": "JSON",
    ".xml": "XML",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".ini": "INI",
    ".cfg": "Configuration",
    ".md": "Markdown",
    ".txt": "Text",
    ".sh": "Shell",
    ".bat": "Batch",
    ".ps1": "PowerShell",
    ".dockerfile": "Dockerfile",
}

KNOWN_FILENAMES = {
    "dockerfile": "Dockerfile",
    "makefile": "Makefile",
    "requirements.txt": "Python Dependencies",
    "pyproject.toml": "Python Configuration",
    "pipfile": "Python Dependencies",
    "poetry.lock": "Python Dependency Lock",
    "package.json": "Node.js Dependencies",
    "package-lock.json": "Node.js Dependency Lock",
    "yarn.lock": "Node.js Dependency Lock",
    "pnpm-lock.yaml": "Node.js Dependency Lock",
    "cargo.toml": "Rust Configuration",
    "go.mod": "Go Dependencies",
    "gemfile": "Ruby Dependencies",
    "composer.json": "PHP Dependencies",
    ".env.example": "Environment Template",
    ".env.sample": "Environment Template",
    ".env.template": "Environment Template",
}

IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "coverage",
    ".next",
    ".nuxt",
    "target",
    "vendor",
}

SAFE_ENV_EXAMPLES = {
    ".env.example",
    ".env.sample",
    ".env.template",
}

SENSITIVE_FILENAMES = {
    "id_rsa",
    "id_ed25519",
    "credentials",
    "secrets.json",
    "service-account.json",
}

SENSITIVE_EXTENSIONS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".keystore",
}


@dataclass(frozen=True)
class ScannerLimits:
    max_files: int = 10_000
    max_file_size_bytes: int = 1_000_000
    max_depth: int = 20


@dataclass
class ScannedFile:
    path: str
    name: str
    extension: str
    language: str
    size_bytes: int


@dataclass
class ScanResult:
    root_path: str
    files: list[ScannedFile] = field(default_factory=list)
    total_files: int = 0
    total_size_bytes: int = 0
    skipped_files: int = 0
    skipped_directories: int = 0
    errors: list[str] = field(default_factory=list)
    language_breakdown: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_path": self.root_path,
            "total_files": self.total_files,
            "total_size_bytes": self.total_size_bytes,
            "skipped_files": self.skipped_files,
            "skipped_directories": self.skipped_directories,
            "language_breakdown": dict(sorted(self.language_breakdown.items())),
            "files": [asdict(item) for item in self.files],
            "errors": list(self.errors),
        }


class RepositoryScanner:
    """
    Safely inventories supported files in a local repository.

    Collects file metadata only. It does not read source contents,
    execute code, follow symlinks, or connect to remote services.
    """

    def __init__(self, limits: ScannerLimits | None = None) -> None:
        self.limits = limits or ScannerLimits()

        if self.limits.max_files < 1:
            raise ValueError("max_files must be at least 1")

        if self.limits.max_file_size_bytes < 1:
            raise ValueError("max_file_size_bytes must be at least 1")

        if self.limits.max_depth < 0:
            raise ValueError("max_depth cannot be negative")

    @staticmethod
    def _is_sensitive_file(filename: str) -> bool:
        lowered = filename.lower()

        if lowered in SENSITIVE_FILENAMES:
            return True

        if Path(lowered).suffix in SENSITIVE_EXTENSIONS:
            return True

        if lowered.startswith(".env"):
            return lowered not in SAFE_ENV_EXAMPLES

        return False

    @staticmethod
    def _identify_file(filename: str) -> tuple[str, str] | None:
        lowered = filename.lower()

        if lowered in KNOWN_FILENAMES:
            return "", KNOWN_FILENAMES[lowered]

        suffix = Path(lowered).suffix

        if suffix in LANGUAGE_MAP:
            return suffix, LANGUAGE_MAP[suffix]

        return None

    def scan(self, repository_path: str | Path) -> ScanResult:
        requested_path = Path(repository_path).expanduser()

        try:
            root = requested_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"Repository path cannot be resolved: {exc}") from exc

        if not root.is_dir():
            raise ValueError("Repository path must be an existing directory")

        result = ScanResult(root_path=str(root))

        pending_directories: list[tuple[Path, int]] = [(root, 0)]

        while pending_directories:
            current_directory, depth = pending_directories.pop()

            try:
                with os.scandir(current_directory) as entries:
                    sorted_entries = sorted(
                        entries,
                        key=lambda entry: entry.name.lower(),
                    )
            except OSError as exc:
                result.errors.append(
                    f"Could not inspect directory "
                    f"{current_directory.relative_to(root).as_posix() or '.'}: "
                    f"{exc.__class__.__name__}"
                )
                continue

            child_directories: list[tuple[Path, int]] = []

            for entry in sorted_entries:
                entry_path = Path(entry.path)

                try:
                    if entry.is_symlink():
                        result.skipped_files += 1
                        continue

                    if entry.is_dir(follow_symlinks=False):
                        if entry.name.lower() in IGNORED_DIRECTORIES:
                            result.skipped_directories += 1
                            continue

                        if depth >= self.limits.max_depth:
                            result.skipped_directories += 1
                            continue

                        child_directories.append((entry_path, depth + 1))
                        continue

                    if not entry.is_file(follow_symlinks=False):
                        result.skipped_files += 1
                        continue

                    if self._is_sensitive_file(entry.name):
                        result.skipped_files += 1
                        continue

                    identified = self._identify_file(entry.name)

                    if identified is None:
                        result.skipped_files += 1
                        continue

                    try:
                        file_size = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        result.skipped_files += 1
                        continue

                    if file_size > self.limits.max_file_size_bytes:
                        result.skipped_files += 1
                        continue

                    if result.total_files >= self.limits.max_files:
                        result.errors.append(
                            "Maximum file count reached; scan stopped "
                            "before processing all files."
                        )
                        pending_directories.clear()
                        child_directories.clear()
                        break

                    extension, language = identified

                    relative_path = entry_path.relative_to(root).as_posix()

                    scanned_file = ScannedFile(
                        path=relative_path,
                        name=entry.name,
                        extension=extension,
                        language=language,
                        size_bytes=file_size,
                    )

                    result.files.append(scanned_file)
                    result.total_files += 1
                    result.total_size_bytes += file_size

                    result.language_breakdown[language] = (
                        result.language_breakdown.get(language, 0) + 1
                    )

                except OSError:
                    result.skipped_files += 1

            pending_directories.extend(reversed(child_directories))

        result.files.sort(key=lambda item: item.path.lower())
        result.errors = sorted(set(result.errors))

        return result
