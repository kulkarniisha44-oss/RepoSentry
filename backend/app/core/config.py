
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_name: str = "RepoSentry"
    app_version: str = "1.0.0"
    app_description: str = (
        "Local repository code intelligence and security analysis platform."
    )
    allowed_repository_root: Path | None = None
    database_path: Path = Path("data/reposentry.db")


def get_settings() -> Settings:
    """
    Load application settings from environment variables.

    REPOSENTRY_ALLOWED_ROOT optionally restricts which directories
    the API is allowed to analyze.

    REPOSENTRY_DATABASE_PATH optionally changes the SQLite database
    location. By default, the database is stored in backend/data.
    """
    configured_root = os.getenv("REPOSENTRY_ALLOWED_ROOT", "").strip()
    configured_database = os.getenv("REPOSENTRY_DATABASE_PATH", "").strip()

    allowed_root = Path(configured_root).expanduser() if configured_root else None

    default_database = Path(__file__).resolve().parents[2] / "data" / "reposentry.db"

    database_path = (
        Path(configured_database).expanduser()
        if configured_database
        else default_database
    )

    return Settings(
        allowed_repository_root=allowed_root,
        database_path=database_path,
    )
