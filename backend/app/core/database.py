
from __future__ import annotations

import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


class Database:
    """Manage RepoSentry's local SQLite database."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path).expanduser()
        self.initialize()

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Provide a configured database connection."""
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        connection = sqlite3.connect(
            self.database_path,
            timeout=10.0,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")

        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        """Create the database schema when it does not exist."""
        with self.connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repository_path TEXT NOT NULL,
                    repository_name TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    total_files INTEGER NOT NULL DEFAULT 0,
                    total_python_files INTEGER NOT NULL DEFAULT 0,
                    analyzed_python_files INTEGER NOT NULL DEFAULT 0,
                    failed_python_files INTEGER NOT NULL DEFAULT 0,
                    total_security_findings INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS
                    idx_scan_records_repository_path
                ON scan_records(repository_path);

                CREATE INDEX IF NOT EXISTS
                    idx_scan_records_scanned_at
                ON scan_records(scanned_at DESC);

                CREATE INDEX IF NOT EXISTS
                    idx_scan_records_repository_date
                ON scan_records(repository_path, scanned_at DESC);
                """
            )
