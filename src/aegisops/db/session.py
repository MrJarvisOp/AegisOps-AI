from collections.abc import Generator
import sqlite3
from pathlib import Path

from aegisops.config import settings


def _sqlite_path_from_url(url: str) -> str:
    if url == "sqlite:///:memory:":
        return ":memory:"
    prefix = "sqlite:///"
    raw = url[len(prefix) :] if url.startswith(prefix) else url
    path = Path(raw)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def get_connection() -> sqlite3.Connection:
    db_path = _sqlite_path_from_url(settings.database_url)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def get_db() -> Generator[sqlite3.Connection, None, None]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()