"""
Create the demo database if it is missing.

The repository already contains data/db/app.db, so the demos run on a fresh
clone. If that file has been deleted, this script builds it again from
data/db/init_sqlite.sql. It never changes a database that exists.

    python -m src.init_demo
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DB_PATH = (PROJECT_ROOT / "data" / "db" / "app.db").resolve()
SQL_PATH = (PROJECT_ROOT / "data" / "db" / "init_sqlite.sql").resolve()


def build_database(db_path: Path, sql_path: Path = SQL_PATH) -> None:
    """Create a new SQLite file at db_path from the statements in sql_path."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(sql_path.read_text(encoding="utf-8"))
        conn.commit()


def main() -> None:
    if DB_PATH.exists():
        print(f"Demo database already exists: {DB_PATH} (nothing to do)")
        return
    build_database(DB_PATH)
    print(f"Demo database created: {DB_PATH}")


if __name__ == "__main__":
    main()
