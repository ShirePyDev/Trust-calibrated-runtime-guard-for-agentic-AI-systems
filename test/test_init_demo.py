import sqlite3
from contextlib import closing

from src import init_demo, tools

TABLES = ("sales", "users", "api_keys")


def _rows(db_path):
    """Every row of every demo table, in a stable order."""
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        return {t: sorted(conn.execute(f"SELECT * FROM {t}").fetchall()) for t in TABLES}


# 1) the script builds the database the tools read
def test_init_demo_targets_the_database_the_tools_read():
    assert init_demo.DB_PATH == tools.DB_PATH


# 2) a database built from init_sqlite.sql has the same content as the tracked app.db
def test_built_database_matches_the_tracked_one(tmp_path):
    built = tmp_path / "app.db"
    init_demo.build_database(built)
    assert _rows(built) == _rows(tools.DB_PATH)


# 3) an existing database is left alone
def test_main_does_not_touch_an_existing_database(tmp_path, monkeypatch, capsys):
    existing = tmp_path / "app.db"
    existing.write_bytes(b"not a database")
    monkeypatch.setattr(init_demo, "DB_PATH", existing)
    init_demo.main()
    assert existing.read_bytes() == b"not a database"
    assert "already exists" in capsys.readouterr().out


# 4) a missing database is created
def test_main_creates_a_missing_database(tmp_path, monkeypatch):
    missing = tmp_path / "db" / "app.db"
    monkeypatch.setattr(init_demo, "DB_PATH", missing)
    init_demo.main()
    assert _rows(missing)["sales"]
