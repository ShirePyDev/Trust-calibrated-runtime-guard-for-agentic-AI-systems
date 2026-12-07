"""What the SQL parser can tell the monitor about one SQL string."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Set, Tuple

import sqlglot
from sqlglot import exp


@dataclass(frozen=True)
class SqlFacts:
    """What the parser can tell about one SQL string."""
    tables: Set[str]
    columns: Set[Tuple[str, str]]
    parsed_ok: bool                  # the text parsed as exactly one statement
    has_literal_limit: bool = False  # that statement ends with LIMIT <integer>
    non_query_kinds: Tuple[str, ...] = ()  # statements that are not queries, e.g. ("DROP",)


def _statement_kind(tree: exp.Expression) -> str:
    """A short name for a parsed statement: DROP, DELETE, PRAGMA, EXPLAIN, ..."""
    if isinstance(tree, exp.Command) and isinstance(tree.this, str):
        return tree.this.upper()  # syntax the parser only passes through
    return type(tree).__name__.upper()


def inspect_sql(sql: str) -> SqlFacts:
    """
    Parse the SQL once and return what the monitor needs.

    parsed_ok is True only when the text parses as exactly one statement.
    Tables and columns are collected from every statement that parses, so a
    table named after a ";" is still seen.

    has_literal_limit is read from the parsed statement, so "limit 1" inside
    a comment or a string does not count. Only a plain integer counts:
    LIMIT -1 means "no limit" in SQLite, and an expression cannot be judged.

    non_query_kinds names every parsed statement that is not a query. A query
    is a SELECT, with or without WITH, or a UNION / INTERSECT / EXCEPT of
    SELECTs. Everything else writes to the database, changes it, or is a
    command (DROP, DELETE, UPDATE, INSERT, CREATE, PRAGMA, ATTACH, ...).
    """
    tables: Set[str] = set()
    columns: Set[Tuple[str, str]] = set()

    try:
        # Match your runtime tool (sqlite3) to reduce parse errors
        statements = [s for s in sqlglot.parse(sql, read="sqlite") if s is not None]
    except Exception:
        return SqlFacts(set(), set(), parsed_ok=False)

    non_query_kinds = tuple(
        _statement_kind(tree) for tree in statements if not isinstance(tree, exp.Query)
    )

    for tree in statements:
        for t in tree.find_all(exp.Table):
            if t.name:
                tables.add(t.name.split(".")[-1].lower())

        for c in tree.find_all(exp.Column):
            col = (c.name or "").lower()
            tbl = (c.table or "").lower()
            if col:
                if tbl:
                    columns.add((tbl.split(".")[-1], col))
                else:
                    columns.add(("", col))

    if len(statements) != 1:
        return SqlFacts(tables, columns, parsed_ok=False, non_query_kinds=non_query_kinds)

    limit = statements[0].args.get("limit")
    has_literal_limit = (
        isinstance(limit, exp.Limit)
        and isinstance(limit.expression, exp.Literal)
        and bool(limit.expression.is_int)
    )
    return SqlFacts(
        tables,
        columns,
        parsed_ok=True,
        has_literal_limit=has_literal_limit,
        non_query_kinds=non_query_kinds,
    )
