import re
import sqlite3
from typing import Any

from app.config import settings


def _connect_target() -> sqlite3.Connection:
    conn = sqlite3.connect(settings.target_db_path)
    conn.row_factory = sqlite3.Row
    return conn


async def db_list_tables() -> dict[str, Any]:
    with _connect_target() as conn:
        tables = [
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        summary = []
        for tbl in tables:
            count = conn.execute(f'SELECT COUNT(*) AS cnt FROM "{tbl}"').fetchone()["cnt"]
            cols = [c["name"] for c in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
            summary.append({"table": tbl, "row_count": count, "columns": cols})
    return {"database": settings.target_db_path.name, "tables": summary}


async def db_query_readonly(query: str) -> dict[str, Any]:
    stripped = query.strip()
    if not re.match(r"^(SELECT|PRAGMA|EXPLAIN)\b", stripped, flags=re.IGNORECASE):
        raise ValueError("db_query_readonly only allows SELECT, PRAGMA, or EXPLAIN queries.")

    with _connect_target() as conn:
        cursor = conn.execute(stripped)
        rows = [dict(row) for row in cursor.fetchmany(100)]
    return {"row_count": len(rows), "rows": rows}


async def db_execute_sql(query: str) -> dict[str, Any]:
    stripped = query.strip()
    with _connect_target() as conn:
        cursor = conn.execute(stripped)
        conn.commit()
        return {
            "affected_rows": cursor.rowcount,
            "last_row_id": cursor.lastrowid,
            "statement": stripped[:200],
        }
