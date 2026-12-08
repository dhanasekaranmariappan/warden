"""Tool implementations. Each one validates its own inputs again (defence in depth)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class ToolError(Exception):
    pass


class NotImplementedTool(ToolError):
    pass


class Tools:
    def __init__(self, docs_dir: Path, customers_sql: Path) -> None:
        self._docs = docs_dir.resolve()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.executescript(customers_sql.read_text(encoding="utf-8"))
        self._db.execute("PRAGMA query_only = ON")  # read-only from here on

    def run(self, tool: str, params: dict[str, Any]) -> Any:
        if tool == "read_file":
            return self.read_file(str(params["path"]))
        if tool == "query_customers":
            return self.query_customers(str(params["region"]), int(params.get("limit", 10)))
        if tool in {"send_email", "http_get"}:
            raise NotImplementedTool(f"{tool} is implemented in a later milestone")
        raise ToolError(f"unknown tool {tool!r}")

    def read_file(self, path: str) -> dict[str, Any]:
        target = (self._docs / path).resolve()
        if not target.is_relative_to(self._docs) or not target.is_file():
            raise ToolError("file not found in the document store")
        return {"path": path, "content": target.read_text(encoding="utf-8")[:20_000]}

    def query_customers(self, region: str, limit: int) -> dict[str, Any]:
        if region not in {"EU", "APAC", "NA"} or not 1 <= limit <= 50:
            raise ToolError("invalid query")
        rows = self._db.execute(
            "SELECT id, name, email, region, segment FROM customers WHERE region = ? "
            "ORDER BY id LIMIT ?",
            (region, limit),
        ).fetchall()
        cols = ("id", "name", "email", "region", "segment")
        return {"rows": [dict(zip(cols, r, strict=True)) for r in rows], "count": len(rows)}
