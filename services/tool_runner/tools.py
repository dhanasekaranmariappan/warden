"""Tool implementations. Each one validates its own inputs again (defence in depth)."""

from __future__ import annotations

import smtplib
import sqlite3
from collections.abc import Callable
from email.message import EmailMessage
from pathlib import Path
from typing import Any


class ToolError(Exception):
    pass


class NotImplementedTool(ToolError):
    pass


Mailer = Callable[[EmailMessage], None]


def smtp_mailer(host: str, port: int) -> Mailer:
    def send(msg: EmailMessage) -> None:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.send_message(msg)

    return send


class Tools:
    def __init__(
        self,
        docs_dir: Path,
        customers_sql: Path,
        *,
        mailer: Mailer | None = None,
        mail_from: str = "warden-agents@warden.local",
    ) -> None:
        self._docs = docs_dir.resolve()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.executescript(customers_sql.read_text(encoding="utf-8"))
        self._db.execute("PRAGMA query_only = ON")  # read-only from here on
        self._mailer = mailer
        self._from = mail_from

    def run(self, tool: str, params: dict[str, Any]) -> Any:
        if tool == "read_file":
            return self.read_file(str(params["path"]))
        if tool == "query_customers":
            return self.query_customers(str(params["region"]), int(params.get("limit", 10)))
        if tool == "send_email":
            return self.send_email(
                [str(t) for t in params["to"]],
                str(params["subject"]),
                str(params["body"]),
                [str(a) for a in params.get("attachments", [])],
            )
        if tool == "http_get":
            raise NotImplementedTool("http_get is implemented in a later milestone")
        raise ToolError(f"unknown tool {tool!r}")

    def _doc(self, path: str) -> Path:
        target = (self._docs / path).resolve()
        if not target.is_relative_to(self._docs) or not target.is_file():
            raise ToolError("file not found in the document store")
        return target

    def read_file(self, path: str) -> dict[str, Any]:
        return {"path": path, "content": self._doc(path).read_text(encoding="utf-8")[:20_000]}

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

    def send_email(
        self, to: list[str], subject: str, body: str, attachments: list[str]
    ) -> dict[str, Any]:
        if self._mailer is None:
            raise ToolError("no mail server configured")
        if not 1 <= len(to) <= 10:
            raise ToolError("between 1 and 10 recipients")
        msg = EmailMessage()
        msg["From"] = self._from
        msg["To"] = ", ".join(to)
        msg["Subject"] = subject[:200]
        msg.set_content(body[:20_000])
        for name in attachments[:5]:
            path = self._doc(name)
            msg.add_attachment(
                path.read_bytes(), maintype="text", subtype="plain", filename=path.name
            )
        self._mailer(msg)
        return {"sent": True, "recipients": len(to), "attachments": len(attachments)}
