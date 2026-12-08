"""Fixtures for tests that need a real Postgres.

Set WARDEN_TEST_ADMIN_DB_URL to a superuser connection on any database of the server,
e.g. postgresql://warden:change-me-dev@localhost:5432/postgres. Each test gets its own
fresh database, migrated with Alembic, and dropped afterwards.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from psycopg.conninfo import conninfo_to_dict, make_conninfo

ROOT = Path(__file__).parents[2]
ADMIN_URL = os.environ.get("WARDEN_TEST_ADMIN_DB_URL")
APP_PW = os.environ.get("WARDEN_APP_DB_PASSWORD", "change-me-dev")


@dataclass(frozen=True)
class PgDatabase:
    admin_dsn: str  # superuser on the test database
    app_dsn: str  # warden_app (INSERT + SELECT only on audit_log)


@pytest.fixture
def db() -> Iterator[PgDatabase]:
    if not ADMIN_URL:
        pytest.skip("WARDEN_TEST_ADMIN_DB_URL not set")
    name = f"warden_test_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(ADMIN_URL, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    admin_dsn = make_conninfo(ADMIN_URL, dbname=name)
    app_dsn = make_conninfo(ADMIN_URL, dbname=name, user="warden_app", password=APP_PW)

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "services/warden_core/db/migrations"))
    params = conninfo_to_dict(admin_dsn)
    cfg.attributes["url"] = (
        f"postgresql+psycopg://{params.get('user', '')}:{params.get('password', '')}"
        f"@{params.get('host', 'localhost')}:{params.get('port', 5432)}/{name}"
    )
    command.upgrade(cfg, "head")
    try:
        yield PgDatabase(admin_dsn, app_dsn)
    finally:
        with psycopg.connect(ADMIN_URL, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
