"""Fixtures for tests that need a real Postgres.

Set WARDEN_TEST_ADMIN_DB_URL to a superuser connection on any database of the server,
e.g. postgresql://warden:change-me-dev@localhost:5432/postgres. Each test gets its own
fresh database, migrated with Alembic, and dropped afterwards.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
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


class FakeKeycloak:
    """Records calls. `delay` simulates a slow or hanging Keycloak."""

    def __init__(self, delay: float = 0.0, fail: bool = False) -> None:
        self.delay, self.fail = delay, fail
        self.calls: list[tuple[str, bool]] = []

    def set_client_enabled(self, client_id: str, enabled: bool) -> str:
        time.sleep(self.delay)
        if self.fail:
            raise httpx.ConnectError("keycloak down")
        self.calls.append((client_id, enabled))
        return "enabled" if enabled else "disabled, sessions logged out"


class FakeBao:
    def __init__(self) -> None:
        self.revoked: list[str] = []

    def revoke(self, client_id: str) -> str:
        self.revoked.append(client_id)
        return "tokens revoked"


@pytest.fixture(autouse=True)
def _never_touch_the_real_keycloak(monkeypatch: pytest.MonkeyPatch) -> None:
    """Integration tests run next to the dev stack. A suspend through the real
    KeycloakAdmin would disable the agent clients in the developer's Keycloak and leave
    them disabled, so every test must pass FakeKeycloak (build_deps(identity_admin=...))."""
    from warden_core.services.killswitch import KeycloakAdmin

    def refuse(self: object, client_id: str, enabled: bool) -> str:
        raise AssertionError(
            f"test reached the real Keycloak admin API ({client_id} enabled={enabled}); "
            "pass identity_admin=FakeKeycloak() to build_deps"
        )

    monkeypatch.setattr(KeycloakAdmin, "set_client_enabled", refuse)
