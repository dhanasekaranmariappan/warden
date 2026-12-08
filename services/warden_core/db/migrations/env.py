"""Alembic environment. Migrations run as the database OWNER (admin URL),
never as the application role, because they create tables, triggers and grants."""

import os

from alembic import context
from sqlalchemy import create_engine, pool

url = context.config.attributes.get("url") or os.environ.get("WARDEN_ADMIN_DB_URL")
if not url:
    raise RuntimeError(
        "Set WARDEN_ADMIN_DB_URL, e.g. postgresql+psycopg://warden:...@localhost:5432/warden"
    )
if url.startswith("postgresql://"):
    url = url.replace("postgresql://", "postgresql+psycopg://", 1)

engine = create_engine(url, poolclass=pool.NullPool)
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=None)
    with context.begin_transaction():
        context.run_migrations()
