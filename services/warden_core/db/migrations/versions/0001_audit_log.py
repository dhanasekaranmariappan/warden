"""Append-only, hash-chained audit log (docs/ARCHITECTURE.md section 5.1).

Revision ID: 0001_audit_log
Revises:
Create Date: 2026-12-08
"""

import os

from alembic import op

revision = "0001_audit_log"
down_revision = None
branch_labels = None
depends_on = None

EVENT_TYPES = (
    "AGENT_REGISTERED",
    "AGENT_UPDATED",
    "AGENT_SUSPENDED",
    "AGENT_REACTIVATED",
    "ACTION_PROPOSED",
    "GUARDRAIL_FINDINGS",
    "POLICY_DECISION",
    "APPROVAL_REQUESTED",
    "APPROVAL_GRANTED",
    "APPROVAL_REJECTED",
    "APPROVAL_EXPIRED",
    "ACTION_EXECUTED",
    "ACTION_FAILED",
    "MODEL_CALL",
    "POLICY_BUNDLE_LOADED",
    "CHECKPOINT",
)


def upgrade() -> None:
    # The application connects as warden_app. Dev password from the environment;
    # in production the role and its secret are managed outside migrations.
    app_pw = os.environ.get("WARDEN_APP_DB_PASSWORD", "change-me-dev").replace("'", "''")
    op.execute(f"""
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'warden_app') THEN
            CREATE ROLE warden_app LOGIN PASSWORD '{app_pw}';
          END IF;
        END $$;
    """)

    types = ", ".join(f"'{t}'" for t in EVENT_TYPES)
    op.execute(f"""
        CREATE TABLE audit_log (
            seq          bigint      PRIMARY KEY CHECK (seq > 0),
            ts           timestamptz NOT NULL,
            event_type   text        NOT NULL CHECK (event_type IN ({types})),
            trace_id     text,
            agent_id     text,
            actor_sub    text,
            payload      jsonb       NOT NULL,
            prev_hash    char(64)    NOT NULL,
            entry_hash   char(64)    NOT NULL UNIQUE,
            signature    text        NOT NULL,
            key_version  integer     NOT NULL
        );
        CREATE INDEX audit_log_trace_id ON audit_log (trace_id);
        CREATE INDEX audit_log_agent_id ON audit_log (agent_id);
    """)

    # Second guard after the grants: even a role WITH update rights is stopped.
    op.execute("""
        CREATE FUNCTION audit_log_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP
            USING ERRCODE = 'insufficient_privilege';
        END $$;

        CREATE TRIGGER audit_log_no_update_delete
          BEFORE UPDATE OR DELETE ON audit_log
          FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

        CREATE TRIGGER audit_log_no_truncate
          BEFORE TRUNCATE ON audit_log
          FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
    """)

    op.execute("""
        GRANT USAGE ON SCHEMA public TO warden_app;
        REVOKE ALL ON audit_log FROM warden_app;
        GRANT SELECT, INSERT ON audit_log TO warden_app;
    """)
    grant_connect = "format('GRANT CONNECT ON DATABASE %I TO warden_app', current_database())"
    op.execute(f"DO $$ BEGIN EXECUTE {grant_connect}; END $$;")


def downgrade() -> None:
    op.execute("""
        DROP TABLE IF EXISTS audit_log;
        DROP FUNCTION IF EXISTS audit_log_append_only();
    """)
