"""Pending actions waiting for a human decision (ARCHITECTURE 4.2, 5.1).

Revision ID: 0003_approvals
Revises: 0002_registry
Create Date: 2026-12-09
"""

from alembic import op

revision = "0003_approvals"
down_revision = "0002_registry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE pending_actions (
            id             uuid PRIMARY KEY,
            action_id      uuid NOT NULL UNIQUE,
            agent_id       text NOT NULL REFERENCES agents(id),
            requester_sub  text NOT NULL,
            requester      jsonb NOT NULL,   -- {sub, username, roles} at request time
            chain          jsonb NOT NULL,
            tool           text NOT NULL REFERENCES tools(name),
            -- Exact parameters to run after approval. Kept here (not in the audit log)
            -- because they can contain personal data; access is limited to warden_app.
            params         jsonb NOT NULL,
            params_sha256  char(64) NOT NULL,
            reasons        jsonb NOT NULL,
            findings       jsonb NOT NULL,
            required_role  text NOT NULL,
            status         text NOT NULL
                           CHECK (status IN ('pending','approved','rejected','expired','executed','failed')),
            decided_by     text,
            decided_at     timestamptz,
            decision_note  text,
            result         jsonb,
            expires_at     timestamptz NOT NULL,
            trace_id       text NOT NULL,
            created_at     timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX pending_actions_status ON pending_actions (status, expires_at);
        GRANT SELECT, INSERT, UPDATE ON pending_actions TO warden_app;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS pending_actions;")
