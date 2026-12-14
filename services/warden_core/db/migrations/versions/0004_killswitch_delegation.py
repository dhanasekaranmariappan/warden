"""New audit event types for the kill switch and delegation (ARCHITECTURE 4.3, 4.4, 5.4).

Only the CHECK constraint on event_type changes; no audit row is touched.

Revision ID: 0004_killswitch_delegation
Revises: 0003_approvals
Create Date: 2026-12-14
"""

from alembic import op

revision = "0004_killswitch_delegation"
down_revision = "0003_approvals"
branch_labels = None
depends_on = None

# The M1 list (0001_audit_log.EVENT_TYPES), repeated so this revision stands on its own.
M1_TYPES = (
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
NEW_TYPES = ("AGENT_CREDENTIALS_REVOKED", "DELEGATION_GRANTED")


def _types(extra: tuple[str, ...]) -> str:
    return ", ".join(f"'{t}'" for t in (*M1_TYPES, *extra))


def upgrade() -> None:
    op.execute(f"""
        ALTER TABLE audit_log DROP CONSTRAINT audit_log_event_type_check;
        ALTER TABLE audit_log ADD CONSTRAINT audit_log_event_type_check
            CHECK (event_type IN ({_types(NEW_TYPES)}));
    """)


def downgrade() -> None:
    op.execute(f"""
        ALTER TABLE audit_log DROP CONSTRAINT audit_log_event_type_check;
        ALTER TABLE audit_log ADD CONSTRAINT audit_log_event_type_check
            CHECK (event_type IN ({_types(())})) NOT VALID;
    """)
