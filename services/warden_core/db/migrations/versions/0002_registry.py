"""Agent registry and tool catalogue, with demo seed data (docs/ARCHITECTURE.md 5.1).

Revision ID: 0002_registry
Revises: 0001_audit_log
Create Date: 2026-12-08
"""

import json

from alembic import op

revision = "0002_registry"
down_revision = "0001_audit_log"
branch_labels = None
depends_on = None

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a document from the sample document store",
        "side_effect": "read",
        "default_classification": "internal",
        "params_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9_][A-Za-z0-9_./-]*$",
                    "maxLength": 200,
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "query_customers",
        "description": "Read-only customer lookup by region",
        "side_effect": "read",
        "default_classification": "personal",
        "params_schema": {
            "type": "object",
            "properties": {
                "region": {"type": "string", "enum": ["EU", "APAC", "NA"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "required": ["region"],
            "additionalProperties": False,
        },
    },
    {
        "name": "send_email",
        "description": "Send an email (delivered to Mailpit in dev)",
        "side_effect": "external",
        "default_classification": "internal",
        "params_schema": {
            "type": "object",
            "properties": {
                "to": {
                    "type": "array",
                    "items": {"type": "string", "pattern": "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$"},
                    "minItems": 1,
                    "maxItems": 10,
                },
                "subject": {"type": "string", "maxLength": 200},
                "body": {"type": "string", "maxLength": 20000},
                "attachments": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
            },
            "required": ["to", "subject", "body"],
            "additionalProperties": False,
        },
    },
    {
        "name": "http_get",
        "description": "Fetch a URL from an allow-listed domain",
        "side_effect": "external",
        "default_classification": "public",
        "params_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "pattern": "^https://", "maxLength": 500}},
            "required": ["url"],
            "additionalProperties": False,
        },
    },
]

AGENTS = [
    {
        "id": "finance-assistant",
        "display_name": "Finance assistant",
        "owner_sub": "sara",
        "purpose": "Answers finance questions and prepares customer reports",
        "risk_level": "medium",
        "status": "active",
        "allowed_tools": ["read_file", "query_customers", "send_email"],
        "keycloak_client_id": "agent-finance-assistant",
    },
    {
        "id": "research-assistant",
        "display_name": "Research assistant",
        "owner_sub": "sara",
        "purpose": "Reads documents and public web pages to summarise research",
        "risk_level": "low",
        "status": "active",
        "allowed_tools": ["read_file", "http_get"],
        "keycloak_client_id": "agent-research-assistant",
    },
]


def _lit(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def upgrade() -> None:
    op.execute("""
        CREATE TABLE tools (
            name                   text PRIMARY KEY,
            description            text NOT NULL,
            params_schema          jsonb NOT NULL,
            side_effect            text NOT NULL CHECK (side_effect IN ('none','read','write','external')),
            default_classification text NOT NULL DEFAULT 'internal'
        );

        CREATE TABLE agents (
            id                  text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
            display_name        text NOT NULL,
            owner_sub           text NOT NULL,
            purpose             text NOT NULL,
            risk_level          text NOT NULL CHECK (risk_level IN ('low','medium','high')),
            status              text NOT NULL CHECK (status IN ('draft','active','suspended','retired')),
            allowed_tools       text[] NOT NULL,
            max_chain_depth     integer NOT NULL DEFAULT 3,
            capture_prompts     boolean NOT NULL DEFAULT false,
            keycloak_client_id  text NOT NULL UNIQUE,
            created_at          timestamptz NOT NULL DEFAULT now(),
            updated_at          timestamptz NOT NULL DEFAULT now()
        );
    """)
    for t in TOOLS:
        op.execute(
            "INSERT INTO tools (name, description, params_schema, side_effect, default_classification) "
            f"VALUES ({_lit(t['name'])}, {_lit(t['description'])}, "
            f"{_lit(json.dumps(t['params_schema']))}::jsonb, {_lit(t['side_effect'])}, "
            f"{_lit(t['default_classification'])})"
        )
    for a in AGENTS:
        tools = "ARRAY[" + ",".join(_lit(x) for x in a["allowed_tools"]) + "]::text[]"
        op.execute(
            "INSERT INTO agents (id, display_name, owner_sub, purpose, risk_level, status, "
            "allowed_tools, keycloak_client_id) VALUES ("
            f"{_lit(a['id'])}, {_lit(a['display_name'])}, {_lit(a['owner_sub'])}, "
            f"{_lit(a['purpose'])}, {_lit(a['risk_level'])}, {_lit(a['status'])}, {tools}, "
            f"{_lit(a['keycloak_client_id'])})"
        )
    op.execute("""
        GRANT SELECT ON tools TO warden_app;
        GRANT SELECT, INSERT, UPDATE ON agents TO warden_app;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS agents; DROP TABLE IF EXISTS tools;")
