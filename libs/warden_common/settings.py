"""Configuration read from environment variables (see .env.example)."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    opa_url: str = "http://localhost:8181"
    opa_timeout_seconds: float = 2.0

    warden_oidc_issuer: str = "http://localhost:8080/realms/warden"
    warden_oidc_audience: str = "warden-core"
    # Where to fetch signing keys; inside Docker this is the internal Keycloak address.
    warden_oidc_jwks_url: str = "http://localhost:8080/realms/warden/protocol/openid-connect/certs"

    tool_runner_url: str = "http://localhost:8090"
    tool_exec_secret: str = "change-me-dev-exec-secret-32-bytes-min"  # noqa: S105  (dev only)
    policy_version: str = "dev"
    sample_data_dir: str = "sample-data"

    # Console (browser login with Keycloak, Authorization Code + PKCE)
    console_base_url: str = "http://localhost:8000"
    console_client_id: str = "warden-console"
    console_session_secret: str = "change-me-dev-console-session-secret"  # noqa: S105
    oidc_browser_base: str = "http://localhost:8080/realms/warden"  # what the browser opens
    oidc_internal_base: str = "http://localhost:8080/realms/warden"  # what warden-core calls
    jaeger_ui_url: str = "http://localhost:16686"

    # tool-runner -> Mailpit (dev SMTP sink)
    smtp_host: str = "localhost"
    smtp_port: int = 1025
    mail_from: str = "warden-agents@warden.local"

    # Used by tools you run on your laptop (CLI, migrations, tests): localhost ports.
    warden_admin_db_url: str = "postgresql://warden:change-me-dev@localhost:5432/warden"
    warden_app_db_url: str = "postgresql://warden_app:change-me-dev@localhost:5432/warden"
    openbao_host_addr: str = "http://localhost:8200"

    openbao_addr: str = "http://localhost:8200"
    openbao_dev_root_token: str = "dev-root-token"  # noqa: S105  (dev-only default)
    warden_audit_signing_key: str = "audit-signing"

    # Kill switch: warden-core's own Keycloak service account (realm-management roles)
    keycloak_admin_client_id: str = "warden-core-admin"
    keycloak_admin_client_secret: str = "change-me-dev-core-admin"  # noqa: S105  (dev only)

    # Delegation grants (X-Warden-Chain), signed by warden-core
    chain_secret: str = "change-me-dev-chain-secret-32-bytes-minimum"  # noqa: S105  (dev only)

    # model-gateway -> warden-core MODEL_CALL events
    model_gateway_secret: str = "change-me-dev-model-gateway-secret"  # noqa: S105  (dev only)

    approval_ttl_minutes: int = 30

    # Shown in the compliance report (make up sets it: runsc when gVisor is installed)
    tool_runner_runtime: str = "runc"
    internal_email_domains: str = "warden.local"

    @property
    def internal_domains(self) -> list[str]:
        return [d.strip() for d in self.internal_email_domains.split(",") if d.strip()]
