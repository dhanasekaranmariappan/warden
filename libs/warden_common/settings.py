"""Configuration read from environment variables (see .env.example)."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    opa_url: str = "http://localhost:8181"
    opa_timeout_seconds: float = 2.0

    warden_oidc_issuer: str = "http://localhost:8080/realms/warden"
    warden_oidc_audience: str = "warden-core"

    openbao_addr: str = "http://localhost:8200"
    openbao_dev_root_token: str = "dev-root-token"  # noqa: S105  (dev-only default)
    warden_audit_signing_key: str = "audit-signing"

    approval_ttl_minutes: int = 30
    internal_email_domains: str = "warden.local"

    @property
    def internal_domains(self) -> list[str]:
        return [d.strip() for d in self.internal_email_domains.split(",") if d.strip()]
