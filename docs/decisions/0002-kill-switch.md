# ADR 0002: Kill switch blocks in the registry first; revocations are best effort

- Status: accepted (M4)
- Date: 2026-12-14

## Context
ARCHITECTURE 4.3 lists five things the kill switch does: suspend in the registry, disable
the agent in Keycloak, revoke its OpenBao leases, expire its pending actions, and audit.
Keycloak and OpenBao are separate services that can be slow or down exactly when someone
pulls the switch (an incident is when things break). The target is "blocked within 5 s".

## Decision
1. The registry status changes first, and that alone blocks the agent: the gateway denies
   on registry status before it calls OPA. This depends only on Postgres, which the gateway
   needs anyway (if Postgres is down, everything is denied already).
2. Keycloak, OpenBao and pending-action expiry follow as **best effort**. Each outcome
   (`disabled, sessions logged out`, `tokens revoked`, `failed: ConnectError`, …) is
   recorded in `AGENT_CREDENTIALS_REVOKED`, so a failed revocation is visible evidence
   for a human, not a silent gap.
3. Reactivation is the opposite order and fails closed: the Keycloak client is enabled
   first, and if that fails the agent stays suspended.
4. Agent secrets in OpenBao are tokens from a per-agent token role named after the
   Keycloak client. `sys/leases/revoke-prefix/auth/token/create/<client id>` revokes all of
   them, with their children, in one call. MVP agents hold no OpenBao secrets yet; the
   role exists so that tools with per-agent credentials (M5+) are covered from day one.

## Consequences
- Suspend-to-block does not depend on Keycloak: measured at about 0.2 s while a fake
  Keycloak takes 3 s to answer.
- A token the agent already holds stays cryptographically valid until it expires (5 min),
  but every use of it is denied by the gateway. Anything else that trusts Keycloak tokens
  directly would need token introspection; nothing in Warden does.
- warden-core needs a Keycloak service account with `manage-clients` and `manage-users`.
  It is a powerful credential; in production it belongs in OpenBao, not in `.env`.
