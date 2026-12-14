#!/bin/sh
# One-shot setup for the dev OpenBao: enable the transit engine and make sure
# the Ed25519 key that signs audit-log entries exists (docs/ARCHITECTURE.md
# section 5.1).
#
# OpenBao runs in dev mode, which keeps everything in memory, while the audit
# log lives on the persistent pgdata volume. Without the backup below, every
# restart created a brand-new key and all earlier audit rows failed signature
# verification. So the key is backed up to the openbao-keys volume the first
# time it is created and restored from there on every later start.
# DEV ONLY: the backup holds the private key in plaintext. Production uses
# OpenBao with persistent storage and auto-unseal instead (ARCHITECTURE 3.6).
set -eu

BACKUP="/keys/${SIGNING_KEY}.backup"

if ! bao secrets list -format=json | grep -q '"transit/"'; then
  bao secrets enable transit
fi

if bao read "transit/keys/${SIGNING_KEY}" >/dev/null 2>&1; then
  state="already loaded"
elif [ -s "$BACKUP" ]; then
  bao write "transit/restore/${SIGNING_KEY}" backup=@"$BACKUP" >/dev/null
  state="restored from backup"
else
  bao write -f "transit/keys/${SIGNING_KEY}" type=ed25519 >/dev/null
  state="created"
fi
bao write "transit/keys/${SIGNING_KEY}/config" exportable=true allow_plaintext_backup=true >/dev/null

# Refresh the backup every run so it also covers later key rotations.
umask 077
bao read -field=backup "transit/backup/${SIGNING_KEY}" > "${BACKUP}.tmp"
mv "${BACKUP}.tmp" "$BACKUP"

# One token role per agent (named after its Keycloak client). Secrets issued for an agent
# are tokens created from its role, so the kill switch can revoke all of them at once with
# sys/leases/revoke-prefix/auth/token/create/<client id> (ARCHITECTURE 4.3).
for role in agent-finance-assistant agent-research-assistant; do
  bao write "auth/token/roles/${role}" orphan=true token_ttl=15m token_max_ttl=1h >/dev/null
done

echo "OpenBao ready: transit key '${SIGNING_KEY}' (ed25519) ${state}, agent token roles"
