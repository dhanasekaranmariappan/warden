#!/bin/sh
# One-shot setup for the dev OpenBao: enable the transit engine and create the
# Ed25519 key that signs audit-log entries (docs/ARCHITECTURE.md section 5.1).
set -eu

if ! bao secrets list -format=json | grep -q '"transit/"'; then
  bao secrets enable transit
fi

if ! bao read "transit/keys/${SIGNING_KEY}" >/dev/null 2>&1; then
  bao write -f "transit/keys/${SIGNING_KEY}" type=ed25519
fi

echo "OpenBao ready: transit key '${SIGNING_KEY}' (ed25519)"
