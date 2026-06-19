#!/bin/sh
set -e

if [ "$(id -u)" = "0" ] && [ -f /app/.env ]; then
  chmod 600 /app/.env 2>/dev/null || true
fi

# --- Source .env if present ---
if [ -f /app/.env ]; then
  printf '[entrypoint] Loading .env\n'
  set -a
  . /app/.env
  set +a
fi

DATA_DIR="${MISSION_CONTROL_DATA_DIR:-/app/.data}"
SECRETS_FILE="$DATA_DIR/.generated-secrets"

mkdir -p "$DATA_DIR" 2>/dev/null || true

if [ "$(id -u)" = "0" ]; then
  if chown -R nextjs:nodejs "$DATA_DIR" 2>/dev/null; then
    chmod 700 "$DATA_DIR" 2>/dev/null || true
  else
    printf '[entrypoint] WARN: Could not chown data dir %s\n' "$DATA_DIR" >&2
  fi
fi

# --- Helper: generate a random hex secret ---
generate_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

persist_secret() {
  if [ ! -f "$SECRETS_FILE" ]; then
    : > "$SECRETS_FILE"
    chmod 600 "$SECRETS_FILE" 2>/dev/null || true
  fi
  printf '%s=%s\n' "$1" "$2" >> "$SECRETS_FILE"
}

# Ensure secrets file has restrictive permissions if it exists
if [ -f "$SECRETS_FILE" ]; then
  chmod 600 "$SECRETS_FILE"
fi

# Load previously generated secrets if they exist
if [ -f "$SECRETS_FILE" ]; then
  printf '[entrypoint] Loading persisted secrets from .data\n'
  set -a
  . "$SECRETS_FILE"
  set +a
fi

# --- AUTH_SECRET ---
if [ -z "$AUTH_SECRET" ] || [ "$AUTH_SECRET" = "random-secret-for-legacy-cookies" ]; then
  AUTH_SECRET=$(generate_secret)
  printf '[entrypoint] Generated new AUTH_SECRET\n'
  persist_secret AUTH_SECRET "$AUTH_SECRET"
  export AUTH_SECRET
fi

# --- API_KEY ---
if [ -z "$API_KEY" ] || [ "$API_KEY" = "generate-a-random-key" ]; then
  API_KEY=$(generate_secret)
  printf '[entrypoint] Generated new API_KEY\n'
  persist_secret API_KEY "$API_KEY"
  export API_KEY
fi

if [ "$(id -u)" = "0" ]; then
  if [ -f "$SECRETS_FILE" ]; then
    chown nextjs:nodejs "$SECRETS_FILE" 2>/dev/null || true
    chmod 600 "$SECRETS_FILE" 2>/dev/null || true
  fi

  if ! command -v gosu >/dev/null 2>&1; then
    printf '[entrypoint] ERROR: gosu is required to drop root privileges\n' >&2
    exit 1
  fi

  printf '[entrypoint] Starting server as nextjs\n'
  exec gosu nextjs:nodejs node server.js
fi

printf '[entrypoint] Starting server\n'
exec node server.js
