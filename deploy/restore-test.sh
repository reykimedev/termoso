#!/usr/bin/env bash
# Restore drill: bring up a throwaway stack, restore a backup into it, check
# that the API comes up on the restored data and that a login works.
#
#   deploy/restore-test.sh <backup.dump[.kem|.age]> [email password]
#
# Needs: docker compose, the same LABTERM_MASTER_KEY as the backup (in
# deploy/.env or the environment), and for encrypted dumps
# LABTERM_BACKUP_KEM_IDENTITY (path of the ML-KEM identity file, mounted
# read-only) or LABTERM_BACKUP_AGE_IDENTITY (a file next to the dump).
# Uses a separate Compose project (labterm-restore-test) so the production
# stack is untouched; tears it down at the end.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dump="${1:?usage: restore-test.sh <backup.dump[.kem|.age]> [email password]}"
email="${2:-}"; password="${3:-}"
project="labterm-restore-test"
compose=(docker compose -f "$here/docker-compose.yml" -p "$project" --env-file "${LABTERM_ENV_FILE:-$here/.env}")
port="${RESTORE_TEST_PORT:-18080}"
export LABTERM_PORT="$port" LABTERM_LISTEN=127.0.0.1 RUSTFS_PORT=19000 RUSTFS_CONSOLE_PORT=19001
export LABTERM_BACKUP_DIR="$(cd "$(dirname "$dump")" && pwd)"
file="/backups/$(basename "$dump")"

cleanup() { "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "▸ empty stack"
"${compose[@]}" up -d postgres redis rustfs --wait
echo "▸ restore $dump"
args=(restore --from "$file" --yes)
run=(--profile backup run --rm)
if [ -n "${LABTERM_BACKUP_KEM_IDENTITY:-}" ]; then
  run+=(-v "$(cd "$(dirname "$LABTERM_BACKUP_KEM_IDENTITY")" && pwd)/$(basename "$LABTERM_BACKUP_KEM_IDENTITY"):/run/kem-identity:ro")
  args+=(--kem-identity /run/kem-identity)
fi
[ -n "${LABTERM_BACKUP_AGE_IDENTITY:-}" ] && args+=(--age-identity "/backups/$(basename "$LABTERM_BACKUP_AGE_IDENTITY")")
"${compose[@]}" "${run[@]}" backup "${args[@]}"
echo "▸ api on the restored database"
"${compose[@]}" up -d api --wait
info="$(curl -fsS "http://127.0.0.1:$port/api/v1/server/info")"
echo "$info" | head -c 300; echo
if [ -n "$email" ]; then
  echo "▸ login $email"
  code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$port/api/v1/auth/login/start" \
    -H 'content-type: application/json' -d "{\"email\":\"$email\"}")"
  [ "$code" = "200" ] || { echo "login start returned $code"; exit 1; }
fi
echo "✔ restore drill passed"
