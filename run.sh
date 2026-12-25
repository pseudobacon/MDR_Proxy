#!/bin/sh
# Linux launcher for mdrproxy.js (equivalent of run.cmd).
# Prefers a bundled ./node (as shipped in MDR_Proxy-linux-*.tar.gz),
# otherwise falls back to a system Node >= 20.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

check_node_version() {
  # $1 = node binary; require major >= 20
  major=$("$1" --version 2>/dev/null | sed -n 's/^v\([0-9]*\)\..*/\1/p')
  case "$major" in ''|*[!0-9]*) return 1 ;; esac
  [ "$major" -ge 20 ]
}

NODE=""
if [ -x "$SCRIPT_DIR/node" ] && check_node_version "$SCRIPT_DIR/node"; then
  NODE="$SCRIPT_DIR/node"
elif command -v node >/dev/null 2>&1 && check_node_version "$(command -v node)"; then
  NODE=$(command -v node)
fi

if [ -z "$NODE" ]; then
  echo "Node.js >= 20 not found (looked for ./node and system node)" >&2
  echo "Install it, e.g. Debian/Ubuntu: sudo apt install nodejs  (Node 22 LTS recommended)" >&2
  exit 127
fi

if [ ! -f "$SCRIPT_DIR/security/mdrproxy-key.pem" ] || [ ! -f "$SCRIPT_DIR/security/mdrproxy-cert.pem" ]; then
  echo "Missing security/mdrproxy-key.pem / security/mdrproxy-cert.pem" >&2
  echo "Generate them first: see security/README.md (security/mdrproxy.sh, or openssl)" >&2
  exit 1
fi

exec "$NODE" "$SCRIPT_DIR/mdrproxy.js"
