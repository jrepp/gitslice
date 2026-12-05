#!/bin/bash
# Install a local server for the current macOS login session from this checkout.
set -euo pipefail

if [[ $(uname -s) != Darwin ]]; then
  echo 'This installer requires macOS.' >&2
  exit 1
fi
if [[ $(id -u) == 0 ]]; then
  echo 'Run this installer as your normal macOS user, not root.' >&2
  exit 1
fi
: "${GITSLICE_DATABASE_URL:?Set GITSLICE_DATABASE_URL to an existing PostgreSQL database}"
for command in go python3 launchctl; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "Missing required command: $command" >&2
    exit 1
  fi
done

repo=$(cd "$(dirname "$0")/../.." && pwd)
data="$HOME/Library/Application Support/Gitslice"
logs="$HOME/Library/Logs/Gitslice"
plist="$HOME/Library/LaunchAgents/io.gitslice.server.plist"
domain="gui/$(id -u)"
label=io.gitslice.server
if [[ -e "$plist" ]]; then
  echo "Service already exists at $plist; remove it explicitly before reinstalling." >&2
  exit 1
fi
umask 077
mkdir -p "$data/bin" "$data/objects" "$logs" "$(dirname "$plist")"
tmp=$(mktemp "$data/bin/server.XXXXXX")
trap 'rm -f "$tmp"' EXIT
(cd "$repo" && go build -o "$tmp" ./cmd/gitslice-server)
mv "$tmp" "$data/bin/gitslice-server"

export GITSLICE_INSTALL_DATA="$data" GITSLICE_INSTALL_LOGS="$logs" GITSLICE_INSTALL_PLIST="$plist"
python3 <<'PY'
import os, plistlib
data = os.environ['GITSLICE_INSTALL_DATA']
logs = os.environ['GITSLICE_INSTALL_LOGS']
env = {
    'GITSLICE_DATABASE_URL': os.environ['GITSLICE_DATABASE_URL'],
    'GITSLICE_OBJECT_STORE_ROOT': os.path.join(data, 'objects'),
    'GITSLICE_GIT_CACHE_ROOT': os.path.join(data, 'git-cache'),
    'GITSLICE_GRPC_ADDR': '127.0.0.1:50051',
}
# Authentication remains opt-in and uses the server's normal token verifier.
for key in ('AUTH_PROVIDER', 'CLERK_SECRET_KEY', 'CLERK_PUBLISHABLE_KEY',
            'CLERK_ISSUER', 'CLERK_JWKS_URL', 'CLERK_AUTHORIZED_PARTIES',
            'GITSLICE_SERVICE_JWT_PUBLIC_KEY', 'GITSLICE_SERVICE_JWT_PUBLIC_KEY_FILE',
            'GITSLICE_SERVICE_JWT_ISSUER'):
    if os.environ.get(key):
        env[key] = os.environ[key]
job = {
    'Label': 'io.gitslice.server',
    'ProgramArguments': [os.path.join(data, 'bin', 'gitslice-server')],
    'EnvironmentVariables': env,
    'RunAtLoad': True,
    'KeepAlive': True,
    'StandardOutPath': os.path.join(logs, 'server.log'),
    'StandardErrorPath': os.path.join(logs, 'server-error.log'),
}
with open(os.environ['GITSLICE_INSTALL_PLIST'], 'xb') as f:
    plistlib.dump(job, f)
PY
if ! launchctl bootstrap "$domain" "$plist"; then
  echo "Could not load the service. Remove $plist before retrying." >&2
  exit 1
fi
echo "Installed $label for the current user at 127.0.0.1:50051."
echo "Check launchctl print $domain/$label and $logs/server-error.log for startup errors."
