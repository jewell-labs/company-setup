#!/bin/zsh
set -euo pipefail
export HOME="/Users/{user}"
export PATH="$HOME/.omlx/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export OMLX_SUPERVISED="launchd"

# Ensure stable system portless route (https://{omlx_host}.localhost -> 127.0.0.1:{omlx_port})
if command -v portless >/dev/null 2>&1; then
  portless alias "{omlx_host}" "{omlx_port}" --force >/dev/null 2>&1 || true
fi

exec "$HOME/.omlx/bin/omlx" serve \
  --model-dir "$HOME/.omlx/models" \
  --host 127.0.0.1 \
  --port "{omlx_port}" \
  --memory-guard balanced \
  --paged-ssd-cache-dir "$HOME/.omlx/cache" \
  --max-concurrent-requests 4
