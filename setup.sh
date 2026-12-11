#!/usr/bin/env bash
# Minimal Bun bootstrap shim for company-setup.
# All setup, provisioning, and verification logic lives in setup.js + scripts/lib/*.js (pure Bun + JS).
#
# Usage:
#   ./setup.sh host|client|grok|update|verify [options]
#   curl -fsSL https://raw.githubusercontent.com/<org>/company-setup/main/setup.sh | bash -s -- client [options]

set -euo pipefail

REPO="${COMPANY_SETUP_REPO:-}"
REF="${COMPANY_SETUP_REF:-main}"

# Parse --repo and --ref from CLI arguments if passed (before curl bootstrap)
_args=("$@")
_i=0
while [ "$_i" -lt "${#_args[@]}" ]; do
  case "${_args[$_i]}" in
    --repo)
      _i=$((_i + 1))
      if [ "$_i" -lt "${#_args[@]}" ]; then REPO="${_args[$_i]}"; fi
      ;;
    --repo=*)
      REPO="${_args[$_i]#--repo=}"
      ;;
    --ref)
      _i=$((_i + 1))
      if [ "$_i" -lt "${#_args[@]}" ]; then REF="${_args[$_i]}"; fi
      ;;
    --ref=*)
      REF="${_args[$_i]#--ref=}"
      ;;
  esac
  _i=$((_i + 1))
done

# Ensure Bun is available (install automatically if missing)
if ! command -v bun >/dev/null 2>&1; then
  if [ -x "$HOME/.bun/bin/bun" ]; then
    export PATH="$HOME/.bun/bin:$PATH"
  else
    echo "==> Bun not found; installing Bun (https://bun.sh)..." >&2
    curl -fsSL https://bun.sh/install | bash >&2
    export PATH="$HOME/.bun/bin:$PATH"
  fi
fi

# Prefer local checkout setup.js when executed directly from a cloned repo
_self_path=""
if [ -n "${BASH_VERSION:-}" ]; then
  _self_path="${BASH_SOURCE[0]:-}"
elif [ -n "${ZSH_VERSION:-}" ]; then
  # shellcheck disable=SC2296
  _self_path="$(eval 'printf "%s" "${(%):-%x}"' 2>/dev/null || true)"
fi

if [ -n "$_self_path" ] && [ -f "$_self_path" ]; then
  _dir="$(cd "$(dirname "$_self_path")" && pwd)"
  if [ -f "$_dir/setup.js" ]; then
    exec bun "$_dir/setup.js" "$@"
  fi
fi

# Piped via curl: require an explicit, non-placeholder GitHub owner/repo (fail closed)
if [ -z "$REPO" ] || [[ "$REPO" =~ ^(your-org|your-company)/ ]] || ! [[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: Set COMPANY_SETUP_REPO=<org>/<repo> or pass --repo <org>/<repo> (placeholder 'your-org/*' is rejected)." >&2
  exit 1
fi
if ! [[ "$REF" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  echo "ERROR: Invalid ref: $REF" >&2
  exit 1
fi

_tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/company-setup-shim.XXXXXX")"
chmod 700 "$_tmp_dir"
trap 'rm -rf "$_tmp_dir"' EXIT
curl -fsSL --connect-timeout 10 --max-time 60 \
  "https://github.com/${REPO}/archive/refs/heads/${REF}.tar.gz" \
  | tar -xz -C "$_tmp_dir" --strip-components=1
exec bun "$_tmp_dir/setup.js" "$@"
