#!/usr/bin/env bash
# Single-script bootstrap and verifier for jewell-labs/company-setup.
#
# Usage (direct or via curl):
#   curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- host [options]
#   curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- client [options]
#   curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- verify [options]
#
# Compatible with macOS default /bin/bash (3.2+), modern bash, and /bin/zsh.

set -euo pipefail

REPO="${COMPANY_SETUP_REPO:-jewell-labs/company-setup}"
REF="${COMPANY_SETUP_REF:-main}"

MODE=""
ROLE=""
COMPANY="${COMPANY:-}"
APEX="${APEX:-}"
ACCOUNT_ID="${ACCOUNT_ID:-}"
# Never read ambient $HOST (zsh auto-populates $HOST with the local hostname).
HOST_NAME="${SETUP_HOST:-${TARGET_HOST:-}}"
SSH_USER="${SSH_USER:-}"
SSH_GROUP="${SSH_GROUP:-}"
TEAM="${TEAM:-}"
EMAILS="${EMAILS:-}"
EMAIL_DOMAIN="${EMAIL_DOMAIN:-}"
OMLX_HOST="${OMLX_HOST:-omlx}"
OMLX_PORT="${OMLX_PORT:-8000}"
OMLX_ENABLED="1"
FORWARD_OMLX="1"
BIDIRECTIONAL="0"
LOCAL_HOST="${LOCAL_HOST:-}"
LOCAL_USER="${LOCAL_USER:-}"
LOCAL_GROUP="${LOCAL_GROUP:-}"
PEERS=()
WIRED_MB="${WIRED_MB:-}"
KEEP_AUTHORIZED_KEYS="0"
FORCE_OMLX_CONFIG="0"
NON_INTERACTIVE="0"
SKIP_SSH_TEST="0"
WITH_SUDO="0"
_EPHEMERAL_CF_TOKEN=""

PASS_COUNT=0
WARN_COUNT=0
SKIP_COUNT=0
FAIL_COUNT=0

# Detect if running from a local git checkout vs piped from curl (works in bash and zsh)
SCRIPT_DIR=""
_self_path=""
if [ -n "${BASH_VERSION:-}" ]; then
  _self_path="${BASH_SOURCE[0]:-}"
elif [ -n "${ZSH_VERSION:-}" ]; then
  # shellcheck disable=SC2296
  _self_path="$(eval 'printf "%s" "${(%):-%x}"' 2>/dev/null || true)"
fi
if [ -n "$_self_path" ] && [ -f "$_self_path" ]; then
  _cand="$(cd "$(dirname "$_self_path")" && pwd)"
  if [ -f "$_cand/scripts/access-ssh-setup.py" ]; then
    SCRIPT_DIR="$_cand"
  fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/company-setup.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
company-setup — Bootstrap & verify always-on macOS hosts and client Macs

Usage:
  setup.sh <mode> [options]

Modes:
  host      Configure an always-on macOS host (Cloudflare Tunnel/Access/SSH CA,
            system LaunchDaemons, pmset, portless, oMLX, certs-only sshd,
            deterministic ~/.grok) and verify.
  client    Configure a client Mac (~/.ssh/config for short-lived Cloudflare Access
            SSH certs + oMLX LocalForward, cloudflared, deterministic ~/.grok) and verify.
  grok      Install/sync deterministic ~/.grok (config.toml, omlx-local MCP,
            local-first-coding skill) and verify.
  verify    Read-only end-to-end verification for a host or client.

Common options:
  --company <slug>          Company slug (e.g. acme)
  --apex <domain>           Apex Cloudflare DNS zone (e.g. acme.com)
  --account-id <id>         Cloudflare account ID (required for host setup; optional for verify)
  --host <name>             Host short name used in `ssh <host>` (default: local hostname)
  --user <user>             SSH login user on the host (default: current user)
  --group <group>           Primary group for --user on host (default: primary group)
  --team <team>             Cloudflare Zero Trust team slug (default: --company)
  --emails <csv>            Comma-separated emails allowed through Access
  --email-domain <domain>   Allowed email domain in Access policy (default: --apex)
  --omlx-host <subhost>     Subdomain for oMLX web/API (default: omlx -> omlx.<apex>)
  --omlx-port <port>        Local loopback port for oMLX (default: 8000)
  --no-omlx                 Skip oMLX setup and verification
  --no-forward-omlx         Do not add SSH LocalForward for oMLX in ~/.ssh/config (use on host->laptop peers)
  --bidirectional           On client Macs, also provision inbound Cloudflare Access SSH CA + tunnel
                            (laptop-safe: does NOT touch pmset, FileVault, portless, or oMLX)
  --local-host <name>       Inbound hostname for --bidirectional client (e.g. mbp -> mbp.<apex>)
  --local-user <user>       Local macOS SSH user for --bidirectional client (default: current user)
  --peer <host[:user]>      Add outbound Cloudflare Access SSH client config for a peer (repeatable)
  --wired-mb <mb>           Apple Silicon iogpu.wired_limit_mb (default: auto from RAM)
  --keep-authorized-keys    Do not clear ~/.ssh/authorized_keys during host setup
  --force-omlx-config       Overwrite existing ~/.omlx/settings.json from repo template
  --role <host|client>      Target role for `verify` (auto-detected if omitted)
  --with-sudo               Prompt for sudo during `verify` to run live `sudo sshd -T`
  --skip-ssh-test           Skip live SSH test in `verify --role client`
  --repo <owner/repo>       GitHub repo for curl mode (default: jewell-labs/company-setup)
  --ref <branch-or-sha>     Git ref for curl mode (default: main)
  --non-interactive         Fail instead of prompting for missing inputs
  -h, --help                Show this help

Examples:
  # Host setup (interactive prompts fill any omitted fields):
  curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- host \
    --company acme --apex acme.com --account-id <ID> \
    --host studio --team acme --emails you@example.com

  # Client Mac setup:
  curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- client \
    --host studio --apex acme.com --user studio --team acme

  # Non-destructive verification:
  curl -fsSL https://raw.githubusercontent.com/jewell-labs/company-setup/main/setup.sh | bash -s -- verify \
    --company acme --apex acme.com --host studio
EOF
}

say() {
  printf '%s\n' "$*"
}

section() {
  printf '\n==> %s\n' "$*"
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

check_pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  [PASS] %s\n' "$*"
}

check_warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  printf '  [WARN] %s\n' "$*"
}

check_skip() {
  SKIP_COUNT=$((SKIP_COUNT + 1))
  printf '  [SKIP] %s\n' "$*"
}

check_fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '  [FAIL] %s\n' "$*"
}

has_tty() {
  [ "$NON_INTERACTIVE" != "1" ] && ( : <> /dev/tty ) 2>/dev/null
}

validate_slug() {
  local _name="$1"
  local _val="$2"
  printf '%s' "$_val" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' \
    || die "Invalid ${_name} '${_val}': only letters, digits, '.', '_', '-' allowed."
}

validate_uint() {
  local _name="$1"
  local _val="$2"
  printf '%s' "$_val" | grep -Eq '^[0-9]+$' \
    || die "Invalid ${_name} '${_val}': expected a positive integer."
}

prompt_value() {
  # prompt_value <var_name> <current_value> <label> [default] [required:1|0]
  local _var="$1"
  local _current="$2"
  local _label="$3"
  local _default="${4:-}"
  local _required="${5:-1}"
  if [ -n "$_current" ]; then
    return 0
  fi
  if ! has_tty; then
    if [ -n "$_default" ]; then
      printf -v "$_var" '%s' "$_default"
      return 0
    fi
    if [ "$_required" = "1" ]; then
      die "Missing required value for ${_label} (pass the corresponding CLI flag or run interactively)."
    fi
    return 0
  fi
  local _input=""
  while true; do
    if [ -n "$_default" ]; then
      printf '%s [%s]: ' "$_label" "$_default" > /dev/tty
    else
      printf '%s: ' "$_label" > /dev/tty
    fi
    if ! IFS= read -r _input < /dev/tty; then
      printf '\n' > /dev/tty 2>/dev/null || true
      die "Aborted while reading ${_label} (EOF on /dev/tty)."
    fi
    if [ -z "$_input" ] && [ -n "$_default" ]; then
      _input="$_default"
    fi
    if [ -n "$_input" ] || [ "$_required" != "1" ]; then
      printf -v "$_var" '%s' "$_input"
      return 0
    fi
    printf '  Value is required.\n' > /dev/tty
  done
}

prompt_secret() {
  # prompt_secret <var_name> <label>
  local _var="$1"
  local _label="$2"
  if ! has_tty; then
    die "Missing secret for ${_label} (set CF_API_TOKEN or store in Keychain first)."
  fi
  local _input=""
  while true; do
    printf '%s (hidden): ' "$_label" > /dev/tty
    if ! IFS= read -rs _input < /dev/tty; then
      printf '\n' > /dev/tty 2>/dev/null || true
      die "Aborted while reading ${_label} (EOF on /dev/tty)."
    fi
    printf '\n' > /dev/tty
    if [ -n "$_input" ]; then
      printf -v "$_var" '%s' "$_input"
      return 0
    fi
    printf '  Value is required.\n' > /dev/tty
  done
}

fetch_asset() {
  local _rel="$1"
  local _dest="$2"
  mkdir -p "$(dirname "$_dest")"
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/$_rel" ]; then
    cp "$SCRIPT_DIR/$_rel" "$_dest"
  else
    local _url="https://raw.githubusercontent.com/${REPO}/${REF}/${_rel}"
    curl -fsSL --connect-timeout 10 --max-time 30 "$_url" -o "$_dest" || return 1
  fi
}

default_local_host() {
  local _h=""
  _h="$(scutil --get LocalHostName 2>/dev/null || hostname -s 2>/dev/null || echo host)"
  printf '%s' "$_h" | tr '[:upper:]' '[:lower:]'
}

user_home_dir() {
  local _u="$1"
  local _dir=""
  _dir="$(dscl . -read "/Users/${_u}" NFSHomeDirectory 2>/dev/null | awk '{print $2; exit}' || true)"
  if [ -n "$_dir" ]; then
    printf '%s' "$_dir"
  else
    printf '/Users/%s' "$_u"
  fi
}

compute_wired_mb() {
  local _mem_bytes=""
  _mem_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
  if [ "$_mem_bytes" -gt 0 ] 2>/dev/null; then
    # 29/32 of unified memory: 32GB->29696, 64GB->59392, 128GB->118784
    printf '%s' "$(( (_mem_bytes / 1048576) * 29 / 32 ))"
  else
    printf '29696'
  fi
}

find_cloudflared() {
  if command -v cloudflared >/dev/null 2>&1; then
    command -v cloudflared
  elif [ -x /opt/homebrew/bin/cloudflared ]; then
    echo "/opt/homebrew/bin/cloudflared"
  elif [ -x /usr/local/bin/cloudflared ]; then
    echo "/usr/local/bin/cloudflared"
  else
    echo ""
  fi
}

ensure_brew_pkg() {
  local _cmd="$1"
  local _pkg="${2:-$1}"
  if command -v "$_cmd" >/dev/null 2>&1 || [ -x "/opt/homebrew/bin/$_cmd" ] || [ -x "/usr/local/bin/$_cmd" ]; then
    return 0
  fi
  if ! command -v brew >/dev/null 2>&1; then
    die "'$_cmd' is not installed and Homebrew was not found. Install Homebrew first: https://brew.sh"
  fi
  say "Installing $_pkg via Homebrew..."
  brew install "$_pkg"
}

store_keychain_secret() {
  # Store secret via `security -i` stdin so the token never appears in `ps` argv.
  local _service="$1"
  local _acct="$2"
  local _secret="$3"
  python3 - "$_service" "$_acct" <<'PY' <<< "$_secret"
import shlex, subprocess, sys
service, acct = sys.argv[1], sys.argv[2]
secret = sys.stdin.read().rstrip("\r\n")
cmd = f"add-generic-password -U -s {shlex.quote(service)} -a {shlex.quote(acct)} -w {shlex.quote(secret)}\n"
proc = subprocess.run(["security", "-i"], input=cmd, text=True, capture_output=True)
if proc.returncode != 0:
    sys.stderr.write(proc.stderr or "security -i failed\n")
    raise SystemExit(proc.returncode)
PY
}

ensure_keychain_token() {
  local _service="${COMPANY}-cf-admin"
  local _acct
  _acct="$(id -un)"

  if [ -n "${CF_API_TOKEN:-}" ]; then
    _EPHEMERAL_CF_TOKEN="$CF_API_TOKEN"
    if ! store_keychain_secret "$_service" "$_acct" "$CF_API_TOKEN" 2>/dev/null; then
      say "NOTE: Could not persist CF_API_TOKEN to login Keychain (keychain may be locked over SSH); using env token for this run."
    fi
    return 0
  fi

  local _rc=0
  security find-generic-password -s "$_service" -a "$_acct" -w >/dev/null 2>&1 || _rc=$?
  if [ "$_rc" -eq 0 ]; then
    say "Using existing Keychain token '${_service}'."
    return 0
  fi

  # Detect locked keychain over SSH (exit 36) before asking for a brand-new token
  if [ "$_rc" -eq 36 ]; then
    say "Login Keychain is locked (common over SSH)."
    if has_tty; then
      say "Unlocking login Keychain to check for '${_service}'..."
      if security unlock-keychain "$HOME/Library/Keychains/login.keychain-db" < /dev/tty > /dev/tty 2>&1; then
        if security find-generic-password -s "$_service" -a "$_acct" -w >/dev/null 2>&1; then
          say "Using existing Keychain token '${_service}'."
          return 0
        fi
      fi
    else
      die "Login Keychain is locked. Run 'security unlock-keychain' or pass CF_API_TOKEN."
    fi
  fi

  say "Keychain item '${_service}' not found."
  say "Create an API token at: https://dash.cloudflare.com/${ACCOUNT_ID}/settings/profile/api-tokens"
  say "Recommended permissions:"
  say "  - Account -> Cloudflare Tunnel -> Edit"
  say "  - Account -> Access: Apps and Policies -> Edit"
  say "  - Account -> Access: Organizations, Identity Providers, and Groups -> Edit"
  say "  - Zone -> DNS -> Edit (include ${APEX})"
  say "  - Zone -> Zone -> Read"
  local _tok=""
  prompt_secret _tok "Paste Cloudflare API token for ${_service}"
  if store_keychain_secret "$_service" "$_acct" "$_tok" 2>/dev/null; then
    say "Stored API token in Keychain under '${_service}'."
  else
    say "NOTE: Could not store token in Keychain (locked); using it only for this run."
    _EPHEMERAL_CF_TOKEN="$_tok"
  fi
}

daemon_state() {
  local _label="$1"
  local _info=""
  _info="$(launchctl print "system/${_label}" 2>/dev/null || true)"
  [ -n "$_info" ] || return 1
  printf '%s\n' "$_info"
}

reload_daemon_if_needed() {
  # reload_daemon_if_needed <staged_plist> <label> <force_reload:0|1> <is_oneshot:0|1>
  local _staged="$1"
  local _label="$2"
  local _force="$3"
  local _oneshot="$4"
  local _dst="/Library/LaunchDaemons/${_label}.plist"

  local _plist_same="0"
  if [ -f "$_dst" ] && cmp -s "$_staged" "$_dst"; then
    _plist_same="1"
  fi

  local _info="" _state="" _exitc="" _healthy="0"
  if _info="$(daemon_state "$_label")"; then
    _state="$(printf '%s\n' "$_info" | awk -F'= ' '/state =/{print $2; exit}')"
    _exitc="$(printf '%s\n' "$_info" | awk -F'= ' '/last exit code =/{print $2; exit}')"
    if [ "$_oneshot" = "1" ]; then
      if [ "$_exitc" = "0" ] || [ "$_state" = "running" ]; then
        _healthy="1"
      fi
    elif [ "$_state" = "running" ]; then
      _healthy="1"
    fi
  fi

  if [ "$_plist_same" = "1" ] && [ "$_force" = "0" ] && [ "$_healthy" = "1" ]; then
    say "LaunchDaemon ${_label} unchanged and healthy (skipping reload)."
    return 0
  fi

  sudo install -o root -g wheel -m 644 "$_staged" "$_dst"

  # If reloading the tunnel daemon over an active SSH connection, run in a detached
  # subshell so the bootstrap still completes if the SSH tunnel momentarily drops.
  if [ -n "${SSH_CONNECTION:-}" ] && printf '%s' "$_label" | grep -q -- '-tunnel$'; then
    say "Reloading tunnel LaunchDaemon ${_label} in background to avoid SSH lockout..."
    sudo nohup /bin/sh -c '
      label="$1"; dst="$2"
      launchctl bootout "system/$label" 2>/dev/null || true
      i=0
      while [ "$i" -lt 25 ]; do
        launchctl print "system/$label" >/dev/null 2>&1 || break
        sleep 0.2
        i=$((i + 1))
      done
      launchctl bootstrap system "$dst"
      launchctl enable "system/$label"
    ' _ "$_label" "$_dst" >/dev/null 2>&1 &
    sleep 2
    return 0
  fi

  sudo launchctl bootout "system/${_label}" 2>/dev/null || true
  local _i=0
  while [ "$_i" -lt 25 ]; do
    if ! launchctl print "system/${_label}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
    _i=$((_i + 1))
  done
  sudo launchctl bootstrap system "$_dst"
  sudo launchctl enable "system/${_label}"
  return 0
}

print_summary() {
  printf '\n=== Verification Summary ===\n'
  printf '  PASS: %d\n' "$PASS_COUNT"
  printf '  WARN: %d\n' "$WARN_COUNT"
  if [ "$SKIP_COUNT" -gt 0 ]; then
    printf '  SKIP: %d\n' "$SKIP_COUNT"
  fi
  printf '  FAIL: %d\n' "$FAIL_COUNT"
  if [ "$FAIL_COUNT" -gt 0 ]; then
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# DETERMINISTIC GROK BUILD CONFIG & OMLX-LOCAL MCP
# ---------------------------------------------------------------------------
install_grok_config() {
  local _target_home="${1:-$HOME}"
  local _grok_dir="${_target_home}/.grok"
  local _mcp_dir="${_grok_dir}/mcp"
  local _skill_dir="${_grok_dir}/skills/local-first-coding"

  section "Installing deterministic Grok Build config (${_grok_dir})"
  mkdir -p "$_mcp_dir" "$_skill_dir"

  local _cfg_tpl="$WORK_DIR/grok-config.toml"
  local _mcp_src="$WORK_DIR/omlx-local-mcp.js"
  local _skill_src="$WORK_DIR/local-first-coding.md"

  fetch_asset ".grok/config.toml" "$_cfg_tpl" || die "Failed to fetch .grok/config.toml"
  fetch_asset ".grok/mcp/omlx-local-mcp.js" "$_mcp_src" || die "Failed to fetch .grok/mcp/omlx-local-mcp.js"
  fetch_asset ".grok/skills/local-first-coding/SKILL.md" "$_skill_src" || die "Failed to fetch .grok/skills/local-first-coding/SKILL.md"

  local _rendered="$WORK_DIR/grok-config.rendered.toml"
  python3 - "$_cfg_tpl" "$_rendered" "$_target_home" "$OMLX_PORT" <<'PY'
import sys
from pathlib import Path
src, dst, home, port = sys.argv[1:5]
text = Path(src).read_text().replace("__HOME__", home)
if port and port != "8000":
    text = text.replace("http://127.0.0.1:8000/v1", f"http://127.0.0.1:{port}/v1")
Path(dst).write_text(text)
PY

  if [ -f "${_grok_dir}/config.toml" ] && ! cmp -s "$_rendered" "${_grok_dir}/config.toml"; then
    local _bak="${_grok_dir}/config.toml.bak-$(date +%Y%m%d-%H%M%S)"
    cp "${_grok_dir}/config.toml" "$_bak"
    say "Backed up existing ${_grok_dir}/config.toml to ${_bak}"
  fi
  cp "$_rendered" "${_grok_dir}/config.toml"
  chmod 600 "${_grok_dir}/config.toml"

  cp "$_mcp_src" "${_mcp_dir}/omlx-local-mcp.js"
  chmod 755 "${_mcp_dir}/omlx-local-mcp.js"

  cp "$_skill_src" "${_skill_dir}/SKILL.md"
  chmod 644 "${_skill_dir}/SKILL.md"

  say "Installed deterministic ~/.grok/config.toml, omlx-local MCP, and local-first-coding skill."
}

verify_grok_config() {
  local _target_home="${1:-$HOME}"
  local _grok_dir="${_target_home}/.grok"
  local _cfg="${_grok_dir}/config.toml"
  local _mcp="${_grok_dir}/mcp/omlx-local-mcp.js"
  local _skill="${_grok_dir}/skills/local-first-coding/SKILL.md"

  if [ -f "$_cfg" ]; then
    if python3 - "$_cfg" "$_target_home" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
home = sys.argv[2]
required = [
    "[managed_mcps]",
    "enabled = false",
    "gateway_tools_enabled = false",
    "managed_config = false",
    "[compat.cursor]",
    "[compat.claude]",
    "[model_providers.omlx]",
    "[mcp_servers.omlx-local]",
    f"{home}/.grok/mcp/omlx-local-mcp.js",
]
missing = [r for r in required if r not in text]
sys.exit(0 if not missing else 1)
PY
    then
      check_pass "${_cfg} enforces deterministic lockdown + oMLX provider + omlx-local MCP"
    else
      check_fail "${_cfg} missing required deterministic lockdown or omlx-local MCP entries"
    fi
  else
    check_fail "${_cfg} missing"
  fi

  if [ -x "$_mcp" ]; then
    if python3 - "$_mcp" "$OMLX_PORT" <<'PY'
import json, os, subprocess, sys
mcp_path, port = sys.argv[1:3]
env = os.environ.copy()
env["OMLX_BASE_URL"] = f"http://127.0.0.1:{port}"
proc = subprocess.Popen(
    ["/usr/bin/python3", mcp_path],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env
)
try:
    def rpc(req):
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())
    r1 = rpc({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})
    assert r1["result"]["serverInfo"]["name"] == "omlx-local"
    r2 = rpc({"jsonrpc":"2.0","id":2,"method":"tools/list"})
    names = [t["name"] for t in r2["result"]["tools"]]
    assert "list_local_models" in names and "run_local_coder" in names
finally:
    proc.terminate()
    proc.wait(timeout=5)
PY
    then
      check_pass "${_mcp} passes MCP JSON-RPC initialize & tools/list handshake"
    else
      check_fail "${_mcp} failed MCP JSON-RPC handshake"
    fi
  else
    check_fail "${_mcp} missing or not executable"
  fi

  if [ -f "$_skill" ]; then
    check_pass "${_skill} present"
  else
    check_fail "${_skill} missing"
  fi
}

run_grok_setup() {
  validate_uint "--omlx-port" "$OMLX_PORT"
  install_grok_config "$HOME"
  section "Verifying deterministic Grok Build setup"
  verify_grok_config "$HOME"
  print_summary
}

# ---------------------------------------------------------------------------
# HOST SETUP
# ---------------------------------------------------------------------------
run_host_setup() {
  [ "$(uname -s)" = "Darwin" ] || die "host setup is designed for macOS (Darwin)."

  section "Collecting host configuration"
  prompt_value COMPANY "$COMPANY" "Company slug (e.g. acme)" "" 1
  prompt_value APEX "$APEX" "Apex DNS zone (e.g. acme.com)" "${COMPANY}.com" 1
  prompt_value ACCOUNT_ID "$ACCOUNT_ID" "Cloudflare account ID" "" 1
  prompt_value HOST_NAME "$HOST_NAME" "Host short name (used in ssh <host>)" "$(default_local_host)" 1
  prompt_value SSH_USER "$SSH_USER" "Local macOS service user" "$(id -un)" 1
  prompt_value SSH_GROUP "$SSH_GROUP" "Primary group for ${SSH_USER}" "$(id -gn "$SSH_USER" 2>/dev/null || id -gn)" 1
  prompt_value TEAM "$TEAM" "Cloudflare Zero Trust team slug" "$COMPANY" 1
  prompt_value EMAILS "$EMAILS" "Allowed Access emails (comma-separated)" "" 1
  if [ -z "$EMAIL_DOMAIN" ]; then
    EMAIL_DOMAIN="$APEX"
  fi
  if [ -z "$WIRED_MB" ]; then
    WIRED_MB="$(compute_wired_mb)"
  fi

  validate_slug "--company" "$COMPANY"
  validate_slug "--apex" "$APEX"
  validate_slug "--account-id" "$ACCOUNT_ID"
  validate_slug "--host" "$HOST_NAME"
  validate_slug "--user" "$SSH_USER"
  validate_slug "--group" "$SSH_GROUP"
  validate_slug "--team" "$TEAM"
  validate_slug "--email-domain" "$EMAIL_DOMAIN"
  validate_uint "--omlx-port" "$OMLX_PORT"
  validate_uint "--wired-mb" "$WIRED_MB"
  if [ "$OMLX_ENABLED" = "1" ]; then
    validate_slug "--omlx-host" "$OMLX_HOST"
  fi

  local _home
  _home="$(user_home_dir "$SSH_USER")"
  local _omlx_active="0"
  if [ "$OMLX_ENABLED" = "1" ]; then
    _omlx_active="1"
  fi

  section "Checking prerequisites (Homebrew, cloudflared, portless)"
  ensure_brew_pkg cloudflared cloudflared
  ensure_brew_pkg portless portless

  section "Checking Cloudflare API token in Keychain"
  ensure_keychain_token

  section "Provisioning Cloudflare Tunnel, DNS, Access apps, and SSH CA"
  local _cf_script="$WORK_DIR/access-ssh-setup.py"
  fetch_asset "scripts/access-ssh-setup.py" "$_cf_script" || die "Failed to fetch scripts/access-ssh-setup.py"
  chmod +x "$_cf_script"

  local _tunnel_runner="${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/run-tunnel.sh"
  local _tunnel_hash_before=""
  if [ -f "$_tunnel_runner" ]; then
    _tunnel_hash_before="$(shasum -a 256 "$_tunnel_runner" "${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/tunnel.token" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  fi

  CF_API_TOKEN="$_EPHEMERAL_CF_TOKEN" \
  COMPANY="$COMPANY" \
  APEX="$APEX" \
  ACCOUNT_ID="$ACCOUNT_ID" \
  HOST="$HOST_NAME" \
  SSH_USER="$SSH_USER" \
  TEAM="$TEAM" \
  EMAILS="$EMAILS" \
  EMAIL_DOMAIN="$EMAIL_DOMAIN" \
  OMLX_HOST="$( [ "$_omlx_active" = "1" ] && printf '%s' "$OMLX_HOST" || printf '' )" \
  OMLX_PORT="$OMLX_PORT" \
  SKIP_LAUNCHAGENT="1" \
    python3 "$_cf_script"

  local _tunnel_changed="0"
  local _tunnel_hash_after=""
  _tunnel_hash_after="$(shasum -a 256 "$_tunnel_runner" "${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/tunnel.token" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  if [ "$_tunnel_hash_before" != "$_tunnel_hash_after" ]; then
    _tunnel_changed="1"
  fi

  local _omlx_changed="0"
  if [ "$_omlx_active" = "1" ]; then
    section "Configuring local oMLX templates (~/.omlx)"
    mkdir -p "${_home}/.omlx/bin" "${_home}/.omlx/models" "${_home}/.omlx/cache" "${_home}/.omlx/logs"

    local _run_tmpl="$WORK_DIR/run-omlx-serve.sh"
    local _run_rendered="$WORK_DIR/run-omlx-serve.rendered.sh"
    fetch_asset ".omlx/bin/run-omlx-serve.sh" "$_run_tmpl" || die "Failed to fetch .omlx/bin/run-omlx-serve.sh"
    python3 - "$_run_tmpl" "$_run_rendered" "$SSH_USER" "$OMLX_HOST" "$OMLX_PORT" <<'PY'
import sys
from pathlib import Path
src, dst, user, omlx_host, omlx_port = sys.argv[1:6]
text = (
    Path(src).read_text()
    .replace("{user}", user)
    .replace("{omlx_host}", omlx_host)
    .replace("{omlx_port}", omlx_port)
)
Path(dst).write_text(text)
PY
    if [ ! -f "${_home}/.omlx/bin/run-omlx-serve.sh" ] || ! cmp -s "$_run_rendered" "${_home}/.omlx/bin/run-omlx-serve.sh"; then
      cp "$_run_rendered" "${_home}/.omlx/bin/run-omlx-serve.sh"
      chmod 755 "${_home}/.omlx/bin/run-omlx-serve.sh"
      _omlx_changed="1"
    fi

    if [ ! -f "${_home}/.omlx/settings.json" ] || [ "$FORCE_OMLX_CONFIG" = "1" ]; then
      local _set_tmpl="$WORK_DIR/settings.json"
      fetch_asset ".omlx/settings.json" "$_set_tmpl" || die "Failed to fetch .omlx/settings.json"
      python3 - "$_set_tmpl" "${_home}/.omlx/settings.json" "$SSH_USER" "$HOST_NAME" "$APEX" "$OMLX_HOST" "$OMLX_PORT" "$_home" <<'PY'
import json, os, secrets, sys
from pathlib import Path

src, dst, user, host, apex, omlx_host, omlx_port, home_dir = sys.argv[1:9]
dst_path = Path(dst)
existing_secret = None
if dst_path.exists():
    try:
        existing_secret = (json.loads(dst_path.read_text()).get("auth") or {}).get("secret_key")
    except Exception:
        pass
secret_key = existing_secret or secrets.token_hex(32)
raw = (
    Path(src).read_text()
    .replace("/Users/{user}", home_dir)
    .replace("{user}", user)
    .replace("{host}", host)
    .replace("{apex}", apex)
    .replace("{omlx_host}", omlx_host)
    .replace("{random_64_hex}", secret_key)
)
cfg = json.loads(raw)
cfg.setdefault("server", {})["port"] = int(omlx_port)
out = json.dumps(cfg, indent=2) + "\n"
tmp = dst_path.with_name(f".{dst_path.name}.tmp.{os.getpid()}")
fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write(out)
os.replace(str(tmp), str(dst_path))
dst_path.chmod(0o600)
PY
      _omlx_changed="1"
      say "Wrote ${_home}/.omlx/settings.json (mode 600)"
    else
      chmod 600 "${_home}/.omlx/settings.json" 2>/dev/null || true
      say "Preserved existing ${_home}/.omlx/settings.json (pass --force-omlx-config to overwrite)."
    fi

    if [ ! -f "${_home}/.omlx/model-catalog.json" ]; then
      local _cat_tmpl="$WORK_DIR/model-catalog.json"
      fetch_asset ".omlx/model-catalog.json" "$_cat_tmpl" || die "Failed to fetch .omlx/model-catalog.json"
      python3 - "$_cat_tmpl" "${_home}/.omlx/model-catalog.json" "$APEX" "$OMLX_HOST" "$OMLX_PORT" <<'PY'
import sys
from pathlib import Path
src, dst, apex, omlx_host, omlx_port = sys.argv[1:6]
text = (
    Path(src).read_text()
    .replace("{apex}", apex)
    .replace("{omlx_host}", omlx_host)
    .replace("{omlx_port}", omlx_port)
)
Path(dst).write_text(text)
PY
      say "Installed ${_home}/.omlx/model-catalog.json"
    fi
  fi

  section "Staging system LaunchDaemons"
  local _stage="$WORK_DIR/launchdaemons"
  mkdir -p "$_stage"

  cat > "$_stage/com.${COMPANY}.keepawake.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.${COMPANY}.keepawake</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-dims</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

  if [ "$(uname -m)" = "arm64" ]; then
    cat > "$_stage/com.${COMPANY}.iogpu-wired-limit.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.${COMPANY}.iogpu-wired-limit</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/sbin/sysctl</string>
    <string>-w</string>
    <string>iogpu.wired_limit_mb=${WIRED_MB}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
EOF
  fi

  cat > "$_stage/com.${COMPANY}.${HOST_NAME}-tunnel.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.${COMPANY}.${HOST_NAME}-tunnel</string>
  <key>UserName</key>
  <string>${SSH_USER}</string>
  <key>GroupName</key>
  <string>${SSH_GROUP}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/run-tunnel.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>${_home}</string>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/tunnel.log</string>
  <key>StandardErrorPath</key>
  <string>${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/tunnel.log</string>
</dict>
</plist>
EOF

  local _install_omlx_daemon="0"
  if [ "$_omlx_active" = "1" ] && [ -x "${_home}/.omlx/bin/omlx" ]; then
    _install_omlx_daemon="1"
    cat > "$_stage/com.${COMPANY}.omlx.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.${COMPANY}.omlx</string>
  <key>UserName</key>
  <string>${SSH_USER}</string>
  <key>GroupName</key>
  <string>${SSH_GROUP}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${_home}/.omlx/bin/run-omlx-serve.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>${_home}</string>
    <key>PATH</key>
    <string>${_home}/.omlx/bin:${_home}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    <key>OMLX_SUPERVISED</key>
    <string>launchd</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>${_home}/.omlx</string>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${_home}/.omlx/logs/launchd.log</string>
  <key>StandardErrorPath</key>
  <string>${_home}/.omlx/logs/launchd.log</string>
</dict>
</plist>
EOF
  elif [ "$_omlx_active" = "1" ]; then
    say "NOTE: ${_home}/.omlx/bin/omlx not found yet; skipping com.${COMPANY}.omlx LaunchDaemon until oMLX is installed."
  fi

  plutil -lint "$_stage"/*.plist

  # Remove any superseded per-user tunnel LaunchAgent so two cloudflared instances never compete
  local _old_agent="${_home}/Library/LaunchAgents/com.${COMPANY}.${HOST_NAME}-ssh-tunnel.plist"
  if [ -f "$_old_agent" ]; then
    launchctl bootout "gui/$(id -u)/com.${COMPANY}.${HOST_NAME}-ssh-tunnel" 2>/dev/null || true
    rm -f "$_old_agent"
    say "Removed legacy user LaunchAgent $_old_agent"
  fi

  section "Applying system-level configuration (requires sudo once)"
  if [ "$NON_INTERACTIVE" = "1" ]; then
    sudo -n true 2>/dev/null || die "Cached sudo credentials required in --non-interactive mode."
  else
    sudo -v
  fi

  sudo pmset -a sleep 0 disksleep 0 standby 0 powernap 0 displaysleep 0 \
    autorestart 1 womp 1 tcpkeepalive 1

  if [ ! -f /Library/LaunchDaemons/sh.portless.proxy.plist ]; then
    sudo portless service install --https --port 443
    # Prefer stable Homebrew node symlink over a versioned Cellar path
    if [ -x /opt/homebrew/opt/node/bin/node ] && grep -q '/opt/homebrew/Cellar/node/' /Library/LaunchDaemons/sh.portless.proxy.plist 2>/dev/null; then
      sudo python3 - <<'PY'
import re
from pathlib import Path
p = Path("/Library/LaunchDaemons/sh.portless.proxy.plist")
text = re.sub(r"/opt/homebrew/Cellar/node/[^/]+/bin/node", "/opt/homebrew/opt/node/bin/node", p.read_text())
p.write_text(text)
PY
      sudo launchctl bootout system/sh.portless.proxy 2>/dev/null || true
      sleep 1
      sudo launchctl bootstrap system /Library/LaunchDaemons/sh.portless.proxy.plist
    fi
  fi

  # Install Cloudflare Access SSH CA + principals + certs-only sshd drop-in
  sudo "${_home}/.config/${COMPANY}/${HOST_NAME}-ssh/install-ssh-ca.sh"

  # Install and load LaunchDaemons idempotently
  local _plist _label _force _oneshot
  for _plist in "$_stage"/*.plist; do
    _label="$(basename "$_plist" .plist)"
    _force="0"
    _oneshot="0"
    case "$_label" in
      "com.${COMPANY}.iogpu-wired-limit") _oneshot="1" ;;
      "com.${COMPANY}.${HOST_NAME}-tunnel") _force="$_tunnel_changed" ;;
      "com.${COMPANY}.omlx") _force="$_omlx_changed" ;;
    esac
    reload_daemon_if_needed "$_plist" "$_label" "$_force" "$_oneshot"
  done

  if [ "$KEEP_AUTHORIZED_KEYS" != "1" ] && [ -s "${_home}/.ssh/authorized_keys" ]; then
    : > "${_home}/.ssh/authorized_keys"
    chmod 600 "${_home}/.ssh/authorized_keys"
    say "Cleared static keys from ${_home}/.ssh/authorized_keys (short-lived Access certs only)."
  fi

  if [ "$_install_omlx_daemon" = "1" ]; then
    portless alias "$OMLX_HOST" "$OMLX_PORT" --force >/dev/null 2>&1 || true
    # Wait up to 15s for oMLX to become healthy after any reload
    local _wait=0
    while [ "$_wait" -lt 15 ]; do
      if curl -fsS --connect-timeout 2 --max-time 3 "http://127.0.0.1:${OMLX_PORT}/health" 2>/dev/null | grep -q '"healthy"'; then
        break
      fi
      sleep 1
      _wait=$((_wait + 1))
    done
  fi

  install_grok_config "$_home"

  if [ "${#PEERS[@]}" -gt 0 ]; then
    local _p _p_host _p_user
    for _p in "${PEERS[@]}"; do
      if printf '%s' "$_p" | grep -q ':'; then
        _p_host="${_p%%:*}"
        _p_user="${_p#*:}"
      else
        _p_host="$_p"
        _p_user="$_p"
      fi
      validate_slug "--peer host" "$_p_host"
      validate_slug "--peer user" "$_p_user"
      configure_ssh_client_peer "$_p_host" "$APEX" "$_p_user" "$TEAM" "0" "$OMLX_PORT"
    done
  fi

  section "Running post-setup host verification"
  WITH_SUDO="1"
  run_host_verify
}

# ---------------------------------------------------------------------------
# HOST VERIFICATION (READ-ONLY)
# ---------------------------------------------------------------------------
run_host_verify() {
  [ "$(uname -s)" = "Darwin" ] || die "host verification requires macOS (Darwin)."

  prompt_value COMPANY "$COMPANY" "Company slug (e.g. acme)" "" 1
  prompt_value APEX "$APEX" "Apex DNS zone (e.g. acme.com)" "${COMPANY}.com" 1
  if [ -z "$HOST_NAME" ]; then
    HOST_NAME="$(default_local_host)"
  fi
  if [ -z "$SSH_USER" ]; then
    local _tunnel_plist="/Library/LaunchDaemons/com.${COMPANY}.${HOST_NAME}-tunnel.plist"
    if [ -f "$_tunnel_plist" ]; then
      SSH_USER="$(plutil -extract UserName raw -o - "$_tunnel_plist" 2>/dev/null || id -un)"
    else
      SSH_USER="$(id -un)"
    fi
  fi
  if [ -z "$WIRED_MB" ]; then
    WIRED_MB="$(compute_wired_mb)"
  fi

  validate_slug "--company" "$COMPANY"
  validate_slug "--apex" "$APEX"
  validate_slug "--host" "$HOST_NAME"
  validate_slug "--user" "$SSH_USER"
  validate_uint "--omlx-port" "$OMLX_PORT"
  validate_uint "--wired-mb" "$WIRED_MB"
  if [ "$OMLX_ENABLED" = "1" ]; then
    validate_slug "--omlx-host" "$OMLX_HOST"
  fi

  local _home
  _home="$(user_home_dir "$SSH_USER")"
  local _ssh_fqdn="${HOST_NAME}.${APEX}"
  local _omlx_fqdn="${OMLX_HOST}.${APEX}"
  local _omlx_bin_present="0"
  if [ -x "${_home}/.omlx/bin/omlx" ]; then
    _omlx_bin_present="1"
  fi

  section "1. Power, FileVault & GPU Wired Memory"
  local _fv=""
  _fv="$(fdesetup status 2>/dev/null || true)"
  if printf '%s' "$_fv" | grep -q "FileVault is Off"; then
    check_pass "FileVault is Off (unattended reboot ready)"
  else
    check_fail "FileVault status is not Off: ${_fv}"
  fi

  local _pm=""
  _pm="$(pmset -g 2>/dev/null || true)"
  local _pair _k _want _got
  for _pair in sleep:0 disksleep:0 standby:0 powernap:0 autorestart:1 womp:1 tcpkeepalive:1; do
    _k="${_pair%%:*}"
    _want="${_pair##*:}"
    _got="$(printf '%s\n' "$_pm" | awk -v k="$_k" '$1==k {print $2; exit}')"
    if [ "$_got" = "$_want" ]; then
      check_pass "pmset ${_k}=${_got}"
    else
      check_fail "pmset ${_k}=${_got:-unset} (expected ${_want})"
    fi
  done

  if [ "$(uname -m)" = "arm64" ]; then
    local _actual_wired=""
    _actual_wired="$(sysctl -n iogpu.wired_limit_mb 2>/dev/null || true)"
    if [ "$_actual_wired" = "$WIRED_MB" ]; then
      check_pass "sysctl iogpu.wired_limit_mb=${_actual_wired}"
    else
      check_fail "sysctl iogpu.wired_limit_mb=${_actual_wired:-unset} (expected ${WIRED_MB})"
    fi
  fi

  section "2. LaunchDaemons & LaunchAgents Hygiene"
  local _baks=""
  _baks="$(find /Library/LaunchDaemons -maxdepth 1 -name '*.bak*' 2>/dev/null || true)"
  if [ -z "$_baks" ]; then
    check_pass "No .bak* files in /Library/LaunchDaemons"
  else
    check_fail "Stale backup files in /Library/LaunchDaemons: ${_baks}"
  fi

  if [ ! -f "${_home}/Library/LaunchAgents/com.${COMPANY}.${HOST_NAME}-ssh-tunnel.plist" ]; then
    check_pass "No duplicate per-user tunnel LaunchAgent"
  else
    check_fail "Duplicate user LaunchAgent still present: ${_home}/Library/LaunchAgents/com.${COMPANY}.${HOST_NAME}-ssh-tunnel.plist"
  fi

  local _company_plists=""
  _company_plists="$(find /Library/LaunchDaemons -maxdepth 1 -name "com.${COMPANY}.*.plist" 2>/dev/null || true)"
  if [ -n "$_company_plists" ] && printf '%s\n' "$_company_plists" | xargs plutil -lint >/dev/null 2>&1; then
    check_pass "plutil -lint passed on /Library/LaunchDaemons/com.${COMPANY}.*.plist"
  else
    check_fail "plutil -lint failed (or no com.${COMPANY}.*.plist found in /Library/LaunchDaemons)"
  fi

  local _daemons=("com.${COMPANY}.keepawake" "sh.portless.proxy" "com.${COMPANY}.${HOST_NAME}-tunnel")
  if [ "$(uname -m)" = "arm64" ]; then
    _daemons+=("com.${COMPANY}.iogpu-wired-limit")
  fi
  if [ "$OMLX_ENABLED" = "1" ] && [ "$_omlx_bin_present" = "1" ]; then
    _daemons+=("com.${COMPANY}.omlx")
  fi

  local _lbl _info _state _exitc
  for _lbl in "${_daemons[@]}"; do
    _info="$(launchctl print "system/${_lbl}" 2>/dev/null || true)"
    if [ -z "$_info" ]; then
      check_fail "LaunchDaemon system/${_lbl} not loaded"
      continue
    fi
    _state="$(printf '%s\n' "$_info" | awk -F'= ' '/state =/{print $2; exit}')"
    _exitc="$(printf '%s\n' "$_info" | awk -F'= ' '/last exit code =/{print $2; exit}')"
    if [ "$_lbl" = "com.${COMPANY}.iogpu-wired-limit" ]; then
      if [ "$_exitc" = "0" ] || [ "$_state" = "running" ]; then
        check_pass "LaunchDaemon ${_lbl} loaded (oneshot exit=${_exitc:-0})"
      else
        check_fail "LaunchDaemon ${_lbl} unexpected state=${_state} exit=${_exitc}"
      fi
    else
      if [ "$_state" = "running" ]; then
        check_pass "LaunchDaemon ${_lbl} running"
      else
        check_fail "LaunchDaemon ${_lbl} state=${_state:-unknown} (expected running)"
      fi
    fi
  done

  section "3. SSH Short-Lived Certificate Lockdown"
  if [ -s /etc/ssh/cloudflare-access-ca.pub ]; then
    check_pass "/etc/ssh/cloudflare-access-ca.pub present"
  else
    check_fail "/etc/ssh/cloudflare-access-ca.pub missing or empty"
  fi

  if [ -s "/etc/ssh/auth_principals/${SSH_USER}" ]; then
    check_pass "/etc/ssh/auth_principals/${SSH_USER} present"
  else
    check_fail "/etc/ssh/auth_principals/${SSH_USER} missing or empty"
  fi

  local _dropin="/etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf"
  if [ -f "$_dropin" ] \
    && grep -q '^TrustedUserCAKeys /etc/ssh/cloudflare-access-ca.pub' "$_dropin" \
    && grep -q '^AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u' "$_dropin" \
    && grep -q '^AuthorizedKeysFile none' "$_dropin"; then
    check_pass "${_dropin} enforces Cloudflare Access CA + AuthorizedKeysFile none"
  else
    check_fail "${_dropin} missing or does not enforce CA + AuthorizedKeysFile none"
  fi

  if [ ! -s "${_home}/.ssh/authorized_keys" ]; then
    check_pass "${_home}/.ssh/authorized_keys has no static keys"
  else
    check_warn "${_home}/.ssh/authorized_keys still contains static keys (ignored if AuthorizedKeysFile none is active)"
  fi

  local _can_sudo="0"
  if sudo -n true 2>/dev/null; then
    _can_sudo="1"
  elif [ "$WITH_SUDO" = "1" ] && has_tty; then
    if sudo -v; then
      _can_sudo="1"
    fi
  fi

  if [ "$_can_sudo" = "1" ]; then
    if sudo sshd -t 2>/dev/null; then
      check_pass "sudo sshd -t syntax valid"
    else
      check_fail "sudo sshd -t failed"
    fi
    local _eff=""
    _eff="$(sudo sshd -T 2>/dev/null || true)"
    local _authkeys_ok="0"
    if ! printf '%s\n' "$_eff" | grep -qi '^authorizedkeysfile ' \
      || printf '%s\n' "$_eff" | grep -qi '^authorizedkeysfile none$'; then
      _authkeys_ok="1"
    fi
    if printf '%s\n' "$_eff" | grep -qi '^trustedusercakeys /etc/ssh/cloudflare-access-ca.pub$' \
      && printf '%s\n' "$_eff" | grep -qi '^authorizedprincipalsfile /etc/ssh/auth_principals/%u$' \
      && printf '%s\n' "$_eff" | grep -qi '^passwordauthentication no$' \
      && [ "$_authkeys_ok" = "1" ]; then
      check_pass "sudo sshd -T confirms certs-only auth (CA + principals, no passwords, no static authorized_keys)"
    else
      check_fail "sudo sshd -T effective config does not match certs-only policy"
    fi
  else
    check_skip "Live 'sudo sshd -T' check (pass --with-sudo or run with active sudo session to include)"
  fi

  section "4. portless & oMLX Local Health"
  if command -v portless >/dev/null 2>&1; then
    local _doc=""
    _doc="$(portless doctor 2>&1 || true)"
    if printf '%s\n' "$_doc" | grep -q 'Summary: 0 failures, 0 warnings.'; then
      check_pass "portless doctor: 0 failures, 0 warnings"
    else
      check_fail "portless doctor reported issues"
    fi
    if [ -f /Library/LaunchDaemons/sh.portless.proxy.plist ] && grep -q '/opt/homebrew/Cellar/' /Library/LaunchDaemons/sh.portless.proxy.plist; then
      check_warn "sh.portless.proxy.plist references a versioned Cellar node path (prefer /opt/homebrew/opt/node/bin/node)"
    else
      check_pass "sh.portless.proxy.plist uses stable node path"
    fi
  else
    check_fail "portless binary not found"
  fi

  if [ "$OMLX_ENABLED" = "1" ]; then
    if [ "$_omlx_bin_present" != "1" ]; then
      check_warn "oMLX binary (${_home}/.omlx/bin/omlx) not installed yet; skipping oMLX daemon and health checks"
    else
      if portless list 2>/dev/null | grep -q "https://${OMLX_HOST}.localhost"; then
        check_pass "portless alias https://${OMLX_HOST}.localhost registered"
      else
        check_fail "portless alias https://${OMLX_HOST}.localhost missing"
      fi

      if curl -fsS --connect-timeout 5 --max-time 10 "http://127.0.0.1:${OMLX_PORT}/health" 2>/dev/null | grep -q '"healthy"'; then
        check_pass "oMLX loopback http://127.0.0.1:${OMLX_PORT}/health healthy"
      else
        check_fail "oMLX loopback http://127.0.0.1:${OMLX_PORT}/health unhealthy or unreachable"
      fi

      if curl -fsS --connect-timeout 5 --max-time 10 "https://${OMLX_HOST}.localhost/health" 2>/dev/null | grep -q '"healthy"'; then
        check_pass "oMLX portless https://${OMLX_HOST}.localhost/health healthy"
      else
        check_fail "oMLX portless https://${OMLX_HOST}.localhost/health unhealthy or unreachable"
      fi
    fi

    if [ -f "${_home}/.omlx/settings.json" ]; then
      if python3 - "${_home}/.omlx/settings.json" "$OMLX_PORT" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
srv = cfg.get("server") or {}
auth = cfg.get("auth") or {}
assert srv.get("host") == "127.0.0.1", f"host={srv.get('host')}"
assert int(srv.get("port", 0)) == int(sys.argv[2]), f"port={srv.get('port')}"
assert auth.get("skip_api_key_verification") is True
assert auth.get("allow_unauthenticated_inference") is True
assert bool(auth.get("api_key")), "api_key sentinel empty"
PY
      then
        check_pass "~/.omlx/settings.json enforces loopback bind + Cloudflare Access auth front"
      else
        check_fail "~/.omlx/settings.json does not match loopback + CF Access settings"
      fi
    else
      check_fail "~/.omlx/settings.json missing"
    fi
  fi

  section "5. Cloudflare DNS, Access Edge & Control Plane"
  local _check_hosts=("$_ssh_fqdn")
  if [ "$OMLX_ENABLED" = "1" ]; then
    _check_hosts+=("$_omlx_fqdn")
  fi

  local _fqdn _ips _hdr _code
  for _fqdn in "${_check_hosts[@]}"; do
    _ips="$(dig +time=5 +tries=2 +short A "$_fqdn" 2>/dev/null | grep -E '^[0-9]+\.' || true)"
    if [ -z "$_ips" ]; then
      check_fail "DNS A record for ${_fqdn} did not resolve"
    elif printf '%s\n' "$_ips" | grep -q '^100\.96\.'; then
      check_fail "DNS for ${_fqdn} resolves to WARP/Mesh CGNAT (${_ips}) instead of Cloudflare anycast"
    else
      check_pass "DNS ${_fqdn} -> $(printf '%s' "$_ips" | tr '\n' ' ')"
    fi

    _hdr="$(curl -sSI --connect-timeout 10 --max-time 15 "https://${_fqdn}/" 2>/dev/null | tr -d '\r' || true)"
    _code="$(printf '%s\n' "$_hdr" | awk '/^HTTP\//{code=$2} END{print code}')"
    if { [ "$_code" = "302" ] || [ "$_code" = "401" ]; } \
      && printf '%s\n' "$_hdr" | grep -qiE 'cloudflareaccess\.com/cdn-cgi/access/login|cloudflare-access-protected-resource'; then
      check_pass "Edge https://${_fqdn}/ protected by Cloudflare Access (HTTP ${_code})"
    else
      check_fail "Edge https://${_fqdn}/ not returning Cloudflare Access challenge (HTTP ${_code:-err})"
    fi
  done

  # Optional Cloudflare API control-plane verification if Account ID + Keychain token are available
  local _has_token="0"
  local _cur_user
  _cur_user="$(id -un)"
  if [ -n "${CF_API_TOKEN:-}" ] || [ -n "$_EPHEMERAL_CF_TOKEN" ] \
    || security find-generic-password -s "${COMPANY}-cf-admin" -a "$_cur_user" -w >/dev/null 2>&1 \
    || security find-generic-password -s "${COMPANY}-cf-admin" -a "${SSH_USER}" -w >/dev/null 2>&1; then
    _has_token="1"
  fi
  if [ -n "$ACCOUNT_ID" ] && [ "$_has_token" = "1" ]; then
    local _cf_script="$WORK_DIR/access-ssh-setup.py"
    local _cf_out="$WORK_DIR/cf-verify.out"
    if fetch_asset "scripts/access-ssh-setup.py" "$_cf_script"; then
      local _cf_rc=0
      CF_API_TOKEN="${_EPHEMERAL_CF_TOKEN:-${CF_API_TOKEN:-}}" \
      COMPANY="$COMPANY" \
      APEX="$APEX" \
      ACCOUNT_ID="$ACCOUNT_ID" \
      HOST="$HOST_NAME" \
      SSH_USER="$SSH_USER" \
      OMLX_HOST="$( [ "$OMLX_ENABLED" = "1" ] && printf '%s' "$OMLX_HOST" || printf '' )" \
      OMLX_PORT="$OMLX_PORT" \
      python3 "$_cf_script" --verify-only > "$_cf_out" 2>&1 || _cf_rc=$?
      cat "$_cf_out"
      local _p _w _s _f
      _p="$(grep -c '^  \[PASS\] ' "$_cf_out" || true)"
      _w="$(grep -c '^  \[WARN\] ' "$_cf_out" || true)"
      _s="$(grep -c '^  \[SKIP\] ' "$_cf_out" || true)"
      _f="$(grep -c '^  \[FAIL\] ' "$_cf_out" || true)"
      PASS_COUNT=$((PASS_COUNT + _p))
      WARN_COUNT=$((WARN_COUNT + _w))
      SKIP_COUNT=$((SKIP_COUNT + _s))
      FAIL_COUNT=$((FAIL_COUNT + _f))
      if [ "$_cf_rc" -ne 0 ] && [ "$_f" -eq 0 ]; then
        check_fail "Cloudflare API control-plane verification exited ${_cf_rc}"
      fi
    else
      check_warn "Could not download scripts/access-ssh-setup.py for Cloudflare API check"
    fi
  else
    check_skip "Cloudflare API control-plane check (pass --account-id with unlocked Keychain '${COMPANY}-cf-admin' or CF_API_TOKEN to include)"
  fi

  section "6. Deterministic Grok Build & oMLX MCP"
  verify_grok_config "$_home"

  print_summary
}

# ---------------------------------------------------------------------------
# CLIENT & BIDIRECTIONAL PEER SSH HELPERS
# ---------------------------------------------------------------------------
configure_ssh_client_peer() {
  # configure_ssh_client_peer <target_host> <apex> <target_user> <team> <forward_omlx:0|1> <omlx_port>
  local _t_host="$1"
  local _t_apex="$2"
  local _t_user="$3"
  local _t_team="$4"
  local _t_fwd="$5"
  local _t_port="$6"

  ensure_brew_pkg cloudflared cloudflared
  local _cfd=""
  _cfd="$(find_cloudflared)"
  [ -n "$_cfd" ] || die "cloudflared binary not found after install."

  local _fqdn="${_t_host}.${_t_apex}"
  local _ssh_dir="$HOME/.ssh"
  local _ssh_cfg="${_ssh_dir}/config"
  mkdir -p "$_ssh_dir"
  chmod 700 "$_ssh_dir"

  local _fwd_note=""
  if [ "$_t_fwd" = "1" ]; then
    _fwd_note=" + oMLX LocalForward (${_t_port})"
  fi
  section "Updating ~/.ssh/config for ${_t_host} (${_fqdn})${_fwd_note}"

  python3 - "$_ssh_cfg" "$_t_host" "$_fqdn" "$_t_user" "$_cfd" "$_t_fwd" "$_t_port" <<'PY'
import datetime, re, subprocess, sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
host, fqdn, user, cfd, fwd_flag, omlx_port = sys.argv[2:8]

start_marker = f"# >>> company-setup:{host} >>>"
end_marker = f"# <<< company-setup:{host} <<<"

try:
    kex_supported = set(subprocess.check_output(["ssh", "-Q", "kex"], text=True).splitlines())
except Exception:
    kex_supported = set()
pq_algs = [a for a in ("mlkem768x25519-sha256", "sntrup761x25519-sha512") if a in kex_supported]
kex_line = f"KexAlgorithms ^{','.join(pq_algs)}" if pq_algs else ""

fwd_lines = ""
if fwd_flag == "1":
    fwd_lines = (
        f"\n  LocalForward 127.0.0.1:{omlx_port} 127.0.0.1:{omlx_port}"
        "\n  ControlMaster auto"
        "\n  ControlPath ~/.ssh/cm-%r@%h:%p"
        "\n  ControlPersist 10m"
    )

block = f"""{start_marker}
Host {host}
  HostName {fqdn}{fwd_lines}

Match host {fqdn} exec "{cfd} access ssh-gen --hostname %h"
  User {user}
  ProxyCommand {cfd} --edge-ip-version 4 access ssh --hostname %h
  IdentityFile ~/.cloudflared/{fqdn}-cf_key
  CertificateFile ~/.cloudflared/{fqdn}-cf_key-cert.pub
  IdentitiesOnly yes
{end_marker}"""

orig = cfg_path.read_text() if cfg_path.exists() else ""

managed_re = re.compile(
    r"\n?" + re.escape(start_marker) + r".*?" + re.escape(end_marker) + r"\n?",
    re.DOTALL,
)
body = managed_re.sub("\n", orig)

lines = body.splitlines()
cleaned = []
in_conflict = False
commented_any = False
for line in lines:
    stripped = line.strip()
    is_header = bool(re.match(r"^(Host|Match)\s+", stripped, re.IGNORECASE))
    if is_header:
        in_conflict = False
        m_host = re.match(r"^Host\s+(.+)$", stripped, re.IGNORECASE)
        m_match = re.match(r"^Match\s+.*\bhost\s+([^\s]+)", stripped, re.IGNORECASE)
        if m_host:
            patterns = m_host.group(1).split()
            if host in patterns or fqdn in patterns:
                in_conflict = True
        elif m_match:
            patterns = m_match.group(1).split(",")
            if host in patterns or fqdn in patterns:
                in_conflict = True
        if in_conflict:
            commented_any = True
            cleaned.append(f"# [company-setup replaced] {line}")
            continue
    if in_conflict:
        if stripped == "":
            in_conflict = False
            cleaned.append(line)
        else:
            cleaned.append(f"# [company-setup replaced] {line}")
        continue
    cleaned.append(line)

insert_idx = len(cleaned)
has_global_kex = False
for idx, line in enumerate(cleaned):
    stripped = line.strip()
    if re.match(r"^(Host|Match)\s+", stripped, re.IGNORECASE):
        insert_idx = idx
        break
    if re.match(r"^KexAlgorithms\s+", stripped, re.IGNORECASE):
        has_global_kex = True

prefix = "\n".join(cleaned[:insert_idx]).strip()
suffix = "\n".join(cleaned[insert_idx:]).strip()

parts = []
if not has_global_kex and kex_line:
    parts.append("# Post-quantum hybrid KEX first (must stay above Host/Match blocks).\n" + kex_line)
if prefix:
    parts.append(prefix)
parts.append(block)
if suffix:
    parts.append(suffix)

new_text = "\n\n".join(parts) + "\n"

if new_text == orig:
    print(f"~/.ssh/config for {host} already up to date (no changes).")
else:
    if cfg_path.exists():
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        bak = cfg_path.with_name(f"config.bak-{ts}")
        bak.write_text(orig)
        bak.chmod(0o600)
        print(f"Backed up existing ~/.ssh/config to {bak}")
    if commented_any:
        print(f"Commented out conflicting unmanaged Host/Match stanza for {host}/{fqdn} in ~/.ssh/config")
    cfg_path.write_text(new_text)
    cfg_path.chmod(0o600)
    print(f"Updated {cfg_path}")
PY

  section "Installing logout helper (~/.local/bin/${_t_host}-ssh-logout)"
  mkdir -p "$HOME/.local/bin"
  cat > "$HOME/.local/bin/${_t_host}-ssh-logout" <<EOF
#!/bin/sh
set -e
rm -f \\
  "\$HOME/.cloudflared/${_fqdn}"* \\
  "\$HOME/.cloudflared/${_t_team}.cloudflareaccess.com"*
echo "Logged out of Access for ${_fqdn}. Next ssh ${_t_host} will open a browser."
EOF
  chmod 755 "$HOME/.local/bin/${_t_host}-ssh-logout"
}

setup_inbound_ssh_peer() {
  # Laptop-safe inbound Cloudflare Access SSH CA + tunnel LaunchDaemon.
  # Intentionally does NOT touch pmset, FileVault, iogpu.wired_limit_mb, portless, or oMLX.
  [ "$(uname -s)" = "Darwin" ] || die "--bidirectional inbound SSH setup requires macOS (Darwin)."

  section "Collecting bidirectional inbound SSH configuration (laptop-safe)"
  prompt_value COMPANY "$COMPANY" "Company slug (e.g. acme)" "$TEAM" 1
  prompt_value ACCOUNT_ID "$ACCOUNT_ID" "Cloudflare account ID" "" 1
  prompt_value LOCAL_HOST "$LOCAL_HOST" "This machine's inbound host short name (e.g. mbp)" "$(default_local_host)" 1
  prompt_value LOCAL_USER "$LOCAL_USER" "Local macOS SSH user on this machine" "$(id -un)" 1
  prompt_value LOCAL_GROUP "$LOCAL_GROUP" "Primary group for ${LOCAL_USER}" "$(id -gn "$LOCAL_USER" 2>/dev/null || id -gn)" 1
  prompt_value EMAILS "$EMAILS" "Allowed Access emails (comma-separated)" "" 1
  if [ -z "$EMAIL_DOMAIN" ]; then
    EMAIL_DOMAIN="$APEX"
  fi

  validate_slug "--company" "$COMPANY"
  validate_slug "--account-id" "$ACCOUNT_ID"
  validate_slug "--local-host" "$LOCAL_HOST"
  validate_slug "--local-user" "$LOCAL_USER"
  validate_slug "--local-group" "$LOCAL_GROUP"
  validate_slug "--email-domain" "$EMAIL_DOMAIN"

  local _local_home
  _local_home="$(user_home_dir "$LOCAL_USER")"

  section "Checking Cloudflare API token (Keychain '${COMPANY}-cf-admin')"
  local _kc_service="${COMPANY}-cf-admin"
  local _kc_account
  _kc_account="$(id -un)"
  local _token=""
  if [ -n "${CF_API_TOKEN:-}" ]; then
    _token="$CF_API_TOKEN"
  elif _token="$(security find-generic-password -s "$_kc_service" -a "$_kc_account" -w 2>/dev/null || true)" && [ -n "$_token" ]; then
    say "Using Cloudflare API token from macOS Keychain (${_kc_service})."
  elif [ "$NON_INTERACTIVE" = "1" ]; then
    die "CF_API_TOKEN not set and Keychain item '${_kc_service}' not found in --non-interactive mode."
  else
    prompt_secret _token "Cloudflare API token (Zone/Tunnel/Access permissions)"
    if security -i >/dev/null 2>&1 <<EOF
add-generic-password -U -s ${_kc_service} -a ${_kc_account} -w ${_token}
EOF
    then
      say "Saved Cloudflare API token to macOS Keychain (${_kc_service})."
    fi
  fi
  _EPHEMERAL_CF_TOKEN="$_token"

  section "Provisioning inbound Cloudflare Tunnel, DNS, Access App & SSH CA for ${LOCAL_HOST}.${APEX}"
  local _cf_script="$WORK_DIR/access-ssh-setup.py"
  fetch_asset "scripts/access-ssh-setup.py" "$_cf_script" || die "Failed to fetch scripts/access-ssh-setup.py"
  chmod +x "$_cf_script"

  local _tunnel_runner="${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/run-tunnel.sh"
  local _tunnel_hash_before=""
  if [ -f "$_tunnel_runner" ]; then
    _tunnel_hash_before="$(shasum -a 256 "$_tunnel_runner" "${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/tunnel.token" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  fi

  CF_API_TOKEN="$_EPHEMERAL_CF_TOKEN" \
  COMPANY="$COMPANY" \
  APEX="$APEX" \
  ACCOUNT_ID="$ACCOUNT_ID" \
  HOST="$LOCAL_HOST" \
  SSH_USER="$LOCAL_USER" \
  TEAM="$TEAM" \
  EMAILS="$EMAILS" \
  EMAIL_DOMAIN="$EMAIL_DOMAIN" \
  OMLX_HOST="" \
  OMLX_PORT="$OMLX_PORT" \
  SKIP_LAUNCHAGENT="1" \
    python3 "$_cf_script"

  local _tunnel_changed="0"
  local _tunnel_hash_after=""
  _tunnel_hash_after="$(shasum -a 256 "$_tunnel_runner" "${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/tunnel.token" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  if [ "$_tunnel_hash_before" != "$_tunnel_hash_after" ]; then
    _tunnel_changed="1"
  fi

  local _stage="$WORK_DIR/peer-plists"
  mkdir -p "$_stage"
  cat > "$_stage/com.${COMPANY}.${LOCAL_HOST}-tunnel.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.${COMPANY}.${LOCAL_HOST}-tunnel</string>
  <key>UserName</key>
  <string>${LOCAL_USER}</string>
  <key>GroupName</key>
  <string>${LOCAL_GROUP}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${_tunnel_runner}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/tunnel.log</string>
  <key>StandardErrorPath</key>
  <string>${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/tunnel.log</string>
</dict>
</plist>
EOF
  plutil -lint "$_stage/com.${COMPANY}.${LOCAL_HOST}-tunnel.plist"

  section "Enabling Remote Login, certs-only sshd CA, and tunnel LaunchDaemon (requires sudo)"
  if [ "$NON_INTERACTIVE" = "1" ]; then
    sudo -n true 2>/dev/null || die "Cached sudo credentials required in --non-interactive mode."
  else
    sudo -v
  fi

  # Enable macOS Remote Login if sshd is not already listening on 127.0.0.1:22
  if ! nc -z -w 2 127.0.0.1 22 >/dev/null 2>&1; then
    if sudo systemsetup -setremotelogin on >/dev/null 2>&1; then
      say "Enabled macOS Remote Login (sshd)."
    else
      say "WARNING: Could not enable Remote Login via systemsetup (macOS TCC requires Full Disk Access)."
      say "         Please enable System Settings -> General -> Sharing -> Remote Login manually."
    fi
  else
    say "macOS Remote Login (sshd) is already listening on port 22."
  fi

  sudo "${_local_home}/.config/${COMPANY}/${LOCAL_HOST}-ssh/install-ssh-ca.sh"
  reload_daemon_if_needed "$_stage/com.${COMPANY}.${LOCAL_HOST}-tunnel.plist" "com.${COMPANY}.${LOCAL_HOST}-tunnel" "$_tunnel_changed" "0"

  if [ "$KEEP_AUTHORIZED_KEYS" != "1" ] && [ -s "${_local_home}/.ssh/authorized_keys" ]; then
    : > "${_local_home}/.ssh/authorized_keys"
    chmod 600 "${_local_home}/.ssh/authorized_keys"
    say "Cleared static keys from ${_local_home}/.ssh/authorized_keys (short-lived Access certs only)."
  fi
}

verify_inbound_ssh_peer() {
  local _l_company="${COMPANY:-$TEAM}"
  local _l_host="${LOCAL_HOST:-$(default_local_host)}"
  local _l_user="${LOCAL_USER:-$(id -un)}"
  local _l_home
  _l_home="$(user_home_dir "$_l_user")"
  local _l_fqdn="${_l_host}.${APEX}"

  section "4. Bidirectional Inbound SSH (${_l_fqdn})"
  if nc -z -w 2 127.0.0.1 22 >/dev/null 2>&1; then
    check_pass "macOS Remote Login (sshd) listening on 127.0.0.1:22"
  else
    check_fail "macOS Remote Login (sshd) is NOT listening on 127.0.0.1:22 (enable System Settings -> General -> Sharing -> Remote Login)"
  fi

  local _label="com.${_l_company}.${_l_host}-tunnel"
  local _info=""
  if _info="$(daemon_state "$_label")" && printf '%s\n' "$_info" | grep -q 'state = running'; then
    check_pass "LaunchDaemon ${_label} running"
  else
    check_fail "LaunchDaemon ${_label} not running"
  fi

  if [ -s /etc/ssh/cloudflare-access-ca.pub ] \
    && [ -s "/etc/ssh/auth_principals/${_l_user}" ] \
    && grep -q '^AuthorizedKeysFile none' /etc/ssh/sshd_config.d/300-cloudflare-ssh-ca.conf 2>/dev/null; then
    check_pass "Certs-only Cloudflare Access SSH CA installed for ${_l_user}"
  else
    check_fail "Cloudflare Access SSH CA or certs-only drop-in missing for ${_l_user}"
  fi

  local _ips=""
  _ips="$(dig +time=5 +tries=2 +short A "$_l_fqdn" 2>/dev/null | grep -E '^[0-9]+\.' || true)"
  if [ -n "$_ips" ] && ! printf '%s\n' "$_ips" | grep -q '^100\.96\.'; then
    check_pass "Inbound DNS ${_l_fqdn} -> $(printf '%s' "$_ips" | tr '\n' ' ')"
  else
    check_fail "Inbound DNS ${_l_fqdn} did not resolve to Cloudflare anycast (${_ips:-none})"
  fi

  local _hdr="" _code=""
  _hdr="$(curl -sSI --connect-timeout 10 --max-time 15 "https://${_l_fqdn}/" 2>/dev/null | tr -d '\r' || true)"
  _code="$(printf '%s\n' "$_hdr" | awk '/^HTTP\//{code=$2} END{print code}')"
  if { [ "$_code" = "302" ] || [ "$_code" = "401" ]; } \
    && printf '%s\n' "$_hdr" | grep -qiE 'cloudflareaccess\.com/cdn-cgi/access/login|cloudflare-access-protected-resource'; then
    check_pass "Inbound edge https://${_l_fqdn}/ protected by Cloudflare Access (HTTP ${_code})"
  else
    check_fail "Inbound edge https://${_l_fqdn}/ not returning Cloudflare Access challenge (HTTP ${_code:-err})"
  fi
}

# ---------------------------------------------------------------------------
# CLIENT SETUP
# ---------------------------------------------------------------------------
run_client_setup() {
  section "Collecting client configuration"
  prompt_value HOST_NAME "$HOST_NAME" "Target host short name (e.g. studio)" "studio" 1
  prompt_value APEX "$APEX" "Company apex domain (e.g. acme.com)" "" 1
  prompt_value SSH_USER "$SSH_USER" "SSH login user on target host" "$HOST_NAME" 1
  prompt_value TEAM "$TEAM" "Cloudflare Zero Trust team slug (e.g. acme)" "${APEX%%.*}" 1

  validate_slug "--host" "$HOST_NAME"
  validate_slug "--apex" "$APEX"
  validate_slug "--user" "$SSH_USER"
  validate_slug "--team" "$TEAM"
  validate_uint "--omlx-port" "$OMLX_PORT"

  configure_ssh_client_peer "$HOST_NAME" "$APEX" "$SSH_USER" "$TEAM" "$FORWARD_OMLX" "$OMLX_PORT"

  if [ "$BIDIRECTIONAL" = "1" ]; then
    setup_inbound_ssh_peer
  fi

  install_grok_config "$HOME"

  section "Running post-setup client verification"
  run_client_verify
}

# ---------------------------------------------------------------------------
# CLIENT VERIFICATION
# ---------------------------------------------------------------------------
run_client_verify() {
  prompt_value HOST_NAME "$HOST_NAME" "Target host short name (e.g. studio)" "studio" 1
  prompt_value APEX "$APEX" "Company apex domain (e.g. acme.com)" "" 1
  prompt_value SSH_USER "$SSH_USER" "SSH login user on target host" "$HOST_NAME" 1

  validate_slug "--host" "$HOST_NAME"
  validate_slug "--apex" "$APEX"
  validate_slug "--user" "$SSH_USER"

  local _fqdn="${HOST_NAME}.${APEX}"
  local _cert="$HOME/.cloudflared/${_fqdn}-cf_key-cert.pub"

  section "1. Client tooling & ~/.ssh/config"
  local _cfd=""
  _cfd="$(find_cloudflared)"
  if [ -n "$_cfd" ]; then
    check_pass "cloudflared installed (${_cfd})"
  else
    check_fail "cloudflared not found"
  fi

  # Validate ~/.ssh/config statically so logged-out clients or --skip-ssh-test never hang on `Match ... exec`
  if python3 - "$HOME/.ssh/config" "$HOST_NAME" "$SSH_USER" "$_fqdn" "$FORWARD_OMLX" "$OMLX_PORT" <<'PY'
import re, sys
from pathlib import Path

cfg_path, host, user, fqdn, fwd_flag, omlx_port = sys.argv[1:7]
p = Path(cfg_path)
if not p.exists():
    sys.exit(1)
text = p.read_text()
# Check Host <host> -> HostName <fqdn> (+ optional LocalForward) and Match host <fqdn> exec ... ssh-gen
has_host = bool(re.search(rf"(?im)^\s*Host\s+.*\b{re.escape(host)}\b", text))
has_hostname = bool(re.search(rf"(?im)^\s*HostName\s+{re.escape(fqdn)}\s*$", text))
has_fwd = True if fwd_flag != "1" else bool(re.search(rf"(?im)^\s*LocalForward\s+127\.0\.0\.1:{re.escape(omlx_port)}\s+127\.0\.0\.1:{re.escape(omlx_port)}\s*$", text))
has_match = bool(re.search(rf"(?im)^\s*Match\s+host\s+[^\n]*\b{re.escape(fqdn)}\b[^\n]*exec\s+.*access\s+ssh-gen", text))
has_user = bool(re.search(rf"(?im)^\s*User\s+{re.escape(user)}\s*$", text))
has_proxy = bool(re.search(r"(?im)^\s*ProxyCommand\s+.*cloudflared.*access\s+ssh", text))
has_cert = bool(re.search(rf"(?im)^\s*CertificateFile\s+.*{re.escape(fqdn)}-cf_key-cert\.pub\s*$", text))
has_id_only = bool(re.search(r"(?im)^\s*IdentitiesOnly\s+yes\s*$", text))
sys.exit(0 if all([has_host, has_hostname, has_fwd, has_match, has_user, has_proxy, has_cert, has_id_only]) else 1)
PY
  then
    if [ "$FORWARD_OMLX" = "1" ]; then
      check_pass "~/.ssh/config defines Cloudflare Access short-lived cert + oMLX LocalForward (${OMLX_PORT}) for ${HOST_NAME} (${_fqdn})"
    else
      check_pass "~/.ssh/config defines Cloudflare Access short-lived cert for ${HOST_NAME} (${_fqdn})"
    fi
  else
    check_fail "~/.ssh/config missing expected Cloudflare Access short-lived cert entries for ${HOST_NAME}"
  fi

  section "2. DNS & Live Short-Lived Cert Login"
  local _ips=""
  _ips="$(dig +time=5 +tries=2 +short A "$_fqdn" 2>/dev/null | grep -E '^[0-9]+\.' || true)"
  if [ -n "$_ips" ] && ! printf '%s\n' "$_ips" | grep -q '^100\.96\.'; then
    check_pass "DNS ${_fqdn} -> $(printf '%s' "$_ips" | tr '\n' ' ')"
  else
    check_fail "DNS ${_fqdn} did not resolve to Cloudflare anycast (${_ips:-none})"
  fi

  if [ "$SKIP_SSH_TEST" = "1" ]; then
    check_skip "Live SSH test (--skip-ssh-test)"
  else
    local _ssh_opts=(-o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new)
    if [ "$NON_INTERACTIVE" = "1" ]; then
      _ssh_opts+=(-o BatchMode=yes)
    fi
    local _ssh_rc=0
    if has_tty; then
      # Keep stderr attached to /dev/tty so Cloudflare Access browser URL is visible if login is needed
      ssh "${_ssh_opts[@]}" "$HOST_NAME" 'hostname && whoami' >/dev/null 2>/dev/tty || _ssh_rc=$?
    else
      ssh "${_ssh_opts[@]}" "$HOST_NAME" 'hostname && whoami' >/dev/null 2>&1 || _ssh_rc=$?
    fi
    if [ "$_ssh_rc" -eq 0 ]; then
      check_pass "ssh ${HOST_NAME} authenticated via Cloudflare Access short-lived cert"
    else
      check_fail "ssh ${HOST_NAME} failed (exit ${_ssh_rc})"
    fi

    if [ -f "$_cert" ]; then
      local _cert_info=""
      _cert_info="$(ssh-keygen -L -f "$_cert" 2>/dev/null || true)"
      if printf '%s\n' "$_cert_info" | grep -q 'user certificate' \
        && printf '%s\n' "$_cert_info" | grep -q 'Principals:'; then
        local _valid _key_id
        _valid="$(printf '%s\n' "$_cert_info" | awk -F'Valid: ' '/Valid:/{print $2; exit}')"
        _key_id="$(printf '%s\n' "$_cert_info" | awk -F'Key ID: ' '/Key ID:/{print $2; exit}')"
        check_pass "Short-lived cert valid (${_key_id}, ${_valid})"
      else
        check_fail "Cert file ${_cert} failed ssh-keygen -L inspection"
      fi
    else
      check_fail "Expected cert file ${_cert} not found after ssh"
    fi
  fi

  section "3. Deterministic Grok Build & oMLX MCP"
  verify_grok_config "$HOME"

  if [ "$BIDIRECTIONAL" = "1" ]; then
    verify_inbound_ssh_peer
  fi

  print_summary
}

# ---------------------------------------------------------------------------
# ARGUMENT PARSING
# ---------------------------------------------------------------------------
require_val() {
  [ "$#" -ge 2 ] && [ -n "$2" ] || die "Option $1 requires a non-empty value."
}

while [ $# -gt 0 ]; do
  _arg="$1"
  _val=""
  _has_eq="0"
  case "$_arg" in
    --) shift; break ;;
    --*=*)
      _val="${_arg#*=}"
      _arg="${_arg%%=*}"
      _has_eq="1"
      ;;
  esac

  case "$_arg" in
    host|client|grok|verify)
      if [ -z "$MODE" ]; then
        MODE="$_arg"
      else
        die "Unexpected positional argument: $_arg"
      fi
      shift
      ;;
    --company|--apex|--account-id|--host|--user|--group|--team|--emails|--email-domain|--omlx-host|--omlx-port|--wired-mb|--role|--repo|--ref|--local-host|--local-user|--local-group|--peer)
      if [ "$_has_eq" = "1" ]; then
        [ -n "$_val" ] || die "Option $_arg requires a non-empty value."
        shift
      else
        require_val "$@"
        _val="$2"
        shift 2
      fi
      case "$_arg" in
        --company) COMPANY="$_val" ;;
        --apex) APEX="$_val" ;;
        --account-id) ACCOUNT_ID="$_val" ;;
        --host) HOST_NAME="$_val" ;;
        --user) SSH_USER="$_val" ;;
        --group) SSH_GROUP="$_val" ;;
        --team) TEAM="$_val" ;;
        --emails) EMAILS="$_val" ;;
        --email-domain) EMAIL_DOMAIN="$_val" ;;
        --omlx-host) OMLX_HOST="$_val"; OMLX_ENABLED="1" ;;
        --omlx-port) OMLX_PORT="$_val" ;;
        --wired-mb) WIRED_MB="$_val" ;;
        --role) ROLE="$_val" ;;
        --repo) REPO="$_val" ;;
        --ref) REF="$_val" ;;
        --local-host) LOCAL_HOST="$_val" ;;
        --local-user) LOCAL_USER="$_val" ;;
        --local-group) LOCAL_GROUP="$_val" ;;
        --peer) PEERS+=("$_val") ;;
      esac
      ;;
    --no-omlx) OMLX_ENABLED="0"; shift ;;
    --no-forward-omlx) FORWARD_OMLX="0"; shift ;;
    --bidirectional) BIDIRECTIONAL="1"; shift ;;
    --keep-authorized-keys) KEEP_AUTHORIZED_KEYS="1"; shift ;;
    --force-omlx-config) FORCE_OMLX_CONFIG="1"; shift ;;
    --skip-ssh-test) SKIP_SSH_TEST="1"; shift ;;
    --with-sudo) WITH_SUDO="1"; shift ;;
    --non-interactive) NON_INTERACTIVE="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1 (use --help for usage)" ;;
  esac
done

if [ -z "$MODE" ]; then
  if has_tty; then
    prompt_value MODE "$MODE" "Select mode (host / client / verify)" "verify" 1
  else
    usage >&2
    exit 1
  fi
fi

case "$MODE" in
  host)
    run_host_setup
    ;;
  client)
    run_client_setup
    ;;
  grok)
    run_grok_setup
    ;;
  verify)
    if [ -z "$ROLE" ]; then
      if [ -f /etc/ssh/cloudflare-access-ca.pub ] \
        || find /Library/LaunchDaemons -maxdepth 1 -name 'com.*.omlx.plist' -print -quit 2>/dev/null | grep -q .; then
        ROLE="host"
      elif grep -qE 'company-setup:|access ssh-gen' "$HOME/.ssh/config" 2>/dev/null; then
        ROLE="client"
      elif has_tty; then
        prompt_value ROLE "$ROLE" "Verify role (host / client)" "client" 1
      else
        ROLE="host"
      fi
    fi
    case "$ROLE" in
      host) run_host_verify ;;
      client) run_client_verify ;;
      *) die "Invalid --role '${ROLE}' (expected host or client)" ;;
    esac
    ;;
  *)
    die "Unknown mode '${MODE}' (expected host, client, or verify)"
    ;;
esac
