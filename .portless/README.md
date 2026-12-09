# `.portless` System Proxy Setup

Local HTTPS `.localhost` routing for always-on macOS hosts using [`portless`](https://portless.sh).

> **Do not commit** runtime files from `~/.portless/` (`ca-key.pem`, `server-key.pem`, `host-certs/`, `proxy.hosts-sync-token`, `routes.json`, `service.log`). They are generated per-host on install.

## Install as System LaunchDaemon

```bash
brew install portless
sudo portless service install --https --port 443
```

This creates `/Library/LaunchDaemons/sh.portless.proxy.plist` running on `:443` with HTTPS at boot (no user login required).

Verify `/Library/LaunchDaemons/sh.portless.proxy.plist` invokes `/opt/homebrew/opt/node/bin/node` (not a versioned `/opt/homebrew/Cellar/node/...` path) so `brew upgrade node` never breaks it.

## Standard Host Aliases

```bash
# oMLX local model server (127.0.0.1:8000 -> https://omlx.localhost)
portless alias omlx 8000 --force
```

## Health & Hygiene

```bash
portless list
portless doctor
# Remove any stale alias reported by portless doctor:
portless alias --remove <hostname>
```
