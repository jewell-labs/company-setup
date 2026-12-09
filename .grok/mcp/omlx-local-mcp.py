#!/usr/bin/env python3
"""Zero-dependency MCP server for local oMLX model discovery and delegation.

Supports:
  - stdio transport (default): native Grok Build `[mcp_servers.omlx-local]` and
    `openai/mcpfs` (`mcpfs-fusefs mount stdio:// /tmp/mcp -- python3 omlx-local-mcp.py`)
  - Streamable HTTP transport (`--http --host 127.0.0.1 --port 8010`):
    `POST /mcp` JSON-RPC 2.0 endpoint for remote `openai/mcpfs` mounts.

Environment variables:
  OMLX_BASE_URL   Base URL of oMLX server (default: http://127.0.0.1:8000)
  OMLX_API_KEY    Optional bearer token if oMLX auth is enabled (default: cf-access)
  GROK_BIN        Path to grok CLI binary (default: auto-detected on PATH or ~/.local/bin/grok)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SERVER_NAME = "omlx-local"
SERVER_VERSION = "0.1.0"
PROTOCOL_VERSION = "2024-11-05"

OMLX_BASE_URL = os.environ.get("OMLX_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
OMLX_API_KEY = os.environ.get("OMLX_API_KEY", "cf-access")

# Canonical mapping from oMLX model IDs to Grok Build [model.<id>] keys in .grok/config.toml
OMLX_TO_GROK_ID = {
    "Qwen3.5-9B-4bit": "omlx-qwen3.5-9b",
    "granite-4.0-h-micro-4bit": "omlx-granite-micro",
    "Llama-3.2-3B-Instruct-4bit": "omlx-llama-3.2-3b",
    "Qwen3-0.6B-4bit": "omlx-qwen3-0.6b",
}

# Preference order for coding delegation (higher = preferred when loaded or available)
CODER_PRIORITY = [
    "Qwen3.5-9B-4bit",
    "granite-4.0-h-micro-4bit",
    "Llama-3.2-3B-Instruct-4bit",
    "Qwen3-0.6B-4bit",
]


def _omlx_request(method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
    url = f"{OMLX_BASE_URL}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if OMLX_API_KEY:
        headers["Authorization"] = f"Bearer {OMLX_API_KEY}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"status": resp.status}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"oMLX HTTP {exc.code} on {method} {path}: {detail[:400]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Cannot reach oMLX at {OMLX_BASE_URL} ({exc.reason}). "
            "On a client Mac, ensure `ssh studio` (LocalForward 127.0.0.1:8000) is active."
        ) from exc


def _resolve_grok_bin() -> str:
    env_bin = os.environ.get("GROK_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    for candidate in (
        shutil.which("grok"),
        str(Path.home() / ".local" / "bin" / "grok"),
        str(Path.home() / ".grok" / "bin" / "grok"),
    ):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError("grok CLI binary not found on PATH or in ~/.local/bin/grok")


def tool_list_local_models(_args: dict[str, Any]) -> dict[str, Any]:
    raw = _omlx_request("GET", "/v1/models/status", timeout=10.0)
    models_out: list[dict[str, Any]] = []
    loaded_by_id: dict[str, dict[str, Any]] = {}
    all_by_id: dict[str, dict[str, Any]] = {}

    for m in raw.get("models", []):
        mid = str(m.get("id", ""))
        grok_id = OMLX_TO_GROK_ID.get(mid)
        entry = {
            "id": mid,
            "grok_model_id": grok_id,
            "loaded": bool(m.get("loaded", False)),
            "is_loading": bool(m.get("is_loading", False)),
            "model_type": m.get("model_type"),
            "max_context_window": m.get("max_context_window") or m.get("model_context_length"),
            "estimated_size_gb": round((m.get("estimated_size") or 0) / (1024**3), 2),
            "reasoning_levels": m.get("reasoning_levels") or [],
        }
        models_out.append(entry)
        all_by_id[mid] = entry
        if entry["loaded"]:
            loaded_by_id[mid] = entry

    recommended = None
    reason = ""
    for mid in CODER_PRIORITY:
        if mid in loaded_by_id and loaded_by_id[mid]["grok_model_id"]:
            recommended = loaded_by_id[mid]["grok_model_id"]
            reason = f"{mid} is already loaded in RAM (warm prefix cache ready)"
            break
    if recommended is None:
        for mid in CODER_PRIORITY:
            if mid in all_by_id and all_by_id[mid]["grok_model_id"]:
                recommended = all_by_id[mid]["grok_model_id"]
                reason = f"{mid} is available on disk (not yet loaded; first turn will cold-load)"
                break

    return {
        "omlx_base_url": OMLX_BASE_URL,
        "loaded_count": raw.get("loaded_count", len(loaded_by_id)),
        "model_count": raw.get("model_count", len(models_out)),
        "current_model_memory_gb": round((raw.get("current_model_memory") or 0) / (1024**3), 2),
        "ceiling_gb": round((raw.get("final_ceiling") or 0) / (1024**3), 2),
        "recommended_coder": recommended,
        "recommendation_reason": reason,
        "models": models_out,
    }


def tool_load_local_model(args: dict[str, Any]) -> dict[str, Any]:
    model_id = str(args.get("model_id", "")).strip()
    if not model_id:
        raise ValueError("model_id is required (e.g. 'Qwen3.5-9B-4bit')")
    encoded = urllib.parse.quote(model_id, safe="")
    res = _omlx_request("POST", f"/v1/models/{encoded}/load", body={}, timeout=120.0)
    return {"model_id": model_id, "grok_model_id": OMLX_TO_GROK_ID.get(model_id), "result": res}


def tool_unload_local_model(args: dict[str, Any]) -> dict[str, Any]:
    model_id = str(args.get("model_id", "")).strip()
    if not model_id:
        raise ValueError("model_id is required")
    encoded = urllib.parse.quote(model_id, safe="")
    res = _omlx_request("POST", f"/v1/models/{encoded}/unload", body={}, timeout=30.0)
    return {"model_id": model_id, "result": res}


def tool_run_local_coder(args: dict[str, Any]) -> dict[str, Any]:
    prompt = str(args.get("prompt", "")).strip()
    if not prompt:
        raise ValueError("prompt is required")

    model = str(args.get("model", "omlx-qwen3.5-9b")).strip()
    if not model.startswith("omlx-"):
        raise ValueError(
            f"Refusing non-local model '{model}'. "
            "run_local_coder only accepts local oMLX model IDs starting with 'omlx-'."
        )

    cwd = str(args.get("cwd", os.getcwd())).strip() or os.getcwd()
    if not os.path.isdir(cwd):
        raise ValueError(f"cwd does not exist or is not a directory: {cwd}")

    max_turns = int(args.get("max_turns", 6))
    max_turns = max(1, min(max_turns, 20))
    timeout_secs = int(args.get("timeout_secs", 180))
    timeout_secs = max(15, min(timeout_secs, 600))

    grok_bin = _resolve_grok_bin()
    cmd = [
        grok_bin,
        "-p",
        prompt,
        "-m",
        model,
        "--cwd",
        cwd,
        "--always-approve",
        "--no-subagents",
        "--no-memory",
        "--max-turns",
        str(max_turns),
    ]

    env = os.environ.copy()
    env["GROK_CONFIG"] = json.dumps({"models": {"inference_idle_timeout_secs": max(120, timeout_secs)}})

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
        )
        duration = round(time.monotonic() - t0, 2)
        return {
            "model": model,
            "cwd": cwd,
            "exit_code": proc.returncode,
            "duration_secs": duration,
            "stdout": proc.stdout[-12000:],
            "stderr": proc.stderr[-4000:],
        }
    except subprocess.TimeoutExpired as exc:
        duration = round(time.monotonic() - t0, 2)
        return {
            "model": model,
            "cwd": cwd,
            "exit_code": 124,
            "duration_secs": duration,
            "error": f"Local coder timed out after {timeout_secs}s",
            "stdout": (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[-2000:] if isinstance(exc.stderr, str) else "",
        }


TOOLS_SPEC = [
    {
        "name": "list_local_models",
        "description": (
            "Inspect live local oMLX models, RAM usage, loaded status, context windows, "
            "and the recommended local Grok model ID for coding delegation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "load_local_model",
        "description": "Warm/load a specific oMLX model ID into Apple Silicon unified memory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_id": {
                    "type": "string",
                    "description": "Exact oMLX model ID from list_local_models (e.g. 'Qwen3.5-9B-4bit').",
                }
            },
            "required": ["model_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "unload_local_model",
        "description": "Unload a loaded oMLX model from RAM to free memory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_id": {
                    "type": "string",
                    "description": "Exact oMLX model ID to unload.",
                }
            },
            "required": ["model_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_local_coder",
        "description": (
            "Delegate a coding/editing task to an isolated local Grok Build worker backed by a "
            "free local oMLX model (e.g. 'omlx-qwen3.5-9b' or 'omlx-granite-micro'). "
            "Returns stdout, stderr, exit_code, and wall-clock duration."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Self-contained coding task instructions including exact file paths and requirements.",
                },
                "cwd": {
                    "type": "string",
                    "description": "Absolute working directory for the local worker (default: server cwd).",
                },
                "model": {
                    "type": "string",
                    "description": "Local Grok model ID starting with 'omlx-' (default: 'omlx-qwen3.5-9b').",
                    "default": "omlx-qwen3.5-9b",
                },
                "max_turns": {
                    "type": "integer",
                    "description": "Maximum agent turns (1-20, default: 6).",
                    "default": 6,
                },
                "timeout_secs": {
                    "type": "integer",
                    "description": "Timeout in seconds (15-600, default: 180).",
                    "default": 180,
                },
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
    },
]

TOOL_HANDLERS = {
    "list_local_models": tool_list_local_models,
    "load_local_model": tool_load_local_model,
    "unload_local_model": tool_unload_local_model,
    "run_local_coder": tool_run_local_coder,
}

RESOURCES_SPEC = [
    {
        "uri": "omlx://models/status",
        "name": "Local oMLX Models Status",
        "description": "Live JSON snapshot of local oMLX models, loaded state, RAM usage, and recommended coder.",
        "mimeType": "application/json",
    }
]


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    # Notifications have no id and require no response
    if req_id is None:
        return None

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    try:
        if method == "initialize":
            client_proto = params.get("protocolVersion") or PROTOCOL_VERSION
            return ok(
                {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                }
            )
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS_SPEC})
        if method == "tools/call":
            name = params.get("name", "")
            arguments = params.get("arguments") or {}
            handler = TOOL_HANDLERS.get(name)
            if handler is None:
                return err(-32602, f"Unknown tool: {name}")
            try:
                data = handler(arguments)
                return ok(
                    {
                        "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                        "structuredContent": data,
                        "isError": False,
                    }
                )
            except Exception as exc:
                return ok(
                    {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    }
                )
        if method == "resources/list":
            return ok({"resources": RESOURCES_SPEC})
        if method == "resources/read":
            uri = params.get("uri", "")
            if uri != "omlx://models/status":
                return err(-32602, f"Unknown resource URI: {uri}")
            data = tool_list_local_models({})
            return ok(
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(data, indent=2),
                        }
                    ]
                }
            )
        return err(-32601, f"Method not found: {method}")
    except Exception as exc:
        return err(-32603, f"Internal error: {exc}")


def run_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def run_http(host: str, port: int) -> None:
    class MCPHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[{SERVER_NAME}] {fmt % args}\n")

        def do_GET(self) -> None:
            if self.path == "/health":
                payload = json.dumps({"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(404)

        def do_POST(self) -> None:
            if self.path not in ("/mcp", "/"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                msg = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                ).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            resp = handle_rpc(msg)
            if resp is None:
                self.send_response(202)
                self.end_headers()
                return
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), MCPHandler)
    sys.stderr.write(f"[{SERVER_NAME}] Streamable HTTP MCP listening on http://{host}:{port}/mcp\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Local oMLX MCP server (stdio + Streamable HTTP)")
    parser.add_argument("--http", action="store_true", help="Serve Streamable HTTP on /mcp (for remote openai/mcpfs)")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8010, help="HTTP bind port (default: 8010)")
    args = parser.parse_args()
    if args.http:
        run_http(args.host, args.port)
    else:
        run_stdio()


if __name__ == "__main__":
    main()
