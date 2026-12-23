from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from tests.conftest import gid

SERVER_ROOT = Path(__file__).resolve().parents[1]
PYTHON = (
    SERVER_ROOT / ".venv" / "Scripts" / "python.exe"
    if sys.platform == "win32"
    else SERVER_ROOT / ".venv" / "bin" / "python"
)
TENANT = gid("0")
SECRET = "fixture-secret-not-real"


def _runtime_env(extra: dict[str, str]) -> dict[str, str]:
    if sys.platform == "win32":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or str(Path.home() / "AppData" / "Local" / "Temp")
        base = {
            "PATH": f"{system_root}\\System32;{system_root}",
            "SYSTEMROOT": system_root,
            "WINDIR": system_root,
            "TEMP": temp_dir,
            "TMP": temp_dir,
        }
    else:
        base = {"PATH": "/usr/bin:/bin", "LANG": "C"}
    return {**base, **extra}


@pytest.mark.skipif(not PYTHON.exists(), reason="package venv not installed yet")
def test_mcp_initialize_over_stdio() -> None:
    env = _runtime_env(
        {
            "TEAMS_ADMIN_TENANT_ID": TENANT,
            "TEAMS_ADMIN_CLIENT_ID": TENANT,
            "TEAMS_ADMIN_CLIENT_SECRET": SECRET,
            "TEAMS_ADMIN_SECRET_EXPIRES": "2099-01-01T00:00:00Z",
            "TEAMS_ADMIN_CLIENT_CERTIFICATE_PATH": "",
        }
    )
    flags = ["-I", "-B", "-X", "utf8"] if sys.platform == "win32" else ["-I", "-B"]
    proc = subprocess.Popen(
        [str(PYTHON), *flags, "-m", "teams_admin_mcp"],
        cwd=str(SERVER_ROOT),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "teams-phase-a", "version": "0.1"},
        },
    }
    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    tools_list = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    timed_out = False

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    watchdog = threading.Timer(15.0, _on_timeout)
    watchdog.daemon = True
    try:
        assert proc.stdin is not None and proc.stdout is not None
        watchdog.start()
        proc.stdin.write(json.dumps(init) + "\n")
        proc.stdin.flush()
        init_line = proc.stdout.readline()
        assert not timed_out, "stdio MCP server timed out waiting for initialize response"
        init_msg = json.loads(init_line)
        assert init_msg.get("id") == 1
        result = init_msg.get("result") or {}
        info = result.get("serverInfo") or result.get("server_info") or {}
        assert info.get("name") == "teams-admin-ro"

        proc.stdin.write(json.dumps(initialized) + "\n" + json.dumps(tools_list) + "\n")
        proc.stdin.flush()
        tools_line = proc.stdout.readline()
        assert not timed_out, "stdio MCP server timed out waiting for tools/list response"
        tools_msg = json.loads(tools_line)
        assert tools_msg.get("id") == 2
        tools = (tools_msg.get("result") or {}).get("tools") or []
        assert len(tools) == 13

        watchdog.cancel()
        assert not timed_out, "stdio MCP server timed out during interactive stdio exchange"

        proc.stdin.close()
        proc.stdin = None
        rest_stdout, stderr = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    finally:
        watchdog.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    combined = init_line + tools_line + (rest_stdout or "") + (stderr or "")
    assert SECRET not in combined
    assert TENANT not in combined
