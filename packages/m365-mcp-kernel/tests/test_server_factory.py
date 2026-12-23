from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from m365_mcp_kernel.errors import SanitizedGraphError
from m365_mcp_kernel.server_factory import ToolSpec, create_server, registered_tool_names

SRC = Path(__file__).resolve().parents[1] / "src"


def _minimal_subprocess_env() -> dict[str, str]:
    if sys.platform == "win32":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or str(Path.home() / "AppData" / "Local" / "Temp")
        return {
            "PATH": f"{system_root}\\System32;{system_root}",
            "SYSTEMROOT": system_root,
            "WINDIR": system_root,
            "TEMP": temp_dir,
            "TMP": temp_dir,
        }
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
    }


def _python_flags() -> list[str]:
    return ["-I", "-B", "-X", "utf8"] if sys.platform == "win32" else ["-I", "-B"]


def ping() -> dict:
    """Health ping."""
    return {"ok": True}


def test_create_server_registers_allowlist() -> None:
    mcp = create_server("m365-kernel-test", [ToolSpec("ping", ping, "Health ping")])
    assert registered_tool_names(mcp) == ("ping",)


def test_create_server_rejects_table_mismatch() -> None:
    with pytest.raises(SanitizedGraphError, match="tool_allowlist_mismatch"):
        create_server(
            "m365-kernel-test",
            [ToolSpec("ping", ping, "Health ping")],
            declared_names=("ping", "extra_tool"),
        )


def test_mcp_sdk_has_mcpserver_not_fastmcp() -> None:
    import importlib

    module = importlib.import_module("mcp.server.mcpserver")
    assert hasattr(module, "MCPServer")
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("mcp.server.fastmcp")


ROOT = Path(__file__).resolve().parents[1]
VENV_PYTHON = (
    ROOT / ".venv" / "Scripts" / "python.exe"
    if sys.platform == "win32"
    else ROOT / ".venv" / "bin" / "python"
)


@pytest.mark.skipif(not VENV_PYTHON.exists(), reason="U0 kernel venv not installed yet")
def test_stdio_initialize_handshake() -> None:
    script = r"""
from m365_mcp_kernel.server_factory import ToolSpec, create_server, run_stdio

def ping() -> dict:
    return {"ok": True, "label": "Māori — Tēnā koe"}

mcp = create_server("m365-kernel-test", [ToolSpec("ping", ping, "Health ping — Māori")])
run_stdio(mcp)
"""
    proc = subprocess.Popen(
        [str(VENV_PYTHON), *_python_flags(), "-c", script],
        cwd=str(ROOT),
        env=_minimal_subprocess_env(),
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
            "clientInfo": {"name": "m365-u0", "version": "0.1"},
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
        assert info.get("name") == "m365-kernel-test"

        proc.stdin.write(json.dumps(initialized) + "\n" + json.dumps(tools_list) + "\n")
        proc.stdin.flush()
        tools_line = proc.stdout.readline()
        assert not timed_out, "stdio MCP server timed out waiting for tools/list response"
        tools_msg = json.loads(tools_line)
        assert tools_msg.get("id") == 2
        tools = (tools_msg.get("result") or {}).get("tools") or []
        assert len(tools) == 1
        assert "Māori" in tools[0].get("description", "")

        watchdog.cancel()
        assert not timed_out, "stdio MCP server timed out during interactive stdio exchange"

        proc.stdin.close()
        proc.stdin = None
        _, stderr = proc.communicate(timeout=10)
        assert "secret" not in (stderr or "").lower()
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    finally:
        watchdog.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
