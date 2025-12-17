import asyncio
import os
import socket
import subprocess
import sys
import time

import pytest

from dotenv import load_dotenv

load_dotenv()

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def _wait_mcp_ready(mcp_url: str, timeout: float = 10.0):
    from fastmcp import Client

    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            async with Client(mcp_url) as c:
                tools = await c.list_tools()
                if tools:
                    return tools
        except Exception as e:
            last_err = e
        await asyncio.sleep(0.25)
    raise RuntimeError(f"MCP server not ready at {mcp_url}, last_err={last_err!r}")


@pytest.fixture(scope="session")
def mcp_server():
    """
    Starts MCP server as a subprocess:
      uv run cti-mcp-server start --host 127.0.0.1 --port <port> --path /mcp
    """
    port = _free_port()
    path = "/mcp"
    mcp_url = f"http://127.0.0.1:{port}{path}"

    # 让测试可控：默认不启用外部 key（你也可以在 CI 里注入）
    env = os.environ.copy()
    env.setdefault("VT_API_KEY", "")
    env.setdefault("OTX_API_KEY", "")

    cmd = [
        "uv",
        "run",
        "cti-mcp-server",
        "start",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--path",
        path,
    ]

    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    yield {"proc": proc, "mcp_url": mcp_url}

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture()
async def mcp_client(mcp_server):
    from fastmcp import Client

    mcp_url = mcp_server["mcp_url"]
    await _wait_mcp_ready(mcp_url)

    async with Client(mcp_url) as c:
        yield c
