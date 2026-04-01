import asyncio
import os
import socket
import subprocess
import time

import httpx
import pytest


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def _wait_http_ready(url: str, timeout: float = 10.0):
    deadline = time.time() + timeout
    last_err = None
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.time() < deadline:
            try:
                r = await client.get(url)
                if r.status_code in {200, 400, 401, 404, 405, 406}:
                    return
            except Exception as e:
                last_err = e
            await asyncio.sleep(0.25)
    raise RuntimeError(f"HTTP server not ready at {url}, last_err={last_err!r}")


@pytest.mark.asyncio
async def test_http_requires_bearer_token_when_enabled():
    token = "test-mcp-auth-token"
    port = _free_port()
    path = "/mcp"
    mcp_url = f"http://127.0.0.1:{port}{path}"

    env = os.environ.copy()
    env["CTI_MCP_AUTH_TOKEN"] = token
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

    try:
        await _wait_http_ready(mcp_url)

        async with httpx.AsyncClient(timeout=5.0) as client:
            unauth = await client.get(mcp_url)
            assert unauth.status_code == 401

            auth = await client.get(
                mcp_url,
                headers={"Authorization": f"Bearer {token}"},
            )
            assert auth.status_code != 401
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
