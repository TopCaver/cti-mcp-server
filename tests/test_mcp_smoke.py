import pytest

pytestmark = pytest.mark.asyncio


async def test_list_tools_has_triage(mcp_client):
    tools = await mcp_client.list_tools()
    print(tools)
    names = {t.name for t in tools}
    assert "triage" in names


async def test_call_triage_ip_returns_contract(mcp_client):
    r = await mcp_client.call_tool("triage", {"ioc": "1.1.1.1"})

    # FastMCP 返回可能含 structured_content/data/content；这里用 structured_content 优先
    payload = getattr(r, "structured_content", None) or getattr(r, "data", None)
    print("triage payload",payload)
    assert isinstance(payload, dict)
    assert payload.get("ioc") == "1.1.1.1"
    assert payload.get("ioc_type") == "ip"
    assert "evidence" in payload and isinstance(payload["evidence"], list)
