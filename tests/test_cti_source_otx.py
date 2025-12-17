import pytest

pytestmark = pytest.mark.asyncio


async def test_otx_hidden_without_key(mcp_client):
    tools = await mcp_client.list_tools()
    assert "otx_ip_report" not in {t.name for t in tools}


async def test_otx_domain_invalid(mcp_client):
    r = await mcp_client.call_tool("otx_domain_report", {"domain": ""})
    payload = r.structured_content or r.data
    assert payload["status"] == "error"
