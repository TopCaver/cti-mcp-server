import pytest

pytestmark = pytest.mark.asyncio

async def test_tool_names_snapshot(mcp_client):
    tools = await mcp_client.list_tools()
    for t in tools:
        print({
            "name": t.name,
            "description": t.description,
            "inputSchema": t.inputSchema,
            "outputSchema": t.outputSchema,
        })

    names = {t.name for t in tools}
    assert "triage" in names

