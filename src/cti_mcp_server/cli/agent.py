import asyncio
import json
import os
import typer
from rich import print as rprint
from dotenv import load_dotenv

app = typer.Typer(help="Simple agent CLI to validate MCP tools.")

load_dotenv()

# -------- Mode A: Local debug (no OpenAI) --------
@app.command()
def local(ioc: str, url: str = "http://127.0.0.1:8000/mcp"):
    """
    Local validation: connect to the MCP server and call tools directly.
    """
    async def _run():
        from fastmcp import Client

        async with Client(url) as c:
            t = await c.call_tool("ioc_type", {"ioc": ioc})
            s = await c.call_tool("local_summary", {"ioc": ioc})
            e = await c.call_tool("local_events", {"ioc": ioc, "limit": 5})

        rprint("[bold]ioc_type:[/bold]", t)
        rprint("[bold]local_summary:[/bold]")
        rprint(s)
        rprint("[bold]local_events (top5):[/bold]")
        rprint(e)

    asyncio.run(_run())

# -------- Mode B: OpenAI Responses API calls MCP tools --------
@app.command()
def openai(
    ioc: str,
    server_url: str,
    model: str = "gpt-5.2",
    allowed_tools: str = "*",
):
    """
    OpenAI validation: ask the model to judge IoC, while it can call your remote MCP server.
    NOTE: server_url must be reachable by OpenAI (public or tunneled).
    """
    from openai import OpenAI

    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise typer.BadParameter("OPENAI_API_KEY is not set in env/.env")

    client = OpenAI()

    system = """你是网络威胁情报分析助手。
你可以调用 MCP 工具（本地情报查询等）来获取证据，并输出结构化研判结果 JSON：
{ ioc, ioc_type, verdict, confidence, tags, risk_score, evidence, recommended_actions }
结论必须基于证据；证据不足输出 unknown/suspicious 并说明原因。
"""

    tools = [{
        "type": "mcp",
        "server_label": "cti-local",
        "server_url": server_url,
        "allowed_tools": allowed_tools if allowed_tools != "" else "*",
    }]

    resp = client.responses.create(
        model=model,
        input=[
            {"role": "system", "content": system},
            {"role": "user", "content": f"请研判以下 IoC 是否恶意：{ioc}。"}
        ],
        tools=tools,
    )

    text = resp.output_text
    # 允许模型输出非严格 JSON；这里做个轻量解析尝试
    try:
        obj = json.loads(text)
        rprint(json.dumps(obj, ensure_ascii=False, indent=2))
    except Exception:
        rprint(text)

if __name__ == "__main__":
    app()
