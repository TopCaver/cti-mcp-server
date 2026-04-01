import typer
from fastmcp import FastMCP
from cti_mcp_server.tools.registry import register_all
from cti_mcp_server.auth import build_auth_provider
from dotenv import load_dotenv
load_dotenv()

from cti_mcp_server.logging_setup import setup_logging
setup_logging()



def create_mcp(auth_token: str | None = None) -> FastMCP:
    mcp = FastMCP(
        name="cti-mcp-server",
        auth=build_auth_provider(auth_token),
    )
    register_all(mcp)
    return mcp

def run_server(
    host: str = "0.0.0.0",
    port: int = 8000,
    path: str = "/mcp",
    auth_token: str | None = None,
):
    mcp = create_mcp(auth_token=auth_token)
    mcp.run(
        transport="http",
        host=host,
        port=port,
        path=path,
    )

app = typer.Typer(help="Run cti-mcp-server.")

@app.command()
def start(
    host: str = "127.0.0.1",
    port: int = 8000,
    path: str = "/mcp",
    auth_token: str = typer.Option(
        "",
        "--auth-token",
        envvar="CTI_MCP_AUTH_TOKEN",
        help="Bearer token for MCP authentication. Empty means auth disabled.",
    ),
):
    run_server(host=host, port=port, path=path, auth_token=auth_token or None)

@app.command()
def status():
    print("cti-mcp-server is running!")


if __name__ == "__main__":
    app()
