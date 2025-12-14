import typer
from fastmcp import FastMCP

from cti_mcp_server.tools.ioc import (
    detect_ioc_type,
    local_ioc_summary,
    local_ioc_events,
    enrich_ip_basic,
)

mcp = FastMCP(name="cti-mcp-server")

# --- Tools (最小但够用) ---

@mcp.tool()
def ioc_type(ioc: str) -> str:
    """Detect IoC type: ip or domain."""
    return detect_ioc_type(ioc)

@mcp.tool()
def local_summary(ioc: str) -> dict:
    """
    Query local intel database for a quick summary.
    Returns structured signals: verdict, tags, first_seen, last_seen, hits, confidence.
    """
    return local_ioc_summary(ioc)

@mcp.tool()
def local_events(ioc: str, limit: int = 20) -> dict:
    """
    Return recent events/observations for the IoC from local dataset.
    Useful for evidence listing.
    """
    return local_ioc_events(ioc, limit=limit)

@mcp.tool()
def ip_basic(ip: str) -> dict:
    """
    Basic enrichment for IP (offline):
    - is_private/is_global
    - reverse-ish hints (stub)
    - placeholder ASN/geo (demo)
    """
    return enrich_ip_basic(ip)


def run_sse(host: str = "0.0.0.0", port: int = 8000, path: str = "/mcp"):
    # SSE transport is commonly used for HTTP-accessible MCP servers
    mcp.run(
        transport="http",
        host=host,
        port=port,
        path=path,
    )




app = typer.Typer(help="Run cti-mcp-server (MCP SSE).")

@app.command()
def start(host: str = "127.0.0.1", port: int = 8000, path: str = "/mcp"):
    run_sse(host=host, port=port, path=path)

@app.command()
def status():
    print("cti-mcp-server is running!")


if __name__ == "__main__":
    app()
