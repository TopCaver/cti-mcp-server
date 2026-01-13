import typer
from fastmcp import FastMCP
from cti_mcp_server.tools.registry import register_all
from dotenv import load_dotenv
load_dotenv()

from cti_mcp_server.logging_setup import setup_logging
setup_logging()



mcp = FastMCP(name="cti-mcp-server")
register_all(mcp)

def run_server(host: str = "0.0.0.0", port: int = 8000, path: str = "/mcp"):
    mcp.run(
        transport="http",
        host=host,
        port=port,
        path=path,
    )

app = typer.Typer(help="Run cti-mcp-server.")

@app.command()
def start(host: str = "127.0.0.1", port: int = 8000, path: str = "/mcp"):
    run_server(host=host, port=port, path=path)

@app.command()
def status():
    print("cti-mcp-server is running!")


if __name__ == "__main__":
    app()
