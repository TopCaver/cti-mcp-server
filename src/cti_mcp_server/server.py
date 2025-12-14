from dotenv import load_dotenv
load_dotenv()

import typer
from fastmcp import FastMCP
import asyncio
from cti_mcp_server.tools.net_tools import detect_ioc_type, basic_info, nslookup, whois
from cti_mcp_server.tools.reputation import vt_lookup

from cti_mcp_server.tools.ioc import (
    detect_ioc_type,
    local_ioc_summary,
    local_ioc_events,
    enrich_ip_basic,
)

mcp = FastMCP(name="cti-mcp-server")
# --- Triage Tools ---
@mcp.tool()
async def triage(ioc: str) -> dict:
    """
    Minimal triage for an IoC (IP/domain) using lightweight tools + optional reputation APIs.
    Returns a structured evidence pack for LLM to judge.
    """
    ioc_type = detect_ioc_type(ioc)
    basic = basic_info(ioc)

    evidence = []

    # basic evidence
    evidence.append({
        "source": "basic",
        "summary": "Basic IOC properties (type/private/global/format check).",
        "detail": basic,
    })

    # DNS / WHOIS are optional but cheap-ish locally
    dns_res = None
    whois_res = None

    if ioc_type == "domain":
        dns_res, whois_res = await asyncio.gather(
            nslookup(ioc),
            whois(ioc),
            return_exceptions=False
        )
        evidence.append({
            "source": "nslookup",
            "summary": "Raw nslookup output (may include A/AAAA/CNAME/NS).",
            "detail": dns_res,
        })
        evidence.append({
            "source": "whois",
            "summary": "Raw whois output (domain registration/registrar/dates).",
            "detail": whois_res,
        })
    else:
        # for IP, whois still useful; nslookup may work but noisy—先只做 whois
        whois_res = await whois(ioc)
        evidence.append({
            "source": "whois",
            "summary": "Raw whois output (RIR/Org/NetRange etc.).",
            "detail": whois_res,
        })

    # Optional VT reputation (if configured)
    vt = await vt_lookup(ioc, ioc_type)
    if vt is None:
        evidence.append({
            "source": "virustotal",
            "summary": "Skipped (VT_API_KEY not configured).",
            "detail": {"enabled": False}
        })
    else:
        evidence.append({
            "source": "virustotal",
            "summary": "VT reputation summary (minimal fields).",
            "detail": vt
        })

    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "basic": basic,
        "dns": dns_res,
        "whois": whois_res,
        "reputation": {"virustotal": vt},
        "evidence": evidence,
    }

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
