import asyncio
from typing import Any

from cti_mcp_server.tools.net.ioc import detect_ioc_type, basic_info
from cti_mcp_server.tools.net.dns import nslookup
from cti_mcp_server.tools.net.whois import whois_lookup
from cti_mcp_server.tools.tool_wrapper import tool_logged

from cti_mcp_server.tools.status import ok

async def triage_impl(ioc: str) -> dict[str, Any]:
    ioc_type = detect_ioc_type(ioc)
    basic = basic_info(ioc)

    evidence: list[dict] = []
    evidence.append(ok("basic", "Basic IOC properties", basic))

    # 并发拿“便宜工具”（注意：域名才做 dns）
    tasks = []
    if ioc_type == "domain":
        tasks.append(nslookup(ioc))
    else:
        tasks.append(asyncio.sleep(0, result=None))

    tasks.append(whois_lookup(ioc))

    dns_res, whois_res = await asyncio.gather(*tasks)

    if dns_res is not None:
        evidence.append(dns_res)
    evidence.append(whois_res)

    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "basic": basic,
        "evidence": evidence,
    }


def register(mcp):
    @mcp.tool()
    @tool_logged("triage")
    async def triage(ioc: str) -> dict:
        """
        Minimal triage for an IOC (IP/domain):
        - basic info
        - DNS (domain) / WHOIS (ip+domain)
        """
        return await triage_impl(ioc)
