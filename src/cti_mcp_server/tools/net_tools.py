import asyncio
import ipaddress
import re
from typing import Any

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$")

def detect_ioc_type(ioc: str) -> str:
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        return "domain"

def basic_info(ioc: str) -> dict[str, Any]:
    t = detect_ioc_type(ioc)
    if t == "ip":
        ip = ipaddress.ip_address(ioc)
        return {
            "ioc_type": "ip",
            "is_private": ip.is_private,
            "is_global": ip.is_global,
            "is_loopback": ip.is_loopback,
            "is_multicast": ip.is_multicast,
        }
    else:
        return {
            "ioc_type": "domain",
            "looks_valid_domain": bool(DOMAIN_RE.match(ioc.lower())),
        }

async def _run_cmd(cmd: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return (124, "", "timeout")
    return (proc.returncode or 0, out.decode(errors="ignore"), err.decode(errors="ignore"))

async def nslookup(domain: str) -> dict[str, Any]:
    # macOS/linux usually has nslookup; if not, we return an error in detail
    rc, out, err = await _run_cmd(["nslookup", domain], timeout=4.0)
    return {"rc": rc, "stdout": out.strip(), "stderr": err.strip()}

async def whois(query: str) -> dict[str, Any]:
    rc, out, err = await _run_cmd(["whois", query], timeout=6.0)
    return {"rc": rc, "stdout": out.strip(), "stderr": err.strip()}
