import ipaddress
import re
from typing import Any

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)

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
    return {"ioc_type": "domain", "looks_valid_domain": bool(DOMAIN_RE.match(ioc.lower()))}
