import ipaddress
from datetime import datetime
from typing import Any

from cti_mcp_server.tools.local_db import get_ioc_record, get_ioc_events

def detect_ioc_type(ioc: str) -> str:
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        # 这里先粗略判断；后续你可加更严格的 domain 校验
        return "domain"

def local_ioc_summary(ioc: str) -> dict[str, Any]:
    rec = get_ioc_record(ioc)
    if not rec:
        return {
            "ioc": ioc,
            "found": False,
            "verdict": "unknown",
            "confidence": 0.0,
            "tags": [],
            "first_seen": None,
            "last_seen": None,
            "hits": 0,
        }
    return {
        "ioc": ioc,
        "found": True,
        "verdict": rec.get("verdict", "unknown"),
        "confidence": float(rec.get("confidence", 0.5)),
        "tags": rec.get("tags", []),
        "first_seen": rec.get("first_seen"),
        "last_seen": rec.get("last_seen"),
        "hits": int(rec.get("hits", 1)),
        "source": rec.get("source", "local_seed"),
    }

def local_ioc_events(ioc: str, limit: int = 20) -> dict[str, Any]:
    evs = get_ioc_events(ioc)
    evs = sorted(evs, key=lambda x: x.get("time", ""), reverse=True)[:limit]
    return {"ioc": ioc, "count": len(evs), "events": evs}

def enrich_ip_basic(ip: str) -> dict[str, Any]:
    obj = ipaddress.ip_address(ip)
    # demo: 你后续可以接 MaxMind / ipinfo / 自建 ASN 表
    now = datetime.utcnow().isoformat() + "Z"
    return {
        "ip": ip,
        "is_private": obj.is_private,
        "is_global": obj.is_global,
        "checked_at": now,
        "asn": None,
        "country": None,
        "note": "demo-only enrichment; replace with real data sources later",
    }
