import os
import httpx
from typing import Any

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

async def vt_lookup(ioc: str, ioc_type: str) -> dict[str, Any] | None:
    """
    Return a small summary from VirusTotal if VT_API_KEY is set.
    If not configured, return None.
    """
    if not VT_API_KEY:
        return None

    headers = {"x-apikey": VT_API_KEY}
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"

    async with httpx.AsyncClient(timeout=8.0) as client:
        r = await client.get(url, headers=headers)
        if r.status_code >= 400:
            return {"error": True, "status": r.status_code, "body": r.text[:300]}
        data = r.json()

    # 尽量只取“必要字段”
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    rep = attrs.get("reputation")

    return {
        "last_analysis_stats": stats,
        "reputation": rep,
        "last_analysis_date": attrs.get("last_analysis_date"),
    }
