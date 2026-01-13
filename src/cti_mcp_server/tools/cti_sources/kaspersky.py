import os
import httpx
from typing import Any

from cti_mcp_server.tools.status import ok, error
from cti_mcp_server.tools.cti_sources.base import CtiSourceBase
from cti_mcp_server.tools.cache import cached
from cti_mcp_server.tools.tool_wrapper import tool_logged


class KasperskySource(CtiSourceBase):
    """
    Kaspersky OpenTIP (Threat Intelligence Portal) source.

    API refs:
      - IP lookup:     GET /api/v1/search/ip?request=<ip>    header: x-api-key
      - Domain lookup: GET /api/v1/search/domain?request=<domain> header: x-api-key
    """

    name = "kaspersky"

    def __init__(self):
        self.api_key = os.getenv("KASPERSKY_API_KEY", "").strip()
        self.enabled_flag = self.get_env_bool("KASPERSKY_ENABLED", False)
        self.base_url = os.getenv("KASPERSKY_BASE_URL", "https://opentip.kaspersky.com/api/v1").rstrip("/")

    def is_enabled(self) -> tuple[bool, str | None]:
        if not self.api_key:
            return False, "KASPERSKY_API_KEY not configured"
        if not self.enabled_flag:
            return False, "KASPERSKY_ENABLED is false"
        return True, None

    @cached(ttl=600, maxsize=1024, key_fn=lambda self, ioc, ioc_type: (self.name, ioc, ioc_type))
    async def lookup(self, ioc: str, ioc_type: str) -> dict:
        """
        Query Kaspersky OpenTIP lookup API and return raw JSON.
        """
        endpoint = "search/ip" if ioc_type == "ip" else "search/domain"
        url = f"{self.base_url}/{endpoint}"
        headers = {"x-api-key": self.api_key, "accept": "application/json"}
        params = {"request": ioc}

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.get(url, headers=headers, params=params)
        except Exception as e:
            return error(self.name, f"http request failed: {e.__class__.__name__}", {"message": str(e), "url": url})

        if r.status_code >= 400:
            return error(self.name, f"Kaspersky HTTP {r.status_code}", {"url": str(r.url), "body": r.text[:1500]})

        try:
            raw = r.json()
        except Exception as e:
            return error(self.name, "Kaspersky response is not valid JSON", {"url": str(r.url), "message": str(e)})

        return ok(
            self.name,
            "Kaspersky OpenTIP report (raw JSON)",
            {"ioc": ioc, "ioc_type": ioc_type, "url": str(r.url), "raw": raw},
        )

    def register(self, mcp) -> None:
        enabled, _reason = self.is_enabled()
        if not enabled:
            return

        @mcp.tool()
        @tool_logged("kaspersky_ip_report")
        async def kaspersky_ip_report(ip: str) -> dict:
            """
            Kaspersky OpenTIP IP lookup (raw JSON).
            Cost/quota may apply. Use only when necessary.
            """
            try:
                self.validate_ip(ip)
            except ValueError:
                return error(self.name, "invalid ip address", {"ip": ip})
            return await self.lookup(ip, "ip")

        @mcp.tool()
        @tool_logged("kaspersky_domain_report")
        async def kaspersky_domain_report(domain: str) -> dict:
            """
            Kaspersky OpenTIP domain lookup (raw JSON).
            Cost/quota may apply. Use only when necessary.
            """
            domain = (domain or "").strip().lower()
            if not domain:
                return error(self.name, "empty domain", {"domain": domain})
            return await self.lookup(domain, "domain")
