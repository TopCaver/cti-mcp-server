import os
import httpx
from typing import Any

from cti_mcp_server.tools.status import ok, error
from cti_mcp_server.tools.cti_sources.base import CtiSourceBase
from cti_mcp_server.tools.cache import cached
from cti_mcp_server.tools.tool_wrapper import tool_logged


class OTXSource(CtiSourceBase):
    """
    AlienVault OTX CTI source.

    Exposed MCP tools (when enabled):
      - otx_ip_report(ip)
      - otx_domain_report(domain)

    API reference:
      https://otx.alienvault.com/assets/static/external_api.html
    """

    name = "otx"

    def __init__(self):
        self.api_key = os.getenv("OTX_API_KEY", "").strip()
        self.enabled_flag = self.get_env_bool("OTX_ENABLED", False)
        self.base_url = os.getenv(
            "OTX_BASE_URL",
            "https://otx.alienvault.com/api/v1/indicators",
        ).rstrip("/")

    def is_enabled(self) -> tuple[bool, str | None]:
        if not self.api_key:
            return False, "OTX_API_KEY not configured"
        if not self.enabled_flag:
            return False, "OTX_ENABLED is false"
        return True, None

    @cached(
        ttl=900,  # 15 minutes, OTX pulses update频率不高
        maxsize=1024,
        key_fn=lambda self, ioc, ioc_type: (self.name, ioc_type, ioc),
    )
    async def lookup(self, ioc: str, ioc_type: str) -> dict:
        """
        Query OTX indicator general endpoint and return full JSON.
        """
        # OTX 使用 IPv4 / domain 作为 path 参数
        otx_type = "IPv4" if ioc_type == "ip" else "domain"
        url = f"{self.base_url}/{otx_type}/{ioc}/general"

        headers = {
            "X-OTX-API-KEY": self.api_key,
            "accept": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.get(url, headers=headers)
        except Exception as e:
            return error(
                self.name,
                f"http request failed: {e.__class__.__name__}",
                {"message": str(e), "url": url},
            )

        if r.status_code >= 400:
            return error(
                self.name,
                f"OTX HTTP {r.status_code}",
                {
                    "url": url,
                    "body": r.text[:1500],
                },
            )

        try:
            raw = r.json()
        except Exception as e:
            return error(
                self.name,
                "OTX response is not valid JSON",
                {"url": url, "message": str(e)},
            )

        return ok(
            self.name,
            "OTX indicator general report (raw JSON)",
            {
                "ioc": ioc,
                "ioc_type": ioc_type,
                "url": url,
                "raw": raw,
            },
        )

    def register(self, mcp) -> None:
        enabled, _reason = self.is_enabled()
        if not enabled:
            return

        @mcp.tool()
        @tool_logged("otx_ip_report")
        async def otx_ip_report(ip: str) -> dict:
            """
            AlienVault OTX IPv4 indicator report (general).
            Returns full OTX JSON including pulses, reputation, geo, etc.
            """
            try:
                self.validate_ip(ip)
            except ValueError:
                return error(self.name, "invalid ip address", {"ip": ip})

            return await self.lookup(ip, "ip")

        @mcp.tool()
        @tool_logged("otx_domain_report")
        async def otx_domain_report(domain: str) -> dict:
            """
            AlienVault OTX domain indicator report (general).
            Returns full OTX JSON including pulses, reputation, passive DNS, etc.
            """
            domain = (domain or "").strip().lower()
            if not domain:
                return error(self.name, "empty domain", {"domain": domain})

            return await self.lookup(domain, "domain")
