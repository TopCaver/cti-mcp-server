import os
import httpx
from typing import Any

from cti_mcp_server.tools.status import ok, error
from cti_mcp_server.tools.cti_sources.base import CtiSourceBase
from cti_mcp_server.tools.cache import cached
from cti_mcp_server.tools.tool_wrapper import tool_logged


class VirusTotalSource(CtiSourceBase):
    name = "virustotal"

    def __init__(self):
        self.api_key = os.getenv("VT_API_KEY", "").strip()
        self.enabled_flag = self.get_env_bool("VT_ENABLED", False)
        self.base_url = os.getenv("VT_BASE_URL", "https://www.virustotal.com/api/v3").rstrip("/")

    def is_enabled(self) -> tuple[bool, str | None]:
        if not self.api_key:
            return False, "VT_API_KEY not configured"
        if not self.enabled_flag:
            return False, "VT_ENABLED is false"
        return True, None

    @cached(ttl=600, maxsize=1024, key_fn=lambda self, ioc, ioc_type: (self.name, ioc, ioc_type))
    async def lookup(self, ioc: str, ioc_type: str) -> dict:
        url = f"{self.base_url}/ip_addresses/{ioc}" if ioc_type == "ip" else f"{self.base_url}/domains/{ioc}"
        headers = {"x-apikey": self.api_key, "accept": "application/json"}

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.get(url, headers=headers)
        except Exception as e:
            return error(self.name, f"http request failed: {e.__class__.__name__}", {"message": str(e), "url": url})

        if r.status_code >= 400:
            return error(self.name, f"VT HTTP {r.status_code}", {"url": url, "body": r.text[:1500]})

        try:
            raw = r.json()
        except Exception as e:
            return error(self.name, "VT response is not valid JSON", {"url": url, "message": str(e)})

        return ok(
            self.name,
            "VT full report (raw JSON)",
            {"ioc": ioc, "ioc_type": ioc_type, "url": url, "raw": raw},
        )

    def register(self, mcp) -> None:
        enabled, _reason = self.is_enabled()
        if not enabled:
            return

        @mcp.tool()
        @tool_logged("vt_ip_report")
        async def vt_ip_report(ip: str) -> dict:
            """
            VirusTotal v3 IP report (full JSON).
            given an IP address, retrieves the pertinent analysis report including threat reputation and context produced by 70+ antivirus products/blocklists and a myriad of other security tools and datasets.
            Cost/quota may apply. Use only when necessary.
            """
            # ✅ 先本地校验，避免传错导致浪费一次计费请求
            try:
                self.validate_ip(ip)
            except ValueError:
                return error(self.name, "invalid ip address", {"ip": ip})

            return await self.lookup(ip, "ip")

        @mcp.tool()
        @tool_logged("vt_domain_report")
        async def vt_domain_report(domain: str) -> dict:
            """
            VirusTotal v3 domain report (full JSON).
            given a domain, retrieves the pertinent analysis report including threat reputation and context produced by 70+ antivirus products/blocklists and a myriad of other security tools and datasets.
            Cost/quota may apply. Use only when necessary.
            """
            domain = (domain or "").strip().lower()
            if not domain:
                return error(self.name, "empty domain", {"domain": domain})
            return await self.lookup(domain, "domain")
