import os
import httpx
from typing import Any

from cti_mcp_server.tools.status import ok, error
from cti_mcp_server.tools.cti_sources.base import CtiSourceBase
from cti_mcp_server.tools.cache import cached
from cti_mcp_server.tools.tool_wrapper import tool_logged

class AbuseIPDBSource(CtiSourceBase):
    name = "abuseipdb"

    def __init__(self):
        self.api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.enabled_flag = self.get_env_bool("ABUSEIPDB_ENABLED", False)
        self.base_url = os.getenv("ABUSEIPDB_BASE_URL", "https://api.abuseipdb.com/api/v2").rstrip("/")

        # optional tuning
        self.max_age_days = int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "30") or "30")
        self.verbose_default = self.get_env_bool("ABUSEIPDB_VERBOSE", False)

    def is_enabled(self) -> tuple[bool, str | None]:
        if not self.api_key:
            return False, "ABUSEIPDB_API_KEY not configured"
        if not self.enabled_flag:
            return False, "ABUSEIPDB_ENABLED is false"
        return True, None

    @cached(ttl=600, maxsize=1024, key_fn=lambda self, ioc, ioc_type, max_age_days=None, verbose=None: (self.name, ioc, ioc_type, max_age_days, verbose))
    async def lookup(
        self,
        ioc: str,
        ioc_type: str,
        max_age_days: int | None = None,
        verbose: bool | None = None,
    ) -> dict:
        if ioc_type != "ip":
            return error(self.name, "AbuseIPDB only supports IP check endpoint", {"ioc": ioc, "ioc_type": ioc_type})

        url = f"{self.base_url}/check"
        headers = {
            "Key": self.api_key,
            "Accept": "application/json",
        }

        params: dict[str, Any] = {
            "ipAddress": ioc,
            "maxAgeInDays": int(max_age_days if max_age_days is not None else self.max_age_days),
        }
        v = self.verbose_default if verbose is None else bool(verbose)
        if v:
            # AbuseIPDB: verbose 会返回 reports 等更多字段（更大 payload）
            params["verbose"] = "true"

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.get(url, headers=headers, params=params)
        except Exception as e:
            return error(
                self.name,
                f"http request failed: {e.__class__.__name__}",
                {"message": str(e), "url": url, "params": params},
            )

        if r.status_code >= 400:
            return error(
                self.name,
                f"AbuseIPDB HTTP {r.status_code}",
                {"url": url, "params": params, "body": r.text[:1500]},
            )

        try:
            raw = r.json()
        except Exception as e:
            return error(self.name, "AbuseIPDB response is not valid JSON", {"url": url, "params": params, "message": str(e)})

        return ok(
            self.name,
            "AbuseIPDB full report (raw JSON)",
            {"ioc": ioc, "ioc_type": ioc_type, "url": url, "params": params, "raw": raw},
        )

    def register(self, mcp) -> None:
        enabled, _reason = self.is_enabled()
        if not enabled:
            return

        @mcp.tool()
        @tool_logged("abuseipdb_ip_report")
        async def abuseipdb_ip_report(ip: str, max_age_days: int | None = None, verbose: bool | None = None) -> dict:
            """
            AbuseIPDB v2 check endpoint (full JSON).
            Given an IP address, retrieves reputation and (optionally) recent reports.
            Cost/quota may apply. Use only when necessary.
            """
            try:
                self.validate_ip(ip)
            except ValueError:
                return error(self.name, "invalid ip address", {"ip": ip})

            return await self.lookup(ip, "ip", max_age_days=max_age_days, verbose=verbose)
