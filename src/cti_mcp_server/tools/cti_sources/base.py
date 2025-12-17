from __future__ import annotations
from typing import Any, Optional, Tuple
import os
import ipaddress


class CtiSourceBase:
    """
    Base class for CTI source plugins.

    Contract:
      - is_enabled() decides whether this tool should be exposed to MCP list_tools()
      - lookup() performs the actual query and returns a standard evidence dict
      - register(mcp) registers a MCP tool only when enabled
    """
    name: str = "unknown"
    
    def validate_ip(self, ip: str) -> None:
        """
        Raise ValueError if not a valid IP.
        """
        ipaddress.ip_address(ip)


    def ioc_type(self, ioc: str) -> str:
        try:
            ipaddress.ip_address(ioc)
            return "ip"
        except ValueError:
            return "domain"
    
    def get_env_bool(self, name: str, default: bool = False) -> bool:
        v = os.getenv(name)
        if v is None:
            return default
        return v.strip().lower() in ("1", "true", "yes", "y", "on")

    def is_enabled(self) -> Tuple[bool, Optional[str]]:
        # default: not enabled until subclass provides config
        return False, "not configured"

    async def lookup(self, ioc: str, ioc_type: str) -> dict:
        raise NotImplementedError

    def register(self, mcp) -> None:
        raise NotImplementedError
