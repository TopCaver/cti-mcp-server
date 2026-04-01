import os
from secrets import compare_digest

from fastmcp.server.auth import AccessToken, AuthProvider


def parse_auth_tokens(raw_tokens: str | None) -> list[str]:
    """Parse comma-separated tokens from env/CLI into a cleaned list."""
    if not raw_tokens:
        return []
    tokens = [token.strip() for token in raw_tokens.split(",") if token.strip()]
    return list(dict.fromkeys(tokens))


class StaticBearerTokenAuthProvider(AuthProvider):
    """Simple static bearer token validation for protecting public MCP endpoints."""

    def __init__(self, tokens: list[str]):
        super().__init__()
        if not tokens:
            raise ValueError("At least one token is required when auth is enabled.")
        self._tokens = tokens

    async def verify_token(self, token: str) -> AccessToken | None:
        for allowed in self._tokens:
            if compare_digest(token, allowed):
                return AccessToken(
                    token=token,
                    client_id="cti-mcp-client",
                    scopes=["mcp:tools"],
                )
        return None


def build_auth_provider(auth_token: str | None = None) -> AuthProvider | None:
    """Build auth provider from explicit token or CTI_MCP_AUTH_TOKEN env var."""
    raw = auth_token if auth_token is not None else os.getenv("CTI_MCP_AUTH_TOKEN", "")
    tokens = parse_auth_tokens(raw)
    if not tokens:
        return None
    return StaticBearerTokenAuthProvider(tokens)
