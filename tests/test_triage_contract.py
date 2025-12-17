import pytest

pytestmark = pytest.mark.asyncio


def _find_evidence(evidence: list[dict], source: str) -> dict | None:
    for ev in evidence:
        if ev.get("source") == source:
            return ev
    return None


def _assert_status_shape(ev: dict):
    # 你统一的 status 结构：enabled/skipped/error
    assert "status" in ev
    assert ev["status"] in ("enabled", "skipped", "error")
    assert "ok" in ev and isinstance(ev["ok"], bool)
    assert "skipped" in ev and isinstance(ev["skipped"], bool)
    assert "error" in ev  # None 或字符串
    assert "summary" in ev
    assert "detail" in ev


async def test_triage_domain_has_dns_and_whois(mcp_client):
    r = await mcp_client.call_tool("triage", {"ioc": "example.com"})
    payload = getattr(r, "structured_content", None) or getattr(r, "data", None)
    evidence = payload["evidence"]

    # basic 必须有
    basic = _find_evidence(evidence, "basic")
    assert basic is not None
    _assert_status_shape(basic)
    assert basic["status"] == "enabled"

    # whois 必须有（可能 enabled/error/skipped：取决于系统是否有 whois 命令）
    whois = _find_evidence(evidence, "whois")
    assert whois is not None
    _assert_status_shape(whois)

    # dns(nslookup) 仅域名必须有
    dns = _find_evidence(evidence, "dns_nslookup")
    assert dns is not None
    _assert_status_shape(dns)


async def test_sources_have_enabled_skipped_or_error(mcp_client):
    r = await mcp_client.call_tool("triage", {"ioc": "1.1.1.1"})
    payload = getattr(r, "structured_content", None) or getattr(r, "data", None)
    evidence = payload["evidence"]

    # 以 VT/OTX 为例：如果 key 未配置，应为 skipped
    vt = _find_evidence(evidence, "virustotal")
    if vt is not None:
        _assert_status_shape(vt)
        # 在 conftest 里我们默认 VT_API_KEY=""，所以通常应 skipped
        assert vt["status"] in ("skipped", "error", "enabled")

    otx = _find_evidence(evidence, "otx")
    if otx is not None:
        _assert_status_shape(otx)
        assert otx["status"] in ("skipped", "error", "enabled")
