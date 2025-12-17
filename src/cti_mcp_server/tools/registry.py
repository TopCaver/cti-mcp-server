from cti_mcp_server.tools import triage
from cti_mcp_server.tools.cti_sources.virustotal import VirusTotalSource
from cti_mcp_server.tools.cti_sources.otx import OTXSource
from cti_mcp_server.tools.cti_sources.abuseipdb import AbuseIPDBSource 
from cti_mcp_server.tools.cti_sources.kaspersky import KasperskySource

def register_all(mcp):
    triage.register(mcp)
    VirusTotalSource().register(mcp)
    OTXSource().register(mcp)
    AbuseIPDBSource().register(mcp)
    KasperskySource().register(mcp)