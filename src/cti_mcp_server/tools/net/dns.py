import asyncio
import shutil
from cti_mcp_server.tools.status import ok, skipped, error

async def _run_cmd(cmd: list[str], timeout: float) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 124, "", "timeout"
    return proc.returncode or 0, out.decode(errors="ignore"), err.decode(errors="ignore")

async def nslookup(domain: str, timeout: float = 5.0) -> dict:
    if shutil.which("nslookup") is None:
        return skipped("dns_nslookup", "nslookup command not found on system", {"domain": domain})

    rc, out, err_txt = await _run_cmd(["nslookup", domain], timeout=timeout)
    if rc != 0 and not out.strip():
        return error("dns_nslookup", f"nslookup failed (rc={rc})", {"stderr": err_txt[:400]})
    return ok("dns_nslookup", "nslookup raw output", {"rc": rc, "stdout": out.strip(), "stderr": err_txt.strip()})
