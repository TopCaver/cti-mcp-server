import json
import logging
import time
from functools import wraps

logger = logging.getLogger("cti.tools")

def tool_logged(name: str):
    """
    Wrap a MCP tool function:
      - log start/end with duration
      - log exceptions with stacktrace
      - log tool-returned error dict (status=error or ok=False)
    """
    def deco(fn):
        @wraps(fn)
        async def wrapper(*args, **kwargs):
            t0 = time.time()
            # 参数尽量可读，但别把 key 打出来（这里默认 kwargs 里不含 key）
            try:
                logger.info("tool_call start name=%s args=%s kwargs=%s", name, args, kwargs)
                result = await fn(*args, **kwargs)

                # 规范化：如果你的 status.py 返回形如 {status:"error"...}
                if isinstance(result, dict):
                    status = result.get("status")
                    okv = result.get("ok")
                    if status == "error" or okv is False:
                        # tool 内部失败也打 warning，方便排查
                        logger.warning("tool_call fail name=%s result=%s", name, _safe_json(result))
                    else:
                        logger.info("tool_call ok name=%s cost_ms=%d", name, int((time.time()-t0)*1000))
                else:
                    logger.info("tool_call ok name=%s cost_ms=%d", name, int((time.time()-t0)*1000))

                return result
            except Exception:
                logger.exception("tool_call exception name=%s cost_ms=%d", name, int((time.time()-t0)*1000))
                raise
        return wrapper
    return deco

def _safe_json(obj) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False)[:2000]
    except Exception:
        return repr(obj)[:2000]
