import logging
import os
import sys

def setup_logging():
    level = os.getenv("CTI_MCP_LOG_LEVEL", "INFO").upper()

    # 避免重复 add handler
    root = logging.getLogger()
    if root.handlers:
        root.setLevel(level)
        return

    handler = logging.StreamHandler(sys.stdout)
    fmt = logging.Formatter(
        fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(fmt)

    root.addHandler(handler)
    root.setLevel(level)

    # 可选：压低第三方库日志噪音
    logging.getLogger("httpx").setLevel(os.getenv("CTI_LOG_HTTPX", "WARNING").upper())
    logging.getLogger("uvicorn").setLevel(level)
    logging.getLogger("uvicorn.error").setLevel(level)
    logging.getLogger("uvicorn.access").setLevel(os.getenv("CTI_LOG_ACCESS", "WARNING").upper())
