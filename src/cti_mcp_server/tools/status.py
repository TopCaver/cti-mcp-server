from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Optional


def ok(source: str, summary: str, detail: Any = None) -> dict:
    return {
        "source": source,
        "status": "enabled",
        "ok": True,
        "skipped": False,
        "error": None,
        "summary": summary,
        "detail": detail,
    }


def skipped(source: str, reason: str, detail: Any = None) -> dict:
    return {
        "source": source,
        "status": "skipped",
        "ok": False,
        "skipped": True,
        "error": None,
        "summary": reason,
        "detail": detail,
    }


def error(source: str, message: str, detail: Any = None) -> dict:
    return {
        "source": source,
        "status": "error",
        "ok": False,
        "skipped": False,
        "error": message,
        "summary": message,
        "detail": detail,
    }
