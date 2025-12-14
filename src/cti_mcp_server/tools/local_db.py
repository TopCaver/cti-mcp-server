import json
from pathlib import Path
from typing import Any

DATA_PATH = Path(__file__).resolve().parents[3] / "data" / "seed_ioc.json"

def load_seed() -> dict[str, Any]:
    if not DATA_PATH.exists():
        return {"ioc": {}, "events": {}}
    return json.loads(DATA_PATH.read_text(encoding="utf-8"))

def get_ioc_record(ioc: str) -> dict[str, Any] | None:
    db = load_seed()
    return db.get("ioc", {}).get(ioc)

def get_ioc_events(ioc: str) -> list[dict[str, Any]]:
    db = load_seed()
    return db.get("events", {}).get(ioc, [])
