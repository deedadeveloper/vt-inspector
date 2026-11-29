from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from vt_inspector.database import IOCStore
from vt_inspector.iocs import normalize_ioc
from vt_inspector.virustotal import (
    VirusTotalClient,
    VirusTotalError
)

app = FastAPI(
    title="VT Inspector API",
    version="0.1.0",
    description="IOC-driven security intelligence API"
)

store = IOCStore()


class IOCInput(BaseModel):
    value: str
    type: str = "auto"
    source: str = "api"
    severity: str = "unknown"


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "VT Inspector",
        "ioc_count": store.count()
    }


@app.get("/iocs")
def list_iocs(limit: int = 500):
    if not 1 <= limit <= 5000:
        raise HTTPException(400, "Limit must be 1-5000")
    return store.list(limit)


@app.post("/iocs")
def add_ioc(item: IOCInput):
    try:
        inserted = store.add(
            item.value,
            item.type,
            item.source,
            item.severity
        )
        return {"inserted": inserted, "ioc_count": store.count()}
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/iocs/match/{kind}/{indicator:path}")
def match_ioc(kind: str, indicator: str):
    try:
        normalized_kind, value = normalize_ioc(
            indicator, kind
        )
        result = store.find(normalized_kind, value)
        return {"matched": result is not None, "ioc": result}
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/virustotal/{kind}")
async def virustotal_lookup(kind: str, indicator: str):
    # This endpoint explicitly performs an external lookup.
    try:
        client = VirusTotalClient()
        result = await client.lookup(kind, indicator)
        return result
    except (VirusTotalError, ValueError) as exc:
        raise HTTPException(502, str(exc))
