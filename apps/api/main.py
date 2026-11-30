import logging
import os
import secrets
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from vt_inspector.database import IOCStore
from vt_inspector.iocs import normalize_ioc
from vt_inspector.virustotal import VirusTotalClient, VirusTotalError

app = FastAPI(
    title="VT Inspector API",
    version="1.0.0",
    description="Local IOC management and security inspection API"
)

store = IOCStore()

logger = logging.getLogger(__name__)

# Optional bearer token for the local API. When VT_INSPECTOR_API_TOKEN is
# set, every route except /health requires
# `Authorization: Bearer <token>`. When it is unset, the API accepts
# unauthenticated requests, so only run it bound to 127.0.0.1.
API_TOKEN = os.environ.get("VT_INSPECTOR_API_TOKEN")
if not API_TOKEN:
    logger.warning(
        "VT_INSPECTOR_API_TOKEN is not set; the local API accepts "
        "unauthenticated requests. Bind it to 127.0.0.1 and set a token "
        "before sharing this machine."
    )


def require_api_token(request: Request) -> None:
    """Require a bearer token when VT_INSPECTOR_API_TOKEN is configured."""
    if not API_TOKEN:
        return
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer ") or not secrets.compare_digest(
        authorization[len("Bearer "):], API_TOKEN
    ):
        raise HTTPException(401, "Unauthorized")

cors_origins = [
    origin.strip()
    for origin in os.getenv(
        "VT_INSPECTOR_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


class IOCInput(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    type: str = "auto"
    source: str = Field(default="api", max_length=200)
    severity: Literal["critical", "high", "medium", "low", "informational", "unknown"] = "unknown"


class IOCImportInput(BaseModel):
    items: list[IOCInput] = Field(min_length=1, max_length=1000)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "VT Inspector",
        "version": "1.0.0",
        "ioc_count": store.count()
    }


@app.get("/stats", dependencies=[Depends(require_api_token)])
def stats():
    return {"ioc_count": store.count()}


@app.get("/iocs", dependencies=[Depends(require_api_token)])
def list_iocs(
    limit: int = 500,
    offset: int = 0,
    type: str | None = None,
    search: str | None = None
):
    if not 1 <= limit <= 5000:
        raise HTTPException(400, "Limit must be 1-5000")
    if offset < 0:
        raise HTTPException(400, "Offset cannot be negative")
    return store.list(limit=limit, offset=offset, kind=type, search=search)


@app.post("/iocs", status_code=201, dependencies=[Depends(require_api_token)])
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
        raise HTTPException(422, str(exc)) from exc


@app.post("/iocs/import", status_code=201, dependencies=[Depends(require_api_token)])
def import_iocs(payload: IOCImportInput):
    result = store.bulk_add([item.model_dump() for item in payload.items])
    return {**result, "ioc_count": store.count()}


@app.delete("/iocs/{ioc_id}", dependencies=[Depends(require_api_token)])
def delete_ioc(ioc_id: int):
    if ioc_id < 1:
        raise HTTPException(422, "IOC ID must be positive")
    deleted = store.delete(ioc_id)
    if not deleted:
        raise HTTPException(404, "IOC not found")
    return {"deleted": True, "ioc_count": store.count()}


@app.get("/iocs/lookup", dependencies=[Depends(require_api_token)])
def lookup_ioc(value: str, type: str = "auto"):
    try:
        normalized_kind, normalized_value = normalize_ioc(value, type)
        result = store.find(normalized_kind, normalized_value)
        return {"matched": result is not None, "ioc": result}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/iocs/match/{kind}/{indicator:path}", dependencies=[Depends(require_api_token)])
def match_ioc(kind: str, indicator: str):
    try:
        normalized_kind, value = normalize_ioc(indicator, kind)
        result = store.find(normalized_kind, value)
        return {"matched": result is not None, "ioc": result}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/intelligence/virustotal", dependencies=[Depends(require_api_token)])
async def virustotal_lookup(payload: dict):
    # This is deliberately explicit: indicators are sent to VirusTotal only
    # when a user requests enrichment.
    kind = str(payload.get("type", ""))
    indicator = str(payload.get("indicator", "")).strip()
    if not indicator:
        raise HTTPException(422, "Indicator is required")
    try:
        client = VirusTotalClient()
        result = await client.lookup(kind, indicator)
        return result
    except VirusTotalError as exc:
        message = str(exc)
        if "not configured" in message:
            raise HTTPException(503, message) from exc
        if "not found" in message:
            raise HTTPException(404, message) from exc
        if "rate limit" in message:
            raise HTTPException(429, message) from exc
        raise HTTPException(502, message) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/virustotal/{kind}", dependencies=[Depends(require_api_token)])
async def legacy_virustotal_lookup(kind: str, indicator: str):
    return await virustotal_lookup({"type": kind, "indicator": indicator})
