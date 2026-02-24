import base64
import json
import os
import uuid
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, UploadFile, File, Form, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field


APP_NAME = "Syntecxhub Secure File Transfer Server"

STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", "storage")).resolve()
API_KEY = os.environ.get("API_KEY")  # optional: set to require X-API-Key


def require_api_key(x_api_key: Optional[str]):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized")


def b64d(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 field")


def validate_file_id(file_id: str) -> str:
    try:
        return str(uuid.UUID(file_id))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid file_id (must be UUID)")


def file_dir(file_id: str) -> Path:
    return (STORAGE_DIR / file_id).resolve()


def meta_path(file_id: str) -> Path:
    return file_dir(file_id) / "meta.json"


def chunk_path(file_id: str, index: int) -> Path:
    return file_dir(file_id) / f"chunk_{index:06d}.bin"


class UploadInitRequest(BaseModel):
    filename: str = Field(..., max_length=255)
    salt_b64: str
    nonce_b64: str
    aad_b64: str

    chunk_size: int = Field(..., ge=1024, le=4 * 1024 * 1024)
    chunk_count: int = Field(..., ge=1, le=200000)

    # Integrity info (client-computed)
    chunk_hmacs_b64: list[str]
    manifest_hmac_b64: str


class UploadInitResponse(BaseModel):
    file_id: str


app = FastAPI(title=APP_NAME)


@app.get("/health")
def health():
    return {"status": "ok", "storage_dir": str(STORAGE_DIR)}


@app.post("/upload/init", response_model=UploadInitResponse)
def upload_init(req: UploadInitRequest, x_api_key: Optional[str] = Header(default=None)):
    require_api_key(x_api_key)

    # Basic validation
    _ = b64d(req.salt_b64)
    _ = b64d(req.nonce_b64)
    _ = b64d(req.aad_b64)
    _ = b64d(req.manifest_hmac_b64)

    if len(req.chunk_hmacs_b64) != req.chunk_count:
        raise HTTPException(status_code=400, detail="chunk_hmacs_b64 length must equal chunk_count")

    # Validate each hmac b64 decodes
    for h in req.chunk_hmacs_b64:
        _ = b64d(h)

    file_id = str(uuid.uuid4())
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    d = file_dir(file_id)
    d.mkdir(parents=True, exist_ok=False)

    meta = req.model_dump()
    meta["file_id"] = file_id
    meta["complete"] = False

    meta_path(file_id).write_text(json.dumps(meta, indent=2), encoding="utf-8")

    return UploadInitResponse(file_id=file_id)


@app.post("/upload/chunk")
async def upload_chunk(
    file_id: str = Form(...),
    index: int = Form(...),
    chunk: UploadFile = File(...),
    x_api_key: Optional[str] = Header(default=None),
):
    require_api_key(x_api_key)
    file_id = validate_file_id(file_id)

    mp = meta_path(file_id)
    if not mp.exists():
        raise HTTPException(status_code=404, detail="Unknown file_id")

    meta = json.loads(mp.read_text(encoding="utf-8"))
    if meta.get("complete"):
        raise HTTPException(status_code=409, detail="Upload already completed")

    if index < 0 or index >= int(meta["chunk_count"]):
        raise HTTPException(status_code=400, detail="index out of range")

    data = await chunk.read()
    if len(data) == 0:
        raise HTTPException(status_code=400, detail="Empty chunk")

    # Store encrypted bytes directly (encrypted-at-rest)
    cp = chunk_path(file_id, index)
    cp.write_bytes(data)

    return {"ok": True, "file_id": file_id, "index": index, "stored_bytes": len(data)}


@app.post("/upload/finish")
def upload_finish(file_id: str, x_api_key: Optional[str] = Header(default=None)):
    require_api_key(x_api_key)
    file_id = validate_file_id(file_id)

    mp = meta_path(file_id)
    if not mp.exists():
        raise HTTPException(status_code=404, detail="Unknown file_id")

    meta = json.loads(mp.read_text(encoding="utf-8"))

    # Ensure all chunks exist
    missing = []
    for i in range(int(meta["chunk_count"])):
        if not chunk_path(file_id, i).exists():
            missing.append(i)
            if len(missing) > 10:
                break

    if missing:
        raise HTTPException(status_code=400, detail=f"Missing chunks (first up to 10): {missing}")

    meta["complete"] = True
    mp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return {"ok": True, "file_id": file_id, "complete": True}


@app.get("/files/{file_id}/meta")
def get_meta(file_id: str, x_api_key: Optional[str] = Header(default=None)):
    require_api_key(x_api_key)
    file_id = validate_file_id(file_id)

    mp = meta_path(file_id)
    if not mp.exists():
        raise HTTPException(status_code=404, detail="Unknown file_id")

    meta = json.loads(mp.read_text(encoding="utf-8"))
    return meta


@app.get("/files/{file_id}/chunk/{index}")
def get_chunk(file_id: str, index: int, x_api_key: Optional[str] = Header(default=None)):
    require_api_key(x_api_key)
    file_id = validate_file_id(file_id)

    cp = chunk_path(file_id, index)
    if not cp.exists():
        raise HTTPException(status_code=404, detail="Chunk not found")

    data = cp.read_bytes()
    return Response(content=data, media_type="application/octet-stream")