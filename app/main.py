"""FastAPI application: receive an Ethernet PCAP, store it, reassemble UDP."""

from __future__ import annotations

import logging
import shutil
import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field

from . import __version__
from .config import (
    DEFAULT_MAX_PENDING_BYTES,
    DEFAULT_MAX_SPILL_BYTES,
    MAX_UPLOAD_BYTES,
    PCAP_DIR,
    SPILL_ROOT,
)
from .pcap import PcapFormatError, process_pcap_file
from .reassembly import SpillQuotaExceeded

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("pcap-reassembly")

app = FastAPI(
    title="PCAP UDP Fragment Reassembly",
    version=__version__,
    description=(
        "Receive an Ethernet PCAP, persist the original file, read it packet by "
        "packet with dpkt, and reassemble fragmented IPv4 UDP datagrams. "
        "Groups are keyed by (source IP, destination IP, IP ID)."
    ),
)


# --------------------------------------------------------------------------- #
# Response schemas
# --------------------------------------------------------------------------- #
class MissingFragment(BaseModel):
    """A group that could not be fully reassembled: only the key is reported."""

    src: str
    dst: str
    ip_id: int


class ReassembledMessage(BaseModel):
    src: str
    dst: str
    ip_id: int
    udp_src_port: int
    udp_dst_port: int
    udp_length: int
    udp_payload_bytes: int
    #: Exactly one hex-encoded, replayable UDP payload per complete message.
    udp_payload_hex: str


class ReassemblyMetrics(BaseModel):
    pending_memory_peak_bytes: int = Field(
        description="Peak bytes of unique pending fragment payload resident in RAM after a packet read"
    )
    pending_memory_settled_peak_bytes: int = Field(
        description="Peak resident pending bytes after cap-driven spill/finalisation settles each packet"
    )
    fragment_extra_disk_written_bytes: int = Field(
        description="Extra fragment bytes written to spill disk because of the memory cap"
    )
    pcap_packets_read: int = Field(
        description="Number of packet records read back from the original PCAP by dpkt"
    )
    staging_file_peak_bytes: int = Field(
        description=(
            "High-water mark of the shared staging file length in bytes; "
            "0 when no per-request spill byte cap is set (legacy per-group files)"
        )
    )
    staging_relocated_bytes: int = Field(
        description=(
            "Fragment payload bytes rewritten while compacting fragmented free "
            "space inside the capped staging file (payload only, headers excluded)"
        )
    )


class ReassembleResponse(BaseModel):
    request_id: str
    status: str
    original_pcap: str
    uploaded_bytes: int
    max_pending_bytes: Optional[int]
    max_spill_bytes: Optional[int]
    packets_read: int
    fragment_packets_seen: int
    duplicate_fragments: int
    reassembled_count: int
    missing_count: int
    completed: List[ReassembledMessage]
    missing: List[MissingFragment]
    metrics: ReassemblyMetrics
    accounting: dict


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/healthz", tags=["ops"])
def healthz() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/", tags=["ops"])
def root() -> dict:
    return {
        "service": "pcap-udp-fragment-reassembly",
        "version": __version__,
        "endpoint": "POST /api/v1/pcap/reassemble (multipart form field: file)",
        "memory_limit_field": "max_pending_bytes (form field, query parameter, or X-Max-Pending-Bytes header)",
        "spill_cap_field": "max_spill_bytes (form field, query parameter, or X-Max-Spill-Bytes header)",
        "docs": "/docs",
    }


def _resolve_int_param(
    request: Request,
    form_value: Optional[int],
    param: str,
    header: str,
    default: Optional[int],
) -> Optional[int]:
    """Resolve a non-negative integer cap from form > query > header > default."""
    if form_value is not None:
        return form_value
    raw = request.query_params.get(param)
    if raw is None:
        raw = request.headers.get(header)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"{param} must be an integer, got {raw!r}",
        ) from exc
    if value < 0:
        raise HTTPException(status_code=422, detail=f"{param} must be >= 0")
    return value


@app.post(
    "/api/v1/pcap/reassemble",
    response_model=ReassembleResponse,
    summary="Upload an Ethernet PCAP and reassemble fragmented IPv4 UDP payloads",
    tags=["reassembly"],
)
def reassemble_pcap(
    request: Request,
    file: UploadFile = File(..., description="Ethernet PCAP file (libpcap classic format)"),
    max_pending_bytes: Optional[int] = Form(
        default=None,
        ge=0,
        description="Max pending-reassembly payload bytes kept in memory; excess is spilled to disk",
    ),
    max_spill_bytes: Optional[int] = Form(
        default=None,
        ge=0,
        description=(
            "Per-request byte cap for fragment spill. When set, all groups share one "
            "staging file whose length never exceeds this value; freed slots are reused "
            "and the file is compacted when free space is fragmented."
        ),
    ),
) -> ReassembleResponse:
    limit = _resolve_int_param(
        request, max_pending_bytes, "max_pending_bytes",
        "x-max-pending-bytes", DEFAULT_MAX_PENDING_BYTES,
    )
    spill_cap = _resolve_int_param(
        request, max_spill_bytes, "max_spill_bytes",
        "x-max-spill-bytes", DEFAULT_MAX_SPILL_BYTES,
    )
    request_id = uuid.uuid4().hex[:12]

    # Path.name strips any directory components from the client filename.
    safe_name = (Path(file.filename or "upload.pcap").name or "upload.pcap").replace("\x00", "_")
    pcap_path = PCAP_DIR / f"{request_id}_{safe_name}"
    spill_dir = SPILL_ROOT / request_id

    PCAP_DIR.mkdir(parents=True, exist_ok=True)
    SPILL_ROOT.mkdir(parents=True, exist_ok=True)

    # 1) Persist the original capture first, then read it back with dpkt.
    uploaded_bytes = 0
    try:
        with pcap_path.open("wb") as output:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                uploaded_bytes += len(chunk)
                if uploaded_bytes > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"upload exceeds MAX_UPLOAD_BYTES={MAX_UPLOAD_BYTES}",
                    )
                output.write(chunk)
    except HTTPException:
        pcap_path.unlink(missing_ok=True)
        raise
    finally:
        file.file.close()

    if uploaded_bytes == 0:
        pcap_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="uploaded file is empty")

    logger.info(
        "request=%s saved original pcap=%s bytes=%d max_pending_bytes=%s max_spill_bytes=%s",
        request_id,
        pcap_path.name,
        uploaded_bytes,
        limit,
        spill_cap,
    )

    # 2) Packet-by-packet dpkt reassembly with spill-to-disk accounting.
    try:
        report = process_pcap_file(pcap_path, limit, spill_dir, max_spill_bytes=spill_cap)
    except SpillQuotaExceeded as exc:
        # The whole analysis fails; the finally block clears this request's
        # staging files, and the original PCAP remains stored on the volume.
        logger.warning("request=%s spill quota exceeded: %s", request_id, exc)
        raise HTTPException(
            status_code=507,
            detail=(
                f"fragment spill cap (max_spill_bytes={spill_cap}) exceeded: {exc}. "
                "the whole analysis was aborted; this request's staging files were "
                "cleaned up and the original PCAP was retained"
            ),
        ) from exc
    except PcapFormatError as exc:
        logger.warning("request=%s invalid pcap: %s", request_id, exc)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # defensive: never leak a stack trace to the caller
        logger.exception("request=%s reassembly failed", request_id)
        raise HTTPException(status_code=500, detail=f"reassembly failed: {exc}") from exc
    finally:
        # Spill records are transient; the original PCAP remains on disk.
        shutil.rmtree(spill_dir, ignore_errors=True)

    logger.info(
        "request=%s packets_read=%d completed=%d missing=%d peak_mem=%d spill=%d "
        "staging_peak=%s relocated=%s",
        request_id,
        report["packets_read"],
        report["reassembled_count"],
        report["missing_count"],
        report["metrics"]["pending_memory_peak_bytes"],
        report["metrics"]["fragment_extra_disk_written_bytes"],
        report["metrics"]["staging_file_peak_bytes"],
        report["metrics"]["staging_relocated_bytes"],
    )

    return ReassembleResponse(
        request_id=request_id,
        status="ok",
        original_pcap=str(pcap_path),
        uploaded_bytes=uploaded_bytes,
        max_pending_bytes=limit,
        max_spill_bytes=spill_cap,
        **report,
    )
