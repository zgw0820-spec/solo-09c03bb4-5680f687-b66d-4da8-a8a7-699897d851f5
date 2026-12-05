"""Runtime configuration from environment variables."""

from __future__ import annotations

import os
from pathlib import Path


def _optional_int(name: str, default: int | None = None) -> int | None:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(f"environment variable {name} must be an integer, got {raw!r}") from exc
    if value < 0:
        raise RuntimeError(f"environment variable {name} must be non-negative, got {value}")
    return value


#: Root for the original uploaded captures and per-request spill directories.
DATA_DIR = Path(os.environ.get("DATA_DIR", "data")).expanduser()
PCAP_DIR = DATA_DIR / "pcaps"
SPILL_ROOT = DATA_DIR / "spill"

#: Default per-request pending-memory cap when the caller does not supply one.
#: None means unlimited (all fragments stay in RAM).
DEFAULT_MAX_PENDING_BYTES = _optional_int("DEFAULT_MAX_PENDING_BYTES")

#: Default per-request staging-file byte cap when the caller does not supply
#: ``max_spill_bytes``.  None keeps the legacy behaviour of one spill file per
#: fragment group with no length cap.
DEFAULT_MAX_SPILL_BYTES = _optional_int("DEFAULT_MAX_SPILL_BYTES")

#: Maximum accepted upload size in bytes (default 100 MiB).
MAX_UPLOAD_BYTES = _optional_int("MAX_UPLOAD_BYTES", 100 * 1024 * 1024) or 100 * 1024 * 1024
