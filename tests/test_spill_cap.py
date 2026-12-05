"""Tests for the per-request spill byte cap (single capped staging file).

Covers, on top of the existing suite in ``test_reassembly.py``:

* metric/result equivalence between uncapped and capped spill runs;
* staging-file length never exceeding the cap (including the 12-byte headers);
* freed-slot reuse for later fragments (file does not grow, no compaction);
* fragmented free space -> compaction, with exact relocated-byte accounting;
* genuine exhaustion -> ``SpillQuotaExceeded`` with full staging cleanup;
* HTTP surface: form/query/header parameter, 422 validation, 507 failure,
  original PCAP retention, response schema fields.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app.main import app  # noqa: E402
from app.pcap import process_pcap_file  # noqa: E402
from app.reassembly import ReassemblyEngine, SpillQuotaExceeded  # noqa: E402

SAMPLES = REPO_ROOT / "samples"
EXPECTED = json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8"))


def feed(engine: ReassemblyEngine, gid: int, fragments: list[tuple[int, int, bool]]) -> None:
    """Feed ``(start_offset, size, more_fragments)`` events for one group."""
    key = (f"10.0.0.{gid}", f"10.0.9.{gid}", 1000 + gid)
    for start, size, more in fragments:
        engine.process_fragment(key, start, bytes([gid % 256]) * size, more)


# --------------------------------------------------------------------------- #
# Engine-level equivalence and cap enforcement on real sample PCAPs
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("mem_cap", [None, 512, 0])
def test_capped_spill_matches_uncapped_results_and_metrics(tmp_path, mem_cap):
    plain = process_pcap_file(SAMPLES / "complete.pcap", mem_cap, tmp_path / "plain")
    capped = process_pcap_file(
        SAMPLES / "complete.pcap", mem_cap, tmp_path / "capped", max_spill_bytes=100_000
    )

    # Reassembly outcomes are identical.
    assert capped["completed"] == plain["completed"]
    assert capped["missing"] == plain["missing"]
    assert capped["reassembled_count"] == plain["reassembled_count"]
    # The pre-existing metrics are unchanged at the same memory cap.
    for metric in (
        "pending_memory_peak_bytes",
        "pending_memory_settled_peak_bytes",
        "fragment_extra_disk_written_bytes",
        "pcap_packets_read",
    ):
        assert capped["metrics"][metric] == plain["metrics"][metric]

    # The two new metrics are present and the cap is honoured. With no memory
    # cap nothing is spilled, so staging stays unused (peak 0).
    assert capped["metrics"]["staging_file_peak_bytes"] <= 100_000
    if mem_cap is None:
        assert capped["metrics"]["staging_file_peak_bytes"] == 0
    else:
        assert capped["metrics"]["staging_file_peak_bytes"] > 0
    assert capped["metrics"]["staging_relocated_bytes"] == 0
    assert capped["accounting"]["max_spill_bytes"] == 100_000
    # Staging files are transient and removed when the request finishes.
    assert not list((tmp_path / "capped").glob("*"))


def test_capped_missing_pcap_still_reports_same_missing_key(tmp_path):
    plain = process_pcap_file(SAMPLES / "missing.pcap", 512, tmp_path / "plain")
    capped = process_pcap_file(
        SAMPLES / "missing.pcap", 512, tmp_path / "capped", max_spill_bytes=10_000
    )
    assert capped["missing"] == plain["missing"] == EXPECTED["missing.pcap"]["missing"]
    assert capped["completed"][0]["udp_payload_hex"] == plain["completed"][0]["udp_payload_hex"]
    assert capped["metrics"]["staging_file_peak_bytes"] <= 10_000


def test_uncapped_run_reports_zero_staging_metrics(tmp_path):
    report = process_pcap_file(SAMPLES / "complete.pcap", 512, tmp_path / "spill")
    assert report["metrics"]["staging_file_peak_bytes"] == 0
    assert report["metrics"]["staging_relocated_bytes"] == 0
    assert report["accounting"]["staging_file_used"] is False


# --------------------------------------------------------------------------- #
# Slot reuse, compaction and quota at the engine level
# --------------------------------------------------------------------------- #
def test_freed_slot_is_reused_without_growing_file(tmp_path):
    engine = ReassemblyEngine(tmp_path, max_pending_bytes=0, max_spill_bytes=2000)
    # G1 completes: two records (412 bytes each) -> hole [0, 824).
    feed(engine, 1, [(0, 400, True), (400, 400, False)])
    assert engine.staging.peak_length == 824
    # G2 stays incomplete: its 312-byte record reuses the head of the hole.
    feed(engine, 2, [(0, 300, True)])

    report = engine.build_report()
    assert report["metrics"]["staging_file_peak_bytes"] == 824  # no file growth
    assert report["metrics"]["staging_relocated_bytes"] == 0
    assert engine.staging.free_slots == [[312, 512]]
    assert report["missing_count"] == 1
    engine.cleanup_spill()
    assert not list(Path(tmp_path).glob("*"))


def test_fragmented_free_space_triggers_compaction_and_relocation_accounting(tmp_path):
    # Deterministic layout (record size = payload + 12-byte header):
    #   G1 completes; G2 (300) and G4 (150) stay live; G3 and G5 complete.
    engine = ReassemblyEngine(tmp_path, max_pending_bytes=0, max_spill_bytes=2000)
    feed(engine, 1, [(0, 100, True), (100, 100, False)])
    feed(engine, 2, [(0, 300, True)])
    feed(engine, 3, [(0, 200, True), (200, 200, False)])
    feed(engine, 4, [(0, 150, True)])
    feed(engine, 5, [(0, 80, True), (80, 80, False)])
    # Two separated free holes: 62 and 212 bytes.
    assert engine.staging.free_slots == [[162, 62], [536, 212]]
    peak_before = engine.staging.peak_length
    assert peak_before == 748

    # Tighten the cap so the tail cannot extend; G2's next record is 260
    # bytes, fits neither hole but fits in aggregate -> compaction required.
    engine.staging.cap = 800
    need = 12 + 248
    assert all(size < need for _, size in engine.staging.free_slots)
    assert engine.staging.length + need > 800
    assert engine.staging.live_bytes() + need <= 800

    feed(engine, 2, [(300, 248, False)])
    report = engine.build_report()

    # Live records G2 (300 payload) and G4 (150 payload) were rewritten once.
    assert report["metrics"]["staging_relocated_bytes"] == 450
    assert report["metrics"]["staging_file_peak_bytes"] == peak_before  # peak never exceeds cap
    assert engine.staging.length == 734  # 474 live rewritten + 260 new record
    # G2 then completes: both its records become reusable free slots, while G4
    # (still missing) keeps its live record between them.
    assert report["reassembled_count"] == 4
    assert report["missing_count"] == 1
    g2 = next(m for m in report["completed"] if m["ip_id"] == 1002)
    # First 8 synthetic bytes parse to UDP length 0x0202=514, so the engine
    # trims the payload to 514-8=506 bytes (documented UDP-length handling).
    assert g2["udp_length"] == 514 and g2["udp_payload_bytes"] == 506
    assert bytes.fromhex(g2["udp_payload_hex"]) == bytes([2]) * 506
    engine.cleanup_spill()


def test_file_length_never_exceeds_cap_across_reuse_cycle(tmp_path):
    cap = 1500
    engine = ReassemblyEngine(tmp_path, max_pending_bytes=0, max_spill_bytes=cap)
    # Three sequential complete groups repeatedly fill and release the file.
    for gid in range(1, 4):
        feed(engine, gid, [(0, 300, True), (300, 300, True), (600, 300, False)])
        assert engine.staging.length <= cap
        assert engine.staging.peak_length <= cap
    report = engine.build_report()
    assert report["reassembled_count"] == 3
    assert report["metrics"]["staging_file_peak_bytes"] <= cap
    engine.cleanup_spill()


def test_quota_exceeded_raises_and_cleans_staging(tmp_path):
    engine = ReassemblyEngine(tmp_path, max_pending_bytes=0, max_spill_bytes=500)
    with pytest.raises(SpillQuotaExceeded):
        # Record would be 612 bytes > 500-byte cap regardless of free space.
        feed(engine, 9, [(0, 600, False)])
    engine.cleanup_spill()
    assert not list(Path(tmp_path).glob("*"))


def test_quota_exceeded_after_partial_progress_keeps_pcap_outside_engine(tmp_path):
    # The engine aborts the whole analysis; callers retain the original PCAP
    # themselves (verified at HTTP level below). Here we assert partial
    # staging state is removed by cleanup and the exception propagates once.
    engine = ReassemblyEngine(tmp_path, max_pending_bytes=0, max_spill_bytes=800)
    # G1 stays incomplete, so its 424 bytes remain live (not reusable).
    feed(engine, 1, [(0, 200, True), (200, 200, True)])
    staging_file = tmp_path / "staging.bin"
    assert staging_file.exists()
    with pytest.raises(SpillQuotaExceeded):
        # 712-byte record on top of 424 live bytes exceeds the 800-byte cap.
        feed(engine, 2, [(0, 700, True)])
    engine.cleanup_spill()
    assert not staging_file.exists()


def test_invalid_spill_cap_rejected():
    with pytest.raises(ValueError):
        ReassemblyEngine(Path("/tmp/unused-spill-dir"), max_spill_bytes=-1)


# --------------------------------------------------------------------------- #
# HTTP API surface
# --------------------------------------------------------------------------- #
@pytest.fixture()
def client(tmp_path, monkeypatch):
    import app.main as main_module

    monkeypatch.setattr(main_module, "PCAP_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(main_module, "SPILL_ROOT", tmp_path / "spill")
    with TestClient(app) as test_client:
        yield test_client


def test_http_spill_cap_form_field_and_schema(client):
    pcap_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"max_pending_bytes": "0", "max_spill_bytes": "10000"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["max_spill_bytes"] == 10000
    assert body["metrics"]["staging_file_peak_bytes"] <= 10000
    assert body["metrics"]["staging_relocated_bytes"] == 0
    # Results still match ground truth.
    expected = {e["ip_id"]: e["payload_hex"] for e in EXPECTED["complete.pcap"]["completed"]}
    assert {m["ip_id"]: m["udp_payload_hex"] for m in body["completed"]} == expected


def test_http_spill_cap_query_and_header(client):
    pcap_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble?max_pending_bytes=0&max_spill_bytes=10000",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200
    assert resp.json()["max_spill_bytes"] == 10000

    resp = client.post(
        "/api/v1/pcap/reassemble?max_pending_bytes=0",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        headers={"X-Max-Spill-Bytes": "10000"},
    )
    assert resp.status_code == 200
    assert resp.json()["max_spill_bytes"] == 10000


def test_http_invalid_spill_cap_422(client):
    pcap_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"max_spill_bytes": "-3"},
    )
    assert resp.status_code == 422


def test_http_quota_exceeded_507_keeps_pcap_and_cleans_spill(client, tmp_path):
    pcap_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"max_pending_bytes": "0", "max_spill_bytes": "256"},
    )
    assert resp.status_code == 507, resp.text
    assert "spill" in resp.json()["detail"].lower()
    # Original PCAP retained; per-request staging directory removed.
    stored = list((tmp_path / "pcaps").glob("*_complete.pcap"))
    assert len(stored) == 1 and stored[0].read_bytes() == pcap_bytes
    assert not list((tmp_path / "spill").glob("*"))
