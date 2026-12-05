#!/usr/bin/env python3
"""One-command self-check for the PCAP UDP reassembly service.

Runs, without needing a running server or Docker:
  1. sample generation (if ``samples/`` is missing),
  2. engine-level checks against samples/expected.json for the complete,
     missing and low-memory scenarios (including exact metric values),
  3. HTTP checks through FastAPI's TestClient (multipart upload, form/query
     limits, error codes, original-file persistence),
  4. writes test-results/self-test-report.json and exits non-zero on failure.

Usage:
    python3 scripts/self_test.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

# Keep runtime data out of the repository during the self-check.
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="pcap-selftest-data-"))

from app.pcap import process_pcap_file  # noqa: E402

SAMPLES = REPO_ROOT / "samples"
RESULTS = REPO_ROOT / "test-results"

CHECKS: list[dict] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    CHECKS.append({"name": name, "passed": bool(condition), "detail": detail})
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not condition else ""))


def ensure_samples() -> dict:
    if not (SAMPLES / "complete.pcap").exists() or not (SAMPLES / "missing.pcap").exists():
        print("[info] generating samples ...")
        import subprocess

        subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "generate_samples.py")], check=True)
    return json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8"))


def engine_checks(expected: dict, work: Path) -> None:
    # --- complete, unlimited -------------------------------------------
    rep = process_pcap_file(SAMPLES / "complete.pcap", None, work / "spill-complete")
    exp = expected["complete.pcap"]
    check("complete: packets_read == manifest", rep["metrics"]["pcap_packets_read"] == exp["packets_written"] == 14,
          str(rep["metrics"]))
    check("complete: two messages restored", rep["reassembled_count"] == 2 and rep["missing"] == [])
    by_id = {c["ip_id"]: c for c in rep["completed"]}
    for e in exp["completed"]:
        got = by_id.get(e["ip_id"])
        check(f"complete: hex payload for ip_id={e['ip_id']}",
              got is not None and got["udp_payload_hex"] == e["payload_hex"])
    check("complete: unlimited -> no spill, peak=4208",
          rep["metrics"]["fragment_extra_disk_written_bytes"] == 0
          and rep["metrics"]["pending_memory_peak_bytes"] == 4208,
          json.dumps(rep["metrics"]))

    # --- complete, low memory form-equivalent cap 512 ------------------
    low = process_pcap_file(SAMPLES / "complete.pcap", 512, work / "spill-low")
    check("lowmem(512): spill > 0 and == 7216",
          low["metrics"]["fragment_extra_disk_written_bytes"] == 7216,
          json.dumps(low["metrics"]))
    check("lowmem(512): peak == 1136 (post-read checkpoint)",
          low["metrics"]["pending_memory_peak_bytes"] == 1136)
    check("lowmem(512): all complete payloads still restored",
          {c["ip_id"]: c["udp_payload_hex"] for c in low["completed"]}
          == {e["ip_id"]: e["payload_hex"] for e in exp["completed"]})

    # --- complete, cap 0 ------------------------------------------------
    zero = process_pcap_file(SAMPLES / "complete.pcap", 0, work / "spill-zero")
    check("lowmem(0): spill == 7216, peak == 1024",
          zero["metrics"]["fragment_extra_disk_written_bytes"] == 7216
          and zero["metrics"]["pending_memory_peak_bytes"] == 1024,
          json.dumps(zero["metrics"]))

    # --- missing --------------------------------------------------------
    miss = process_pcap_file(SAMPLES / "missing.pcap", None, work / "spill-missing")
    exp_m = expected["missing.pcap"]
    check("missing: packets_read == 10", miss["metrics"]["pcap_packets_read"] == 10)
    check("missing: one complete with exact hex",
          miss["reassembled_count"] == 1
          and miss["completed"][0]["udp_payload_hex"] == exp_m["completed"][0]["payload_hex"])
    check("missing: missing key reported with exactly 3 fields",
          miss["missing"] == exp_m["missing"]
          and all(set(m) == {"src", "dst", "ip_id"} for m in miss["missing"]),
          json.dumps(miss["missing"]))
    check("missing: peak=2508 spill=0",
          miss["metrics"]["pending_memory_peak_bytes"] == 2508
          and miss["metrics"]["fragment_extra_disk_written_bytes"] == 0)

    # --- missing under low memory: complete still restored --------------
    miss_low = process_pcap_file(SAMPLES / "missing.pcap", 512, work / "spill-missing-low")
    check("missing+lowmem: complete payload still correct, spill>0",
          miss_low["completed"][0]["udp_payload_hex"] == exp_m["completed"][0]["payload_hex"]
          and miss_low["missing"] == exp_m["missing"]
          and miss_low["metrics"]["fragment_extra_disk_written_bytes"] == 4492,
          json.dumps(miss_low["metrics"]))


def spill_cap_checks(expected: dict, work: Path) -> None:
    from app.reassembly import SpillQuotaExceeded, ReassemblyEngine

    # --- capped staging file: identical results/metrics to uncapped run ---
    plain = process_pcap_file(SAMPLES / "complete.pcap", 0, work / "cap-plain")
    capped = process_pcap_file(
        SAMPLES / "complete.pcap", 0, work / "cap-capped", max_spill_bytes=10000
    )
    same_metrics = all(
        capped["metrics"][k] == plain["metrics"][k]
        for k in (
            "pending_memory_peak_bytes",
            "pending_memory_settled_peak_bytes",
            "fragment_extra_disk_written_bytes",
            "pcap_packets_read",
        )
    )
    check("spill-cap: completed/missing identical to uncapped run",
          capped["completed"] == plain["completed"] and capped["missing"] == plain["missing"])
    check("spill-cap: original metrics unchanged at same memory cap", same_metrics,
          json.dumps(capped["metrics"]))
    check("spill-cap: staging peak within cap and > 0, no relocation",
          0 < capped["metrics"]["staging_file_peak_bytes"] <= 10000
          and capped["metrics"]["staging_relocated_bytes"] == 0,
          json.dumps(capped["metrics"]))
    check("spill-cap: staging file removed after request",
          not list((work / "cap-capped").glob("*")))

    # --- uncapped run reports zero staging metrics -----------------------
    check("spill-cap: uncapped run reports zero staging metrics",
          plain["metrics"]["staging_file_peak_bytes"] == 0
          and plain["metrics"]["staging_relocated_bytes"] == 0)

    # --- fragmented free space forces compaction -------------------------
    def feed(engine, gid, fragments):
        key = (f"10.0.0.{gid}", f"10.0.9.{gid}", 1000 + gid)
        for start, size, more in fragments:
            engine.process_fragment(key, start, bytes([gid % 256]) * size, more)

    engine = ReassemblyEngine(work / "cap-compact", max_pending_bytes=0, max_spill_bytes=2000)
    feed(engine, 1, [(0, 100, True), (100, 100, False)])
    feed(engine, 2, [(0, 300, True)])
    feed(engine, 3, [(0, 200, True), (200, 200, False)])
    feed(engine, 4, [(0, 150, True)])
    feed(engine, 5, [(0, 80, True), (80, 80, False)])
    check("spill-cap: fragmented free holes present before compaction",
          engine.staging.free_slots == [[162, 62], [536, 212]])
    engine.staging.cap = 800
    feed(engine, 2, [(300, 248, False)])
    compact_report = engine.build_report()
    check("spill-cap: compaction rewrites exactly the live fragment payload bytes",
          compact_report["metrics"]["staging_relocated_bytes"] == 450
          and compact_report["metrics"]["staging_file_peak_bytes"] == 748
          and engine.staging.length == 734,
          json.dumps(compact_report["metrics"]))
    engine.cleanup_spill()

    # --- genuine exhaustion aborts the whole request ---------------------
    tight = ReassemblyEngine(work / "cap-tight", max_pending_bytes=0, max_spill_bytes=500)
    raised = False
    try:
        feed(tight, 9, [(0, 600, False)])
    except SpillQuotaExceeded:
        raised = True
    tight.cleanup_spill()
    check("spill-cap: exhausted quota raises SpillQuotaExceeded and cleans staging",
          raised and not list((work / "cap-tight").glob("*")))


def http_checks(work: Path) -> None:
    try:
        from fastapi.testclient import TestClient
        import app.main as main_module
        from app.main import app
    except ImportError as exc:
        check("http: TestClient available (pip install httpx)", False, repr(exc))
        return

    main_module.PCAP_DIR = work / "http-pcaps"
    main_module.SPILL_ROOT = work / "http-spill"
    client = TestClient(app)

    r = client.get("/healthz")
    check("http: /healthz 200", r.status_code == 200 and r.json()["status"] == "ok")

    complete = (SAMPLES / "complete.pcap").read_bytes()
    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
    )
    check("http: complete upload 200", r.status_code == 200, r.text[:300])
    body = r.json() if r.status_code == 200 else {}
    check("http: complete metrics and counts",
          body.get("metrics", {}).get("pcap_packets_read") == 14
          and body.get("reassembled_count") == 2
          and body.get("metrics", {}).get("fragment_extra_disk_written_bytes") == 0)
    stored = list((work / "http-pcaps").glob("*_complete.pcap"))
    check("http: original PCAP persisted byte-identical",
          len(stored) == 1 and stored[0].read_bytes() == complete)
    (RESULTS / "selftest-01-complete.json").write_text(json.dumps(body, indent=2, ensure_ascii=False), encoding="utf-8")

    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("missing.pcap", (SAMPLES / "missing.pcap").read_bytes(),
                        "application/vnd.tcpdump.pcap")},
    )
    check("http: missing upload 200 + exact key shape",
          r.status_code == 200 and r.json()["missing"] == EXPECTED_MISSING
          and set(r.json()["missing"][0]) == {"src", "dst", "ip_id"}, r.text[:300])
    (RESULTS / "selftest-02-missing.json").write_text(r.text, encoding="utf-8")

    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
        data={"max_pending_bytes": "512"},
    )
    low_body = r.json() if r.status_code == 200 else {}
    check("http: low-memory form -> spill 7216 / peak 1136 / 2 restored",
          r.status_code == 200
          and low_body.get("metrics", {}).get("fragment_extra_disk_written_bytes") == 7216
          and low_body.get("metrics", {}).get("pending_memory_peak_bytes") == 1136
          and low_body.get("reassembled_count") == 2, r.text[:300])
    (RESULTS / "selftest-03-low-memory.json").write_text(
        json.dumps(low_body, indent=2, ensure_ascii=False), encoding="utf-8")

    r = client.post(
        "/api/v1/pcap/reassemble?max_pending_bytes=0",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
    )
    check("http: query limit=0 -> spill 7216",
          r.status_code == 200
          and r.json()["metrics"]["fragment_extra_disk_written_bytes"] == 7216)

    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", b"x", "application/octet-stream")},
        data={"max_pending_bytes": "-1"},
    )
    check("http: negative limit -> 422", r.status_code == 422, f"status={r.status_code}")

    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("bad.txt", b"not a pcap" * 8, "text/plain")},
    )
    check("http: garbage upload -> 400", r.status_code == 400, f"status={r.status_code}")

    # --- spill byte cap via the API --------------------------------------
    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
        data={"max_pending_bytes": "0", "max_spill_bytes": "10000"},
    )
    cap_body = r.json() if r.status_code == 200 else {}
    check("http: spill cap form -> 200, peak within cap, results intact",
          r.status_code == 200
          and cap_body.get("max_spill_bytes") == 10000
          and 0 < cap_body["metrics"]["staging_file_peak_bytes"] <= 10000
          and cap_body["reassembled_count"] == 2, r.text[:300])
    (RESULTS / "selftest-04-spill-cap.json").write_text(
        json.dumps(cap_body, indent=2, ensure_ascii=False), encoding="utf-8")

    r = client.post(
        "/api/v1/pcap/reassemble?max_pending_bytes=0&max_spill_bytes=256",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
    )
    check("http: spill cap too small -> 507", r.status_code == 507, f"status={r.status_code}")

    r = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete, "application/vnd.tcpdump.pcap")},
        data={"max_spill_bytes": "-2"},
    )
    check("http: negative spill cap -> 422", r.status_code == 422, f"status={r.status_code}")


EXPECTED_MISSING = [{"src": "10.20.0.5", "dst": "10.20.0.6", "ip_id": 4004}]


def main() -> int:
    RESULTS.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="pcap-selftest-"))
    expected = ensure_samples()
    global EXPECTED_MISSING
    EXPECTED_MISSING = expected["missing.pcap"]["missing"]

    try:
        engine_checks(expected, work)
        spill_cap_checks(expected, work)
        http_checks(work)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        CHECKS.append({"name": "unexpected exception", "passed": False, "detail": traceback.format_exc()})

    passed = sum(1 for c in CHECKS if c["passed"])
    report = {"total": len(CHECKS), "passed": passed, "failed": len(CHECKS) - passed, "checks": CHECKS}
    (RESULTS / "self-test-report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"\nSelf-test summary: {passed}/{len(CHECKS)} passed; report -> {RESULTS / 'self-test-report.json'}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
