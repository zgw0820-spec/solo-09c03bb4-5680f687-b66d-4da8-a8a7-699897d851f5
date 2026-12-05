"""Streaming IPv4/UDP fragment reassembly engine.

The engine is fed one IP-fragment payload at a time (packet order as read by
dpkt from the saved PCAP).  It groups fragments by ``(src, dst, ip_id)`` --
per the task guarantee an IP ID is never reused for the same address pair in
one capture -- and reassembles every group whose byte ranges tile the whole
UDP datagram.

Memory accounting contract
--------------------------
* ``memory_bytes`` is the total length (in bytes) of *unique* fragment chunk
  payloads currently held in RAM for groups that have not been finalised.
* After every pcap record is read the caller takes a checkpoint; the engine
  also checkpoints right after a new fragment has been incorporated.
  ``peak_memory_bytes`` is the maximum checkpoint value -- i.e. the peak
  pending-reassembly payload still resident in memory immediately after a
  packet has been read.
* When ``max_pending_bytes`` is set and a checkpoint exceeds it, whole groups
  are evicted to spill storage on disk (length-prefixed records).  Every
  evicted/straight-spilled chunk byte is accumulated in
  ``spill_disk_bytes`` ("fragment extra bytes written to disk"); the counter
  is cumulative and is never reduced when a group is later reassembled.
* The limit never drops data: eviction is only an offload mechanism.  A single
  fragment larger than the limit is counted in the peak and then spilled; all
  complete groups are still restored.

Disk-spill cap contract (``max_spill_bytes``)
---------------------------------------------
Without a disk cap every evicted group gets its own spill file (one inode per
group).  When ``max_spill_bytes`` is set, *all* groups share exactly one
staging file (``staging.bin``) whose length never exceeds the cap:

* records are ``!III(group_id, start, length) + payload`` and are allocated
  from freed slots first (first fit), so space released by a reassembled group
  is reused by later fragments even when the free space is fragmented;
* when no individual free slot fits the next record but the sum of all free
  space fits, the live records are compacted to the front of the file (one
  temporary file + atomic replace) and the payload bytes rewritten during
  compaction are counted in ``relocated_payload_bytes``;
* when the live bytes plus the new record genuinely exceed the cap,
  :class:`SpillQuotaExceeded` is raised so the whole request can fail cleanly.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

#: (source dotted-IPv4, destination dotted-IPv4, IP identification)
GroupKey = Tuple[str, str, int]

_UDP_HEADER = struct.Struct("!HHHH")
#: Legacy per-group spill record header: fragment start offset + chunk length.
_RECORD_HEADER = struct.Struct("!II")
#: Shared staging-file record header: group id, fragment start, chunk length.
_STAGING_HEADER = struct.Struct("!III")


class SpillQuotaExceeded(RuntimeError):
    """Raised when the capped staging file cannot hold the next spill record."""


@dataclass
class GroupState:
    key: GroupKey
    #: Fragment chunks still resident in RAM, keyed by fragment start offset.
    mem_chunks: Dict[int, bytes] = field(default_factory=dict)
    #: Start offsets whose records have been written to spill storage.
    spilled_starts: set = field(default_factory=set)
    #: All accepted start offsets (memory + spill) used for duplicate detection.
    known_starts: set = field(default_factory=set)
    spill_path: Optional[Path] = None
    #: Numeric id used inside the shared capped staging file.
    staging_gid: Optional[int] = None
    #: Full reassembled IP-payload length, learned from the MF=0 fragment.
    total_payload_len: Optional[int] = None

    def resident_bytes(self) -> int:
        return sum(len(chunk) for chunk in self.mem_chunks.values())


@dataclass
class ReassembledMessage:
    src: str
    dst: str
    ip_id: int
    udp_src_port: int
    udp_dst_port: int
    udp_length: int
    payload: bytes

    def to_dict(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "ip_id": self.ip_id,
            "udp_src_port": self.udp_src_port,
            "udp_dst_port": self.udp_dst_port,
            "udp_length": self.udp_length,
            "udp_payload_bytes": len(self.payload),
            "udp_payload_hex": self.payload.hex(),
        }


class StagingFile:
    """A single length-capped spill file shared by every fragment group.

    The file is a sequence of fixed-header records separated, over time, by
    freed holes.  Holes are tracked as free slots and reused before the file
    is extended; when free space is too fragmented to hold a new record, live
    records are compacted to the front of the file.
    """

    def __init__(self, path: Path | str, max_bytes: int):
        if max_bytes < 0:
            raise ValueError("max_spill_bytes must be a non-negative integer")
        self.path = Path(path)
        self.cap = max_bytes
        #: Current logical file length (bytes 0..length are allocated).
        self.length = 0
        #: High-water mark of the file length across the whole request.
        self.peak_length = 0
        #: Free holes inside the file: ``[offset, size]`` kept sorted by offset.
        self.free_slots: List[List[int]] = []
        #: gid -> fragment start -> (file offset, on-disk record size).
        self.records: Dict[int, Dict[int, Tuple[int, int]]] = {}
        #: Fragment payload bytes rewritten while compacting fragmented space.
        self.relocated_payload_bytes = 0

    # ------------------------------------------------------------- allocation
    def _insert_free_slot(self, offset: int, size: int) -> None:
        """Return a free hole to the pool, coalescing adjacent neighbours."""
        self.free_slots.append([offset, size])
        self.free_slots.sort(key=lambda slot: slot[0])
        merged: List[List[int]] = []
        for slot in self.free_slots:
            if merged and merged[-1][0] + merged[-1][1] == slot[0]:
                merged[-1][1] += slot[1]
            else:
                merged.append(list(slot))
        self.free_slots = merged

    def _alloc(self, need: int) -> Optional[int]:
        """Reserve ``need`` bytes; return the offset or ``None`` if no room.

        First fit over the address-ordered free list: deterministic, and it
        preserves large tail holes so that small records naturally leave
        scattered, separately-reusable free space behind them.
        """
        for index, (offset, size) in enumerate(self.free_slots):
            if size >= need:
                self.free_slots.pop(index)
                if size > need:
                    self._insert_free_slot(offset + need, size - need)
                return offset

        # No reusable hole: extend the file tail while the cap allows it.
        if self.length + need <= self.cap:
            offset = self.length
            self.length += need
            if self.length > self.peak_length:
                self.peak_length = self.length
            return offset
        return None

    def live_bytes(self) -> int:
        return sum(size for per_group in self.records.values() for _, size in per_group.values())

    # ------------------------------------------------------------------ writes
    def write_record(self, gid: int, start: int, data: bytes) -> None:
        """Persist one fragment record, reusing holes / compacting as needed."""
        need = _STAGING_HEADER.size + len(data)
        if need > self.cap:
            # A record this size can never fit, regardless of free space.
            raise SpillQuotaExceeded(
                f"spill cap {self.cap} bytes cannot hold a {need}-byte fragment record"
            )

        offset = self._alloc(need)
        if offset is None and self.live_bytes() + need <= self.cap:
            # The bytes fit in aggregate but free space is fragmented: compact.
            self._compact()
            offset = self._alloc(need)
        if offset is None:
            raise SpillQuotaExceeded(
                f"spill cap exhausted: cap={self.cap} live={self.live_bytes()} "
                f"next_record={need} file_length={self.length}"
            )

        if not self.path.exists():
            self.path.touch()
        try:
            with self.path.open("r+b") as handle:
                handle.seek(offset)
                handle.write(_STAGING_HEADER.pack(gid, start, len(data)))
                handle.write(data)
        except OSError as exc:  # pragma: no cover - real volume failures
            raise OSError(f"staging file write failed at {self.path}: {exc}") from exc

        self.records.setdefault(gid, {})[start] = (offset, need)

    def _compact(self) -> None:
        """Rewrite all live records to the front, reclaiming fragmented holes."""
        live: List[Tuple[int, int, int, int]] = []
        relocated = 0
        for gid in sorted(self.records):
            for start in sorted(self.records[gid]):
                file_offset, record_size = self.records[gid][start]
                live.append((gid, start, file_offset, record_size))
                relocated += record_size - _STAGING_HEADER.size

        tmp_path = self.path.with_name(self.path.name + ".compact")
        new_records: Dict[int, Dict[int, Tuple[int, int]]] = {}
        position = 0
        with self.path.open("rb") as src, tmp_path.open("wb") as dst:
            for gid, start, old_offset, record_size in live:
                src.seek(old_offset)
                blob = src.read(record_size)
                dst.write(blob)
                new_records.setdefault(gid, {})[start] = (position, record_size)
                position += record_size
        os.replace(tmp_path, self.path)

        self.records = new_records
        self.length = position
        # Everything before ``length`` is live again; tail room is implicit.
        self.free_slots = []
        self.relocated_payload_bytes += relocated

    # ----------------------------------------------------------------- release
    def release_group(self, gid: int) -> None:
        """Free every record of a reassembled group for later reuse."""
        per_group = self.records.pop(gid, None)
        if not per_group:
            return
        for offset, record_size in per_group.values():
            self._insert_free_slot(offset, record_size)

    def iter_group(self, gid: int) -> Iterator[Tuple[int, bytes]]:
        """Yield ``(fragment_start, payload)`` pairs stored for one group."""
        per_group = self.records.get(gid)
        if not per_group:
            return
        with self.path.open("rb") as handle:
            for start in sorted(per_group):
                file_offset, record_size = per_group[start]
                handle.seek(file_offset)
                blob = handle.read(record_size)
                _gid, stored_start, payload_length = _STAGING_HEADER.unpack_from(blob, 0)
                payload = blob[_STAGING_HEADER.size : _STAGING_HEADER.size + payload_length]
                yield stored_start, payload

    def cleanup(self) -> None:
        """Remove the staging file and any compaction temp file."""
        for path in (self.path, self.path.with_name(self.path.name + ".compact")):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass


class ReassemblyEngine:
    """Stateful reassembly session for one uploaded PCAP."""

    def __init__(
        self,
        spill_dir: Path | str,
        max_pending_bytes: Optional[int] = None,
        max_spill_bytes: Optional[int] = None,
    ):
        if max_pending_bytes is not None and max_pending_bytes < 0:
            raise ValueError("max_pending_bytes must be a non-negative integer")
        if max_spill_bytes is not None and max_spill_bytes < 0:
            raise ValueError("max_spill_bytes must be a non-negative integer")
        self.spill_dir = Path(spill_dir)
        self.spill_dir.mkdir(parents=True, exist_ok=True)
        self.max_pending_bytes = max_pending_bytes
        self.max_spill_bytes = max_spill_bytes

        self.groups: Dict[GroupKey, GroupState] = {}
        self.completed: List[ReassembledMessage] = []
        self.completed_keys: set[GroupKey] = set()

        # Counters / metrics requested by the API contract.
        self.packets_read = 0
        self.fragment_packets_seen = 0
        self.duplicate_fragments = 0
        #: Max post-read checkpoint (fragment incorporated, before offload).
        self.peak_memory_bytes = 0
        #: Max resident bytes after cap enforcement / finalisation settles.
        self.peak_settled_memory_bytes = 0
        self.spill_disk_bytes = 0
        self.spill_records = 0
        self.evicted_groups = 0

        # Current resident pending bytes (maintained incrementally).
        self.memory_bytes = 0

        # Single shared, length-capped staging file (None = legacy per-group files).
        self.staging: Optional[StagingFile] = (
            StagingFile(self.spill_dir / "staging.bin", max_spill_bytes)
            if max_spill_bytes is not None
            else None
        )
        self._next_gid = 0

    # ------------------------------------------------------------------ memory
    def checkpoint(self) -> None:
        """Take the "bytes still pending in memory after a packet" measurement."""
        if self.memory_bytes > self.peak_memory_bytes:
            self.peak_memory_bytes = self.memory_bytes

    def _spill_path_for(self, key: GroupKey) -> Path:
        digest = hashlib.sha1(repr(key).encode("utf-8")).hexdigest()[:16]
        return self.spill_dir / f"frag-{digest}.bin"

    def _append_spill_record(self, group: GroupState, start: int, data: bytes) -> bool:
        """Append one length-prefixed fragment record to spill storage."""
        if self.staging is not None:
            if group.staging_gid is None:
                group.staging_gid = self._next_gid
                self._next_gid += 1
            # May raise SpillQuotaExceeded: the whole request must fail.
            self.staging.write_record(group.staging_gid, start, data)
        else:
            if group.spill_path is None:
                group.spill_path = self._spill_path_for(group.key)
            try:
                with group.spill_path.open("ab") as handle:
                    handle.write(_RECORD_HEADER.pack(start, len(data)))
                    handle.write(data)
            except OSError:
                # Disk unavailable: caller keeps the chunk resident instead.
                return False
        group.spilled_starts.add(start)
        self.spill_disk_bytes += len(data)
        self.spill_records += 1
        return True

    def _evict_group(self, group: GroupState) -> int:
        """Move all resident chunks of one group to spill storage.

        Returns the number of bytes successfully offloaded.
        """
        moved = 0
        for start in sorted(group.mem_chunks):
            data = group.mem_chunks[start]
            if self._append_spill_record(group, start, data):
                del group.mem_chunks[start]
                self.memory_bytes -= len(data)
                moved += len(data)
        if moved:
            self.evicted_groups += 1
        return moved

    def _enforce_limit(self) -> None:
        """Offload resident groups until the in-memory pending bytes fit the cap."""
        cap = self.max_pending_bytes
        if cap is None or self.memory_bytes <= cap:
            return
        while self.memory_bytes > cap:
            candidates = [g for g in self.groups.values() if g.mem_chunks]
            if not candidates:
                break
            # Largest resident group first minimises eviction churn; the key
            # tie-break makes eviction deterministic.
            target = max(candidates, key=lambda g: (g.resident_bytes(), g.key))
            if self._evict_group(target) == 0:
                # Legacy disk write failure: cannot relieve memory; keep correctness.
                break

    # ------------------------------------------------------------- ingestion
    def process_fragment(
        self,
        key: GroupKey,
        start: int,
        data: bytes,
        more_fragments: bool,
    ) -> str:
        """Ingest one IPv4 UDP fragment.

        ``start`` is the fragment's byte offset inside the reassembled IP
        payload (``ip.offset * 8``); ``more_fragments`` is the IP MF flag.
        Returns one of ``"accepted"``, ``"duplicate"``, ``"already_completed"``.
        """
        self.fragment_packets_seen += 1

        if key in self.completed_keys:
            # IP ID is not reused for this address pair in the capture, so any
            # later frame of a finalised key is a repeated/replayed fragment.
            self.duplicate_fragments += 1
            return "already_completed"

        group = self.groups.get(key)
        if group is None:
            group = GroupState(key=key)
            self.groups[key] = group

        if not more_fragments:
            # MF=0 marks the final fragment; its end is the total IP payload len.
            group.total_payload_len = start + len(data)

        if start in group.known_starts:
            # Exact duplicate fragment (same start offset): ignore its bytes.
            self.duplicate_fragments += 1
            return "duplicate"
        group.known_starts.add(start)

        # Every new chunk enters RAM first; the checkpoint below is the
        # post-packet pending-memory measurement defined by the task.
        group.mem_chunks[start] = data
        self.memory_bytes += len(data)

        self.checkpoint()
        self._enforce_limit()

        self._try_finalize(group)
        if self.memory_bytes > self.peak_settled_memory_bytes:
            self.peak_settled_memory_bytes = self.memory_bytes
        return "accepted"

    # ------------------------------------------------------------ reassembly
    def _collect_chunks(self, group: GroupState) -> Dict[int, bytes]:
        chunks: Dict[int, bytes] = dict(group.mem_chunks)
        if self.staging is not None:
            if group.staging_gid is not None:
                for start, payload in self.staging.iter_group(group.staging_gid):
                    chunks[start] = payload
            return chunks

        path = group.spill_path
        if path is not None and path.exists():
            raw = path.read_bytes()
            pos = 0
            while pos + _RECORD_HEADER.size <= len(raw):
                start, length = _RECORD_HEADER.unpack_from(raw, pos)
                pos += _RECORD_HEADER.size
                chunk = raw[pos : pos + length]
                pos += length
                chunks[start] = chunk
        return chunks

    def _try_finalize(self, group: GroupState) -> Optional[ReassembledMessage]:
        total = group.total_payload_len
        if total is None or total < _UDP_HEADER.size:
            return None

        chunks = self._collect_chunks(group)
        assembled = bytearray(total)
        cursor = 0
        for start in sorted(chunks):
            chunk = chunks[start]
            end = start + len(chunk)
            # Valid IP fragments tile the payload without gaps/overlaps and
            # begin at offset 0 (the fragment carrying the UDP header).
            if start != cursor or end > total:
                return None
            assembled[start:end] = chunk
            cursor = end
        if cursor != total:
            return None

        sport, dport, udp_length, _checksum = _UDP_HEADER.unpack_from(assembled, 0)
        payload_len = total - _UDP_HEADER.size
        if _UDP_HEADER.size <= udp_length <= total:
            payload_len = udp_length - _UDP_HEADER.size
        payload = bytes(assembled[_UDP_HEADER.size : _UDP_HEADER.size + payload_len])

        message = ReassembledMessage(
            src=group.key[0],
            dst=group.key[1],
            ip_id=group.key[2],
            udp_src_port=sport,
            udp_dst_port=dport,
            udp_length=udp_length,
            payload=payload,
        )
        self.completed.append(message)
        self.completed_keys.add(group.key)

        # Release all resident bytes of this group; spill bytes stay counted
        # in the cumulative disk-write metric.
        self.memory_bytes -= group.resident_bytes()
        group.mem_chunks.clear()
        self.groups.pop(group.key, None)
        if self.staging is not None:
            if group.staging_gid is not None:
                # The staging slots become free holes reusable by later groups.
                self.staging.release_group(group.staging_gid)
        elif group.spill_path is not None:
            try:
                group.spill_path.unlink()
            except OSError:
                pass
        return message

    # ----------------------------------------------------------------- cleanup
    def cleanup_spill(self) -> None:
        """Remove transient spill storage (the original PCAP is never touched)."""
        if self.staging is not None:
            self.staging.cleanup()

    # ------------------------------------------------------------------ report
    def build_report(self) -> dict:
        completed = sorted(self.completed, key=lambda m: (m.src, m.dst, m.ip_id))
        missing = [
            {"src": key[0], "dst": key[1], "ip_id": key[2]}
            for key in sorted(self.groups.keys(), key=lambda k: (k[0], k[1], k[2]))
        ]
        staging_peak = self.staging.peak_length if self.staging is not None else 0
        staging_relocated = (
            self.staging.relocated_payload_bytes if self.staging is not None else 0
        )
        return {
            "packets_read": self.packets_read,
            "fragment_packets_seen": self.fragment_packets_seen,
            "duplicate_fragments": self.duplicate_fragments,
            "reassembled_count": len(completed),
            "missing_count": len(missing),
            "completed": [m.to_dict() for m in completed],
            # Missing groups report ONLY source, destination and IP ID.
            "missing": missing,
            "metrics": {
                "pending_memory_peak_bytes": self.peak_memory_bytes,
                "pending_memory_settled_peak_bytes": self.peak_settled_memory_bytes,
                "fragment_extra_disk_written_bytes": self.spill_disk_bytes,
                "pcap_packets_read": self.packets_read,
                "staging_file_peak_bytes": staging_peak,
                "staging_relocated_bytes": staging_relocated,
            },
            "accounting": {
                "max_pending_bytes": self.max_pending_bytes,
                "max_spill_bytes": self.max_spill_bytes,
                "resident_pending_bytes_at_end": self.memory_bytes,
                "spill_records_written": self.spill_records,
                "groups_evicted_to_disk": self.evicted_groups,
                "staging_file_used": self.staging is not None,
                "staging_live_bytes_at_end": (
                    self.staging.live_bytes() if self.staging is not None else 0
                ),
            },
        }
