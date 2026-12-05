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
  are evicted to per-request spill files on disk (length-prefixed records).
  Every evicted/straight-spilled chunk byte is accumulated in
  ``spill_disk_bytes`` ("fragment extra bytes written to disk"); the counter
  is cumulative and is never reduced when a group is later reassembled.
* The limit never drops data: eviction is only an offload mechanism.  A single
  fragment larger than the limit is counted in the peak and then spilled; all
  complete groups are still restored.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

#: (source dotted-IPv4, destination dotted-IPv4, IP identification)
GroupKey = Tuple[str, str, int]

_UDP_HEADER = struct.Struct("!HHHH")
#: Spill record header: fragment start offset (bytes) + chunk length (bytes).
_RECORD_HEADER = struct.Struct("!II")


@dataclass
class GroupState:
    key: GroupKey
    #: Fragment chunks still resident in RAM, keyed by fragment start offset.
    mem_chunks: Dict[int, bytes] = field(default_factory=dict)
    #: Start offsets whose records have been written to the spill file.
    spilled_starts: set = field(default_factory=set)
    #: All accepted start offsets (memory + spill) used for duplicate detection.
    known_starts: set = field(default_factory=set)
    spill_path: Optional[Path] = None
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


class ReassemblyEngine:
    """Stateful reassembly session for one uploaded PCAP."""

    def __init__(self, spill_dir: Path | str, max_pending_bytes: Optional[int] = None):
        if max_pending_bytes is not None and max_pending_bytes < 0:
            raise ValueError("max_pending_bytes must be a non-negative integer")
        self.spill_dir = Path(spill_dir)
        self.spill_dir.mkdir(parents=True, exist_ok=True)
        self.max_pending_bytes = max_pending_bytes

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

    # ------------------------------------------------------------------ memory
    def checkpoint(self) -> None:
        """Take the "bytes still pending in memory after a packet" measurement."""
        if self.memory_bytes > self.peak_memory_bytes:
            self.peak_memory_bytes = self.memory_bytes

    def _spill_path_for(self, key: GroupKey) -> Path:
        digest = hashlib.sha1(repr(key).encode("utf-8")).hexdigest()[:16]
        return self.spill_dir / f"frag-{digest}.bin"

    def _append_spill_record(self, group: GroupState, start: int, data: bytes) -> bool:
        """Append one length-prefixed fragment record to the group spill file."""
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
        """Move all resident chunks of one group to its spill file.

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
            # Largest resident group first minimises the number of spill files;
            # the key tie-break makes eviction deterministic.
            target = max(candidates, key=lambda g: (g.resident_bytes(), g.key))
            if self._evict_group(target) == 0:
                # Disk write failure: cannot relieve memory; keep correctness.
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
        if group.spill_path is not None:
            try:
                group.spill_path.unlink()
            except OSError:
                pass
        return message

    # ----------------------------------------------------------------- report
    def build_report(self) -> dict:
        completed = sorted(self.completed, key=lambda m: (m.src, m.dst, m.ip_id))
        missing = [
            {"src": key[0], "dst": key[1], "ip_id": key[2]}
            for key in sorted(self.groups.keys(), key=lambda k: (k[0], k[1], k[2]))
        ]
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
            },
            "accounting": {
                "max_pending_bytes": self.max_pending_bytes,
                "resident_pending_bytes_at_end": self.memory_bytes,
                "spill_records_written": self.spill_records,
                "groups_evicted_to_disk": self.evicted_groups,
            },
        }
