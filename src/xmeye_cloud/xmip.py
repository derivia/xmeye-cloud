"""XMIP: the reliable byte-stream layer tunneled inside DataPacket (0x07D32012)
frames once a P2P (or relayed) UDP peer is established. DVRIP command/video
frames are written onto this stream unmodified - it only provides slicing,
sequencing, and ack/retransmit on top of unreliable UDP.
"""

import struct
import time

from . import constants as c

_OUTER_FMT = "<IHHI"  # cmd, zero, innerLen, zero
_INNER_FMT = "<4sIBBH"  # magic, seq, count, flags, zero


def _encode_data_slice(seq: int, flags: int, payload: bytes) -> bytes:
    inner = struct.pack(_INNER_FMT, c.XMIP_MAGIC, seq, 1, flags, 0) + payload
    outer = struct.pack(_OUTER_FMT, c.CMD_DATA_PACKET, 0, len(inner), 0)
    return outer + inner


def _encode_ack(seq: int, count: int) -> bytes:
    inner = struct.pack(_INNER_FMT, c.XMIP_MAGIC, seq, count, c.XMIP_FLAG_ACK, 0)
    outer = struct.pack(_OUTER_FMT, c.CMD_DATA_PACKET, 0, len(inner), 0)
    return outer + inner


def decode(data: bytes):
    """Returns (seq, count, flags, payload) or None if not a DataPacket."""
    if len(data) < 24:
        return None
    cmd, _zero, inner_len, _zero2 = struct.unpack_from(_OUTER_FMT, data, 0)
    if cmd != c.CMD_DATA_PACKET:
        return None
    magic, seq, count, flags, _ = struct.unpack_from(_INNER_FMT, data, 12)
    if magic != c.XMIP_MAGIC:
        return None
    payload = data[24:24 + (inner_len - 12)] if inner_len > 12 else b""
    return seq, count, flags, payload


class Stream:
    """One logical reliable stream over a send()/recv() UDP peer connection.

    `send_fn(bytes)` must transmit one UDP datagram to the established peer.
    Call `on_datagram(data)` for every datagram received from that peer that
    isn't consumed elsewhere (i.e. that passed the `decode()` check).
    """

    def __init__(self, send_fn, recv_fn=None):
        # recv_fn(timeout), if given, is called from _flush_acks to pump the
        # underlying socket (decode a datagram and feed it into ack_received/
        # on_data_slice) while waiting for a slice to be acked - without it,
        # write() would only ever retransmit and never actually observe an ack.
        self._send_fn = send_fn
        self._recv_fn = recv_fn
        self._send_seq = 0
        self._recv_next = 0
        self._reorder = {}
        self._pending_acks = {}  # seq -> (payload_bytes, flags, last_sent, tries)
        self._inbox = bytearray()

    def write(self, data: bytes):
        chunks = [data[i:i + c.XMIP_MAX_SLICE_PAYLOAD] for i in range(0, len(data), c.XMIP_MAX_SLICE_PAYLOAD)] or [b""]
        for i, chunk in enumerate(chunks):
            flags = c.XMIP_FLAG_DATA
            if i == 0:
                flags |= c.XMIP_FLAG_FIRST
            if i == len(chunks) - 1:
                flags |= c.XMIP_FLAG_LAST
            seq = self._send_seq
            self._send_seq += 1
            self._pending_acks[seq] = [chunk, flags, 0.0, 0]
            self._send_slice(seq, chunk, flags)
        self._flush_acks(timeout=5.0)

    def _send_slice(self, seq, chunk, flags):
        self._send_fn(_encode_data_slice(seq, flags, chunk))
        self._pending_acks[seq][2] = time.monotonic()
        self._pending_acks[seq][3] += 1

    def _flush_acks(self, timeout: float):
        deadline = time.monotonic() + timeout
        while self._pending_acks and time.monotonic() < deadline:
            now = time.monotonic()
            for seq, (chunk, flags, last_sent, tries) in list(self._pending_acks.items()):
                if now - last_sent >= c.XMIP_RETRANSMIT_INTERVAL_S:
                    if tries >= c.XMIP_MAX_RETRIES:
                        raise TimeoutError(f"xmip slice {seq} unacked after {tries} tries")
                    self._send_slice(seq, chunk, flags)
            if self._recv_fn is not None:
                self._recv_fn(0.02)
            else:
                time.sleep(0.02)

    def ack_received(self, seq: int, count: int):
        for s in range(seq, seq + count):
            self._pending_acks.pop(s, None)

    def on_data_slice(self, seq: int, flags: int, payload: bytes):
        self._send_fn(_encode_ack(seq, 1))
        if seq < self._recv_next:
            return
        if seq == self._recv_next:
            self._inbox.extend(payload)
            self._recv_next += 1
            while self._recv_next in self._reorder:
                self._inbox.extend(self._reorder.pop(self._recv_next))
                self._recv_next += 1
        else:
            self._reorder[seq] = payload

    def read_available(self) -> bytes:
        data = bytes(self._inbox)
        self._inbox.clear()
        return data
