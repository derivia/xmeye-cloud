"""Pack/unpack helpers for the NAT-punch control packets.

All fields are little-endian. Fixed-size ASCII fields are null-padded
to their declared width and decoded by stripping trailing NULs.
"""

import random
import struct
import time

from . import constants as c


def _ascii(value: str, width: int) -> bytes:
    data = value.encode("ascii", "ignore")[:width]
    return data + b"\x00" * (width - len(data))


def _unascii(data: bytes) -> str:
    return data.split(b"\x00", 1)[0].decode("ascii", "ignore")


def new_client_uuid() -> str:
    tick = int(time.time() * 1000) % 10000
    r1 = random.randint(0, 9999)
    r2 = random.randint(0, 9999)
    return f"!xmnatuuid-IEClient-{tick:04d}{r1:04d}{r2:04d}"


class SessionCounter:
    """Monotonic session-id generator, starting at 0x1000."""

    def __init__(self):
        self._value = 0x1000

    def next(self) -> int:
        self._value += 1
        return self._value


def build_master_server_req() -> bytes:
    return struct.pack("<I", c.CMD_MASTER_SERVER_REQ) + _ascii("1234567890ab", 100)


def parse_master_server_rsp(data: bytes) -> str:
    if len(data) < 24:
        raise ValueError("master server response too short")
    cmd = struct.unpack_from("<I", data, 0)[0]
    if cmd != c.CMD_MASTER_SERVER_RSP:
        raise ValueError(f"unexpected cmd 0x{cmd:08X}")
    return _unascii(data[4:24])


def build_query_uuid_svr_req(serial: str) -> bytes:
    return struct.pack("<I", c.CMD_QUERY_UUID_SVR_REQ) + serial.encode("ascii")


class NatLookupResult:
    def __init__(self, status: int, uuid: str, server_ip: str, server_port: int, nat_type: int, family: int):
        self.status = status
        self.uuid = uuid
        self.server_ip = server_ip
        self.server_port = server_port or c.DEFAULT_NAT_PORT
        self.nat_type = nat_type
        self.family = family

    @property
    def online(self) -> bool:
        return self.status == 1 and bool(self.server_ip)


def parse_query_uuid_svr_rsp(data: bytes) -> NatLookupResult:
    if len(data) < 140:
        raise ValueError("NAT lookup response too short")
    cmd, status = struct.unpack_from("<Ii", data, 0)
    if cmd != c.CMD_QUERY_UUID_SVR_RSP:
        raise ValueError(f"unexpected cmd 0x{cmd:08X}")
    uuid = _unascii(data[8:108])
    server_ip = _unascii(data[108:128])
    server_port, nat_type, family = struct.unpack_from("<III", data, 128)
    return NatLookupResult(status, uuid, server_ip, server_port, nat_type, family)


def build_wan_addr_req() -> bytes:
    return struct.pack("<I", c.CMD_WAN_ADDR_REQ)


def parse_wan_addr_rsp(data: bytes):
    if len(data) < 24:
        raise ValueError("WAN address response too short")
    cmd = struct.unpack_from("<I", data, 0)[0]
    if cmd != c.CMD_WAN_ADDR_RSP:
        raise ValueError(f"unexpected cmd 0x{cmd:08X}")
    ip = _unascii(data[4:20])
    port = struct.unpack_from("<H", data, 20)[0]
    return ip, port


def build_peer_connect_req(
    *, my_session: int, my_uuid: str, dest_serial: str, my_wan_ip: str, my_wan_port: int,
    my_lan_ips: str, my_lan_port: int, skip_p2p: bool = False,
) -> bytes:
    buf = bytearray(360)
    struct.pack_into("<I", buf, 0, c.CMD_PEER_CONNECT_REQ)
    struct.pack_into("<I", buf, 4, my_session)
    buf[8:108] = _ascii(my_uuid, 100)
    buf[108:208] = _ascii(dest_serial, 100)
    buf[208:224] = _ascii(my_wan_ip, 16)
    struct.pack_into("<H", buf, 224, my_wan_port)
    struct.pack_into("<H", buf, 226, my_lan_port)
    buf[228:328] = _ascii(my_lan_ips, 100)
    struct.pack_into("<I", buf, 328, 0)
    struct.pack_into("<I", buf, 352, int(time.time()) & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 356, 1 if skip_p2p else 0)
    return bytes(buf)


class PeerConnectResult:
    def __init__(self, dest_session, dest_wan_ip, dest_wan_port, dest_lan_ips, dest_lan_port, proxy_ip, proxy_port):
        self.dest_session = dest_session
        self.dest_wan_ip = dest_wan_ip
        self.dest_wan_port = dest_wan_port
        self.dest_lan_candidates = [ip.strip() for ip in dest_lan_ips.replace(";", ",").replace(" ", ",").split(",") if ip.strip()]
        self.dest_lan_port = dest_lan_port
        self.proxy_ip = proxy_ip
        self.proxy_port = proxy_port

    @property
    def has_proxy(self) -> bool:
        return bool(self.proxy_ip) and self.proxy_port > 0


def parse_peer_connect_rsp(data: bytes) -> PeerConnectResult:
    if len(data) < 360:
        raise ValueError("peer connect response too short")
    cmd = struct.unpack_from("<I", data, 0)[0]
    if cmd != c.CMD_PEER_CONNECT_REQ:
        raise ValueError(f"unexpected cmd 0x{cmd:08X}")
    dest_session = struct.unpack_from("<I", data, 4)[0]
    dest_wan_ip = _unascii(data[208:224])
    dest_wan_port = struct.unpack_from("<H", data, 224)[0]
    dest_lan_port = struct.unpack_from("<H", data, 226)[0]
    dest_lan_ips = _unascii(data[228:328])
    proxy_ip = _unascii(data[332:348])
    proxy_port = struct.unpack_from("<I", data, 348)[0]
    return PeerConnectResult(dest_session, dest_wan_ip, dest_wan_port, dest_lan_ips, dest_lan_port, proxy_ip, proxy_port)


def parse_peer_connect_ack(data: bytes) -> bool:
    if len(data) < 12:
        raise ValueError("peer connect ack too short")
    status = struct.unpack_from("<I", data, 8)[0]
    return status == 1


def build_hello_req(*, session: int, uuid: str, attempt: int) -> bytes:
    buf = bytearray(112)
    struct.pack_into("<I", buf, 0, c.CMD_HELLO_REQ)
    struct.pack_into("<I", buf, 4, session)
    buf[8:108] = _ascii(uuid, 100)
    struct.pack_into("<H", buf, 108, attempt & 0xFFFF)
    return bytes(buf)


def build_hello_rsp(*, session: int, uuid: str, peer_attempt: int) -> bytes:
    buf = bytearray(112)
    struct.pack_into("<I", buf, 0, c.CMD_HELLO_RSP)
    struct.pack_into("<I", buf, 4, session)
    buf[8:108] = _ascii(uuid, 100)
    struct.pack_into("<H", buf, 108, peer_attempt & 0xFFFF)
    struct.pack_into("<H", buf, 110, 2)
    return bytes(buf)


def is_hello_req(data: bytes) -> bool:
    return len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == c.CMD_HELLO_REQ


def is_hello_rsp(data: bytes) -> bool:
    return len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == c.CMD_HELLO_RSP


def build_proxy_req(*, uuid: str, my_session: int, dest_serial: str, dest_session: int) -> bytes:
    buf = bytearray(212)
    struct.pack_into("<I", buf, 0, c.CMD_PROXY_REQ)
    buf[4:104] = _ascii(uuid, 100)
    struct.pack_into("<I", buf, 104, my_session)
    buf[108:208] = _ascii(dest_serial, 100)
    struct.pack_into("<I", buf, 208, dest_session)
    return bytes(buf)


def build_heartbeat(seq: int) -> bytes:
    return struct.pack("<IHH", c.CMD_HEARTBEAT, seq & 0xFFFF, 2)
