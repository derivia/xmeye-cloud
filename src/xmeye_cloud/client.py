"""High-level orchestration: discover -> NAT lookup -> punch -> XMIP -> DVRIP login."""

import socket
import time

from . import constants as c
from . import dvrip
from . import packets as pkt
from . import xmip


def local_lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def _request(sock: socket.socket, addr, data: bytes, parse, retries: int = 5, timeout: float = 1.5):
    """Send `data` and wait for a packet `parse` accepts. The NAT server can
    interleave unrelated packets (e.g. a short Ack before the real response)
    for the same request - those are skipped without resending. Resends only
    happen if nothing at all arrives within `timeout`."""
    last_err = None
    for _ in range(retries):
        sock.sendto(data, addr)
        sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                resp, _from = sock.recvfrom(4096)
            except socket.timeout:
                break
            try:
                return parse(resp)
            except ValueError as exc:
                last_err = exc
                continue
    raise TimeoutError(f"no valid reply from {addr}: {last_err}")


class CloudSession:
    """One UDP socket, bound once, used for the whole discover/punch/stream lifecycle
    (the NAT server identifies us by source port, so it must not change)."""

    def __init__(self, serial: str, log=print):
        self.serial = serial
        self.log = log
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.my_uuid = pkt.new_client_uuid()
        self.sessions = pkt.SessionCounter()
        self.peer_addr = None  # (ip, port) of the established peer (direct or relay)

    def close(self):
        self.sock.close()

    def discover_master(self) -> str:
        req = pkt.build_master_server_req()
        for host in c.MASTER_HOSTS:
            try:
                addr = (host, c.MASTER_PORT)
                return _request(self.sock, addr, req, pkt.parse_master_server_rsp)
            except (TimeoutError, socket.gaierror) as exc:
                self.log(f"master discovery via {host} failed: {exc}")
        raise TimeoutError("all master discovery hosts failed")

    def lookup_nat_server(self, master_ip: str) -> pkt.NatLookupResult:
        req = pkt.build_query_uuid_svr_req(self.serial)
        result = _request(self.sock, (master_ip, c.UUID_QUERY_PORT), req, pkt.parse_query_uuid_svr_rsp)
        if not result.online:
            raise RuntimeError(f"device {self.serial} reported offline by cloud (status={result.status})")
        return result

    def my_wan_addr(self, nat_addr):
        req = pkt.build_wan_addr_req()
        return _request(self.sock, nat_addr, req, pkt.parse_wan_addr_rsp)

    def peer_connect(self, nat_addr, my_session: int, my_wan, my_lan_port: int) -> pkt.PeerConnectResult:
        req = pkt.build_peer_connect_req(
            my_session=my_session,
            my_uuid=self.my_uuid,
            dest_serial=self.serial,
            my_wan_ip=my_wan[0],
            my_wan_port=my_wan[1],
            my_lan_ips=local_lan_ip(),
            my_lan_port=my_lan_port,
        )
        return _request(self.sock, nat_addr, req, pkt.parse_peer_connect_rsp)

    def punch(self, result: pkt.PeerConnectResult, my_session: int, attempts: int = 8, timeout: float = 0.3):
        # Some devices (e.g. ones with no real LAN exposure) report dest_lan_port=0;
        # fall back to the WAN port, since cone NATs commonly map the same port
        # for every destination.
        lan_port = result.dest_lan_port or result.dest_wan_port
        candidates = [(result.dest_wan_ip, result.dest_wan_port)]
        candidates += [(ip, lan_port) for ip in result.dest_lan_candidates]
        self.sock.settimeout(timeout)
        for attempt in range(1, attempts + 1):
            for addr in candidates:
                self.sock.sendto(pkt.build_hello_req(session=my_session, uuid=self.my_uuid, attempt=attempt), addr)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, from_addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    break
                if pkt.is_hello_rsp(data) or pkt.is_hello_req(data):
                    if pkt.is_hello_req(data):
                        peer_attempt = int.from_bytes(data[108:110], "little")
                        self.sock.sendto(pkt.build_hello_rsp(session=my_session, uuid=self.my_uuid, peer_attempt=peer_attempt), from_addr)
                    self.peer_addr = from_addr
                    self.log(f"UDP hole punch succeeded via {from_addr}")
                    return True
        self.log("UDP hole punch failed; relay/proxy fallback is not implemented yet")
        return False

    def _poll_peer(self, stream: xmip.Stream, timeout: float) -> bool:
        """One receive-and-feed cycle from the peer into `stream`. Returns
        False only on an idle timeout (nothing arrived); True otherwise, even
        if the datagram received was unrelated and got dropped, so callers
        keep draining the socket instead of stopping on the first stray packet."""
        self.sock.settimeout(timeout)
        try:
            data, from_addr = self.sock.recvfrom(65536)
        except socket.timeout:
            return False
        if from_addr != self.peer_addr:
            return True
        decoded = xmip.decode(data)
        if decoded is None:
            return True
        seq, count, flags, payload = decoded
        if flags & c.XMIP_FLAG_ACK:
            stream.ack_received(seq, count)
        else:
            stream.on_data_slice(seq, flags, payload)
        return True

    def open_xmip_stream(self) -> xmip.Stream:
        if not self.peer_addr:
            raise RuntimeError("no established peer - call punch() first")
        stream = xmip.Stream(
            lambda data: self.sock.sendto(data, self.peer_addr),
            recv_fn=lambda timeout: self._poll_peer(stream, timeout),
        )
        return stream

    def pump_stream(self, stream: xmip.Stream, timeout: float = 2.0) -> bytes:
        """Receive datagrams from the peer and feed them into the stream until
        idle for `timeout`, returning whatever reassembled bytes are ready."""
        while self._poll_peer(stream, timeout):
            pass
        return stream.read_available()


def connect(serial: str, log=print) -> CloudSession:
    session = CloudSession(serial, log=log)
    master_ip = session.discover_master()
    log(f"master server: {master_ip}")
    nat_info = session.lookup_nat_server(master_ip)
    nat_addr = (nat_info.server_ip, nat_info.server_port)
    log(f"device online, NAT server: {nat_addr}")
    my_session_id = session.sessions.next()
    my_wan = session.my_wan_addr(nat_addr)
    log(f"my WAN address: {my_wan}")
    my_local_port = session.sock.getsockname()[1]
    result = session.peer_connect(nat_addr, my_session_id, my_wan, my_local_port)
    log(f"peer WAN candidate: {result.dest_wan_ip}:{result.dest_wan_port}, LAN: {result.dest_lan_candidates}:{result.dest_lan_port}")
    if result.has_proxy:
        log(f"relay available at {result.proxy_ip}:{result.proxy_port} if direct punch fails")
    if not session.punch(result, my_session_id):
        raise RuntimeError("could not establish a P2P peer (direct punch failed, no relay fallback implemented)")
    return session


def login_and_claim(session: CloudSession, username: str, password: str, channel: int = 0, log=print):
    stream = session.open_xmip_stream()
    stream.write(dvrip.build_login(username, password))
    body = session.pump_stream(stream)
    header = dvrip.parse_header(body)
    log(f"login response msg_id={header['msg_id']}")
    dvrip_session = dvrip.parse_session_id(body[c.DVRIP_HEADER_SIZE:])
    log(f"DVRIP session: 0x{dvrip_session:08X}")

    stream.write(dvrip.build_opmonitor_claim(dvrip_session, 1, channel))
    session.pump_stream(stream)
    stream.write(dvrip.build_opmonitor_start(dvrip_session, 2, channel))
    session.pump_stream(stream)
    return stream, dvrip_session
