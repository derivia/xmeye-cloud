"""DVRIP header + command bodies. Same 20-byte-header/JSON-body protocol the
sibling vms-electron project already speaks over a direct TCP socket; here
it's just written onto an XMIP stream instead. Login hash is the confirmed
Sofia transform (see vms-electron/docs/protocol-notes.md)."""

import json
import struct

from . import constants as c

PASSWORD_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def hash_password(password: str) -> str:
    import hashlib
    digest = hashlib.md5(password.encode("utf-8")).digest()
    return "".join(PASSWORD_ALPHABET[(digest[2 * i] + digest[2 * i + 1]) % 62] for i in range(8))


def build_header(*, session: int, seq: int, msg_id: int, payload_len: int, channel: int = 0) -> bytes:
    return struct.pack(
        "<BBBBIIBBHI",
        c.DVRIP_MAGIC, 1, 0, 0,
        session, seq,
        channel, 0,
        msg_id, payload_len,
    )


def parse_header(data: bytes):
    if len(data) < c.DVRIP_HEADER_SIZE:
        raise ValueError("DVRIP header too short")
    magic, version, _r1, _r2, session, seq, chan, cur, msg_id, data_len = struct.unpack_from(
        "<BBBBIIBBHI", data, 0
    )
    if magic != c.DVRIP_MAGIC:
        raise ValueError(f"bad DVRIP magic 0x{magic:02X}")
    if data_len > 8 * 1024 * 1024:
        raise ValueError("DVRIP dataLen too large")
    return {"session": session, "seq": seq, "channel": chan, "msg_id": msg_id, "data_len": data_len}


def encode_packet(*, session: int, seq: int, msg_id: int, body: dict | None, channel: int = 0) -> bytes:
    payload = b""
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8") + b"\x0a\x00"
    header = build_header(session=session, seq=seq, msg_id=msg_id, payload_len=len(payload), channel=channel)
    return header + payload


def build_login(username: str, password: str) -> bytes:
    body = {
        "EncryptType": "MD5",
        "LoginType": "DVRIP-Web",
        "PassWord": hash_password(password),
        "UserName": username,
    }
    return encode_packet(session=0, seq=0, msg_id=c.MSG_LOGIN_REQ, body=body)


def build_opmonitor_claim(session: int, seq: int, channel: int, stream_type: str = "Main") -> bytes:
    body = {
        "DHParameter": {"RandomStrA": "1JJu"},
        "Name": "OPMonitor",
        "OPMonitor": {
            "Action": "Claim",
            "Parameter": {"Channel": channel, "CombinMode": "NONE", "StreamType": stream_type, "TransMode": "TCP"},
        },
        "SessionID": f"0x{session:08X}",
    }
    return encode_packet(session=session, seq=seq, msg_id=c.MSG_OPMONITOR_CLAIM, body=body, channel=channel)


def build_opmonitor_start(session: int, seq: int, channel: int, stream_type: str = "Main") -> bytes:
    body = {
        "Name": "OPMonitor",
        "OPMonitor": {
            "Action": "Start",
            "Parameter": {"Channel": channel, "CombinMode": "NONE", "StreamType": stream_type, "TransMode": "TCP"},
        },
        "SessionID": f"0x{session:08X}",
    }
    return encode_packet(session=session, seq=seq, msg_id=c.MSG_OPMONITOR_REQ, body=body, channel=channel)


def build_keepalive(session: int, seq: int = 99) -> bytes:
    body = {"Name": "KeepAlive", "SessionID": f"0x{session:08X}"}
    return encode_packet(session=session, seq=seq, msg_id=c.MSG_KEEPALIVE_REQ, body=body)


def parse_session_id(body: bytes) -> int:
    text = body.split(b"\x00", 1)[0].decode("utf-8", "ignore")
    obj = json.loads(text)
    sid = obj.get("SessionID", "0x0")
    return int(sid, 16)
