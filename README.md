# xmeye-cloud

Python client for Xiongmai/XMEye "CloudID" devices - the ICSee/XMEye-branded
DVRs/NVRs/cameras that have no reachable LAN address and are instead reached
through Xiongmai's P2P/NAT-punch cloud relay, identified only by a 16-hex-
character CloudID (derived from the device's MAC at boot).

This exists because the direct-LAN variant of this protocol (plain TCP to
`device_ip:34567`) is well documented and easy to implement, but the
CloudID/P2P variant is not - there is no official spec, and the one piece of
prior art found (see Sources below) is itself unverified against independent
traffic captures. This package is an independent reimplementation of the
wire format, built to validate that format against a real device and give
anyone else trying to use these cameras without the vendor app a working
starting point.

## Status

Experimental, but validated end-to-end against a real CloudID-only device:
discovery, NAT lookup, UDP hole punch, and DVRIP login/claim/start all
completed successfully. One real packet-offset bug was found and fixed this
way (the PeerConnect response's LAN-port/LAN-IPs fields are 2 bytes earlier
than the only prior-art source documents them - see `packets.py`), which is
exactly why this was worth validating against real traffic rather than
trusting the source as-is.

A real bug was also found in review (not yet re-validated against the live
device): `Stream.write()` had no way to observe an inbound ack while blocked
in `_flush_acks` - it could only retransmit until `TimeoutError`. Fixed by
giving `Stream` an optional `recv_fn(timeout)` that `CloudSession.open_xmip_stream()`
wires up to poll the socket during `write()`, verified with an in-process
loopback test of two `Stream`s exchanging a slice and its ack.

Caveat specific to the device this was tested against: it reported `lan_port=0`
and `lan_ips` on the *same private subnet* as the test machine, so the "UDP
hole punch" that succeeded was really just a same-LAN handshake - it has not
been proven to work through two independent NATs yet. The discovery/NAT-lookup
steps (master server, CloudID lookup, WAN address) are real cloud round-trips
and did work as designed.

The discovery -> NAT-lookup -> UDP-hole-punch -> DVRIP-login
chain is implemented end to end. Relay/proxy fallback (for when a direct
UDP hole punch fails, e.g. behind symmetric NAT) is **not** implemented -
`CloudSession.punch()` will raise if the direct punch doesn't succeed.

## Protocol summary

1. Query a well-known "master" server (`secu100.net:7999`, fallback IPs
   `112.124.0.188` / `54.84.132.236`) for a lookup server.
2. Send the device's CloudID to that lookup server (`:8777`) to get a
   "NAT server" IP/port for that specific device (default port `8765`).
3. Against that NAT server: ask it our own WAN address, then send a
   `PeerConnect` request with our WAN/LAN candidates and the device's
   CloudID; the server replies with the device's WAN/LAN candidates (and,
   if available, a relay/proxy address).
4. Attempt a classic blind UDP hole punch directly against the device's
   candidate addresses (`Hello` request/response, no STUN/ICE).
5. Once a peer is established (this package only implements the direct-punch
   path), open a small reliable stream protocol ("XMIP") tunneled inside
   `DataPacket` UDP frames - sequence numbers, a 16-bit sliding ack bitmask,
   retransmit every 300ms up to 12 tries.
6. The existing plaintext-TCP DVRIP protocol (20-byte header + JSON body,
   same login/claim/start/video messages used for direct-LAN devices) is
   written onto that XMIP stream unmodified.

All command codes and byte offsets live in `constants.py` / `packets.py`.

## Usage

```bash
pip install -e .
python -m xmeye_cloud.cli <cloud-id> <username> <password> [channel]
```

```python
from xmeye_cloud import connect, login_and_claim

session = connect("0123456789abcdef")
stream, dvrip_session = login_and_claim(session, "admin", "...")
```

## Sources / attribution

No code was copied from any of these - this is an independent reimplementation
from the documented wire format facts (command codes, byte offsets, field
sizes), cross-checked against string constants (`rs.xmeye.net`, `NetAnJuP2P`,
`H264_DVR_GetP2PConnectType`, `CMS_Client_GetDeviceByCloudID`) found via static
analysis of the vendor VMS app's own `CMSClient.dll`/`NetSdk.dll`.

- [SEC Consult "Xiong-Who?!"](https://sec-consult.com/en/blog/2018/10/millions-of-xiongmai-video-surveillance-devices-can-be-hacked-via-cloud-feature-xmeye-p2p-cloud/) - general architecture, CloudID derivation, password hash.
- [ramazansancar/xmeye-wrapper](https://github.com/ramazansancar/xmeye-wrapper) - Go implementation claiming real-device verification; the primary source for the command codes and byte offsets used here. Its own cited upstream (`irlanfazryana23/cctv-backup`) was unreachable at the time of writing.
- [palant.info - An overview of the PPPP protocol for IoT cameras](https://palant.info/2025/11/05/an-overview-of-the-pppp-protocol-for-iot-cameras/) - background on the broader family of similar vendor P2P protocols (Xiongmai's is not PPPP/CS2, but structurally similar).

**None of these byte layouts have been independently confirmed against a
second real-traffic capture.** Treat this as "a strong, plausible
implementation," not a verified spec, until tested against a real device.

## License

MIT.
