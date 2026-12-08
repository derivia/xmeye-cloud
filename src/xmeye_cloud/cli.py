"""Quick manual test: python -m xmeye_cloud.cli <cloud-id> <username> <password> [channel]"""

import sys

from .client import connect, login_and_claim


def main():
    if len(sys.argv) < 4:
        print(f"usage: python -m xmeye_cloud.cli <cloud-id> <username> <password> [channel]", file=sys.stderr)
        sys.exit(1)
    serial, username, password = sys.argv[1], sys.argv[2], sys.argv[3]
    channel = int(sys.argv[4]) if len(sys.argv) > 4 else 0

    session = connect(serial)
    try:
        stream, dvrip_session = login_and_claim(session, username, password, channel)
        print("login + claim + start succeeded, DVRIP session 0x%08X" % dvrip_session)
        print("reading video frames for 5 seconds...")
        import time
        total = 0
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            data = session.pump_stream(stream, timeout=1.0)
            total += len(data)
        print(f"received {total} bytes of DVRIP video stream data")
    finally:
        session.close()


if __name__ == "__main__":
    main()
