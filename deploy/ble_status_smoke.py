"""Explicit live read-only BLE smoke; requires Python 3.14, bleak, private QR file.

No QR material is printed. --address is the OS BLE identifier, never board identity.
Run only after authorized deployment and enrollment-material transfer.
"""
import argparse
import asyncio
import json
import ssl
from cooldeckd.bus import BackendError
from cooldeckd.identity import load_identity, unique_object
from cooldeckd.secure import CIPHER, server_context
from cooldeckd.ownership import certificate, integer, unb64

RX = "d47c0002-7d53-4b90-a0de-1c2b3e4f5061"
TX = "d47c0003-7d53-4b90-a0de-1c2b3e4f5061"


async def run(args):
    from bleak import BleakClient
    board, key = load_identity(args.qr)
    server_context(board, key)  # Same fail-closed runtime/cipher preflight.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options = ssl.OP_ALL | ssl.OP_NO_COMPRESSION | ssl.OP_NO_TICKET
    context.set_ecdh_curve("X25519")
    context.set_psk_client_callback(lambda hint: (board, key))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_side=False)
    queue = asyncio.Queue(maxsize=4096)
    queued = 0
    overflow = False

    def indicated(characteristic, value):
        nonlocal queued, overflow
        if not 1 <= len(value) <= 180 or queued + len(value) > 65536 or queue.full():
            overflow = True
            return
        queued += len(value)
        queue.put_nowait(bytes(value))

    async with BleakClient(args.address) as client:
        if "indicate" not in client.services.get_characteristic(TX).properties:
            raise BackendError("reliable_indications_required")
        await client.start_notify(TX, indicated)

        async def flush():
            while outgoing.pending:
                await client.write_gatt_char(RX, outgoing.read(min(180, client.mtu_size - 3)), response=True)

        async def receive():
            nonlocal queued
            if overflow:
                raise BackendError("ble_buffer_overflow")
            data = await asyncio.wait_for(queue.get(), 10)
            queued -= len(data)
            incoming.write(data)

        async with asyncio.timeout(30):
            while True:
                try:
                    tls.do_handshake()
                    await flush()
                    break
                except ssl.SSLWantReadError:
                    await flush()
                    await receive()
        if (tls.version() != "TLSv1.3" or tls.cipher()[0] != CIPHER
                or not tls.session_reused or tls.getpeercert(binary_form=True) is not None):
            raise BackendError("tls_profile_mismatch")
        tls.write(b'{"version":1,"id":1,"operation":"status"}\n')
        await flush()
        response = bytearray()
        async with asyncio.timeout(60):
            while b"\n" not in response:
                try:
                    value = tls.read(4096)
                    if not value:
                        raise BackendError("tls_closed")
                    response.extend(value)
                    if len(response) > 32768:
                        raise BackendError("application_frame_too_large")
                except ssl.SSLWantReadError:
                    await flush()
                    await receive()
        document = json.loads(response, object_pairs_hook=unique_object)
        if document.get("board_id") != board or document.get("authorization") != "bootstrap-read-only" or document.get("ok") is not True or type(document.get("id")) is not int or document["id"] != 1:
            raise BackendError("authenticated_status_mismatch")
        ownership = document.get("ownership")
        if (type(ownership) is not dict or set(ownership) != {
                "state", "epoch", "challenge", "board_certificate", "owner_fingerprint"}
                or ownership["state"] not in ("unclaimed", "owned")
                or not integer(ownership["epoch"], 0, 2147483647)):
            raise BackendError("ownership_status_invalid")
        if len(unb64(ownership["challenge"], 32)) != 32:
            raise BackendError("ownership_status_invalid")
        certificate(unb64(ownership["board_certificate"], 4096), "board")
        # Status now contains certificates and challenges; never print its payload.
        print(json.dumps({"status": "authenticated", "authorization": "bootstrap-read-only",
                          "ownership_state": ownership["state"], "epoch": ownership["epoch"]}))
        if args.hold_seconds:
            await asyncio.sleep(args.hold_seconds)
            if not client.is_connected:
                raise BackendError("ble_disconnected_after_status")
            print(json.dumps({"connection_survived_seconds": args.hold_seconds}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qr", required=True, help="Private 0600 QR JSON file, owned by current user")
    parser.add_argument("--address", required=True, help="BLE address, or macOS CoreBluetooth UUID")
    parser.add_argument("--hold-seconds", type=int, default=0, metavar="0..110",
                        help="Keep the authenticated connection open after status to detect delayed link failures")
    args = parser.parse_args()
    if not 0 <= args.hold_seconds <= 110:
        parser.error("--hold-seconds must be between 0 and 110 (below the idle deadline)")
    try:
        asyncio.run(run(args))
    except Exception:
        # Library errors may contain user-provided paths or addresses; no traceback.
        print(json.dumps({"error": "authenticated_ble_status_failed", "plaintext_fallback": False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
