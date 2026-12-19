"""Isolated public Wi-Fi signatures through production owner TLS and dispatch.

PYTHONPATH=daemon python3.14 deploy/wifi_interop.py [--library /path/libcdtls.dylib]
PYTHONPATH=daemon python3.14 deploy/wifi_interop.py --requests /path/swift-requests.json
Requests file: same {cases:[{request,payload}]} schema as protocol/owner-request-fixtures.json.
Only the public ownership fixture key is accepted; no device or system bus is used.
The fixed fixture challenge is injected ONLY here, after a real temporary mTLS handshake.
"""
import argparse
import asyncio
import ctypes
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cooldeckd.ble import Peripheral
from cooldeckd.bus import BackendError
from cooldeckd.ownership import b64, certificate, fingerprint, private_key
from ownership_interop import BOARD, KEY, MemoryPeer, TemporaryBoard, client_context, public_credential


def signed_request(credential, challenge, epoch, operation, parameters, request_id=2, *, overrides=None, signer=None):
    der, key_der = credential
    payload = {"version": 1, "board_id": BOARD, "operation": operation, "challenge": challenge,
               "epoch": epoch, "request_id": request_id, "certificate_sha256": fingerprint(der),
               "parameters": parameters}
    payload.update(overrides or {})
    protected = b64(b'{"alg":"ES256","typ":"cooldeck-owner-request+jws"}')
    encoded = b64(json.dumps(payload, separators=(",", ":"), allow_nan=False).encode())
    signing = (protected + "." + encoded).encode("ascii")
    if signer is None:
        key = private_key(key_der, certificate(der, "owner"))
        r, s = utils.decode_dss_signature(key.sign(signing, ec.ECDSA(hashes.SHA256())))
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        signature = signer(key_der, signing)
    return {"version": 1, "id": request_id, "operation": operation,
            "proof": signing.decode("ascii") + "." + b64(signature)}


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library")
    parser.add_argument("--requests", type=Path)
    args = parser.parse_args()
    source = args.requests or Path(__file__).resolve().parents[1] / "protocol" / "owner-request-fixtures.json"
    cases = [case for case in json.loads(source.read_bytes())["cases"]
             if case["request"]["operation"].startswith("wifi.")]
    assert cases
    signer = None
    if args.library:
        library = ctypes.CDLL(args.library)
        library.cd_identity_sign.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                             ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        library.cd_identity_sign.restype = ctypes.c_int
        def signer(key, data):
            signature = ctypes.create_string_buffer(64)
            if library.cd_identity_sign(key, len(key), data, len(data), signature) != 1:
                raise RuntimeError("C signature failed")
            return signature.raw
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "daemon" / "tests"))
    from test_backends import WiFiBus
    from test_saved_wifi import SavedBus
    owner = public_credential("owner")
    with TemporaryBoard() as board:
        board.store.replace("owner.enroll", 0, owner[0])
        for case in cases:
            pin = board.store.board_der
            peer = MemoryPeer(board.session(), client_context(pin, owner), pin)
            peer.session.challenge = case["payload"]["challenge"]
            peer.status()
            request = case["request"]
            if signer is not None:
                payload = case["payload"]
                request = signed_request(owner, peer.session.challenge, 1, request["operation"],
                                         payload["parameters"], signer=signer)
            bus = SavedBus() if request["operation"] in ("wifi.saved", "wifi.forget") else WiFiBus()
            bus.bus = SimpleNamespace(connected=False)
            app = Peripheral(bus, BOARD, KEY, "/adapter", board.store)
            app.session = peer.session
            accepted = peer.send(request)
            result = await app.wifi_response(peer.session, accepted)
            decoded = peer.response(result)
            assert decoded["ok"] and decoded["authorization"] == "owner"
            assert decoded["operation"] == request["operation"] and decoded["id"] == 2
            effects = {"wifi.scan": 1, "wifi.join": 1, "wifi.saved": 0, "wifi.forget": 2}[request["operation"]]
            assert bus.effects == effects
            if request["operation"] == "wifi.join":
                assert decoded["join"]["outcome"] == "connected"
                assert decoded["join"]["error"] is None
            elif request["operation"] == "wifi.forget":
                assert decoded["forget"]["outcome"] == "forgotten"
                assert decoded["forget"]["profile_absent"] and decoded["forget"]["active_absent"]
            elif request["operation"] == "wifi.saved":
                assert len(decoded["saved"]["profiles"]) == 2
            try:
                peer.send(request)
            except BackendError:
                pass
            else:
                raise AssertionError("replay accepted")
            assert bus.effects == effects
    print(json.dumps({"owner_tls": "verified", "signed_wifi_cases": len(cases),
                      "replay": "rejected", "network": "isolated-service-model"}))


if __name__ == "__main__":
    asyncio.run(main())
