"""Real temporary state and TLS peers; no host networking or production credentials."""
import json
import multiprocessing
import os
from pathlib import Path
import ssl
import sys
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from cooldeckd.bus import BackendError
from cooldeckd.ownership import (MAX_EPOCH, OwnerStore, b64, certificate, fingerprint, generate_identity,
                                 prepare_state, private_key, verify_proof)
from cooldeckd.secure import SecureSession, server_context

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy"))
from ownership_interop import (BOARD, KEY, MemoryPeer, TemporaryBoard, client_context,
                               proof_request, public_credential, public_vectors)


def claim_competitor(directory, der, start, results):
    store = OwnerStore(directory, BOARD)
    start.wait(10)
    try:
        results.put(("committed", store.replace("owner.enroll", 0, der)))
    except BackendError as error:
        results.put(("rejected", error.code))


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.board = TemporaryBoard()
        self.addCleanup(self.board.close)
        self.first = public_credential("owner")
        self.second = public_credential("replacement")

    def test_shared_cross_language_vectors_bind_exact_keys(self):
        vectors = public_vectors()
        public_credential("board")
        for operation, credential, epoch in (("owner.enroll", self.first, 0),
                                               ("owner.recover", self.second, 1)):
            request = vectors["proofs"][operation]["request"]
            der = verify_proof(request, vectors["challenge"], vectors["board_id"], epoch)
            self.assertEqual(der, credential[0])
            self.board.store.replace(operation, epoch, der)
        self.assertEqual(self.board.store.current(), (2, self.second[0]))

    def bootstrap(self):
        peer = MemoryPeer(self.board.session(), client_context())
        peer.status()
        return peer

    def bind(self, peer, credential, epoch, operation="owner.enroll"):
        request = peer.send(proof_request(credential, peer.session.challenge, epoch, operation))
        return peer.response(peer.session.bind_owner(request))

    def owner(self, credential):
        pin = self.board.store.board_der
        return MemoryPeer(self.board.session(), client_context(pin, credential), pin)

    def test_enrollment_lost_reply_restart_and_recovery_revoke_old_authority(self):
        first = self.bootstrap()
        request = first.send(proof_request(self.first, first.session.challenge, 0))
        first.session.bind_owner(request)  # Commit with no response delivered.
        self.board.store = OwnerStore(self.board.state_directory, BOARD)
        old = self.owner(self.first)
        self.assertEqual(old.status()["ownership"]["epoch"], 1)
        recovery = self.bootstrap()
        self.assertEqual(self.bind(recovery, self.second, 1, "owner.recover")["epoch"], 2)
        with self.assertRaises(BackendError):
            old.status(2)
        with self.assertRaises((BackendError, ssl.SSLError)):
            self.owner(self.first)
        self.assertEqual(self.owner(self.second).status()["authorization"], "owner")

    def test_owner_cannot_enroll_or_recover_and_bootstrap_has_no_management(self):
        self.bind(self.bootstrap(), self.first, 0)
        owner = self.owner(self.first)
        owner.status()
        with self.assertRaises(BackendError):
            owner.send(proof_request(self.second, owner.session.challenge, 1, "owner.recover"))
        bootstrap = self.bootstrap()
        with self.assertRaises(BackendError):
            bootstrap.send({"version": 1, "id": 2, "operation": "wifi-join"})
        self.assertEqual(self.board.store.current(), (1, self.first[0]))

    def test_missing_owner_wrong_pin_and_stale_handshake_snapshot_reject(self):
        self.bind(self.bootstrap(), self.first, 0)
        pin = self.board.store.board_der
        with self.assertRaises((BackendError, ssl.SSLError)):
            MemoryPeer(self.board.session(), client_context(pin), pin)
        wrong_pin, _ = generate_identity("wrong-board", "board")
        with self.assertRaises((BackendError, ssl.SSLError)):
            MemoryPeer(self.board.session(), client_context(wrong_pin, self.first), wrong_pin)
        context = server_context(BOARD, KEY, self.board.store)
        self.board.store.replace("owner.recover", 1, self.second[0])
        stale = SecureSession(context, self.board.store)
        with self.assertRaises(BackendError):
            MemoryPeer(stale, client_context(pin, self.first), pin)

    def test_every_signed_binding_and_boolean_epoch_reject_without_effects(self):
        changes = ({"board_id": "f" * 32}, {"action": "owner.recover"},
                   {"challenge": b64(bytes(32))}, {"epoch": True}, {"epoch": 1},
                   {"request_id": 9}, {"certificate_sha256": "0" * 64}, {"version": True})
        for change in changes:
            with self.subTest(change=change):
                peer = self.bootstrap()
                # Overrides are applied inside the signed payload, not the envelope.
                payload_epoch = change.get("epoch", 0)
                payload_id = change.get("request_id", 2)
                overrides = {key: value for key, value in change.items() if key not in {"epoch", "request_id", "challenge"}}
                request = proof_request(self.first, change.get("challenge", peer.session.challenge), payload_epoch,
                                        request_id=payload_id, **overrides)
                request["id"] = 2
                request = peer.send(request)
                with self.assertRaises(BackendError):
                    peer.session.bind_owner(request)
                self.assertEqual(self.board.store.current(), (0, None))

    def test_malformed_compact_proofs_wrong_key_and_cross_session_replay(self):
        source = self.bootstrap()
        valid = proof_request(self.first, source.session.challenge, 0)
        header, payload, signature = valid["proof"].split(".")
        malformed = (header + "=." + payload + "." + signature,
                     header + "." + payload + "." + b64(bytes(63)),
                     b64(b'{"alg":"ES256","alg":"ES256","typ":"cooldeck-owner-proof+jws"}') + "." + payload + "." + signature,
                     header + "." + b64(b'{"version":1,"version":1}') + "." + signature,
                     valid["proof"] + ".extra", "x" * 4097)
        for proof in malformed:
            with self.subTest(size=len(proof)):
                peer = self.bootstrap()
                request = peer.send(dict(valid, proof=proof))
                with self.assertRaises(BackendError):
                    peer.session.bind_owner(request)
        other = self.bootstrap()
        request = other.send(valid)
        with self.assertRaises(BackendError):
            other.session.bind_owner(request)
        request = proof_request(self.second, source.session.challenge, 0, certificate_sha256=fingerprint(self.first[0]))
        request["owner_certificate"] = b64(self.first[0])
        with self.assertRaises(BackendError):
            source.session.bind_owner(source.send(request))
        self.assertEqual(self.board.store.current(), (0, None))

    def test_self_signature_trailing_der_role_and_key_match_are_verified(self):
        der, key = self.first
        bad_signature = der[:-1] + bytes([der[-1] ^ 1])
        for malformed, role in ((bad_signature, "owner"), (der + b"x", "owner"), (der, "board")):
            with self.subTest(role=role, size=len(malformed)):
                with self.assertRaises(BackendError):
                    certificate(malformed, role)
        with self.assertRaises(BackendError):
            private_key(self.second[1], certificate(der, "owner"))
        # A new self-signed certificate containing the old key is not the pinned DER.
        original = certificate(der, "owner")
        signing_key = private_key(key, original)
        builder = (x509.CertificateBuilder().subject_name(original.subject).issuer_name(original.issuer)
                   .public_key(signing_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(original.not_valid_before_utc).not_valid_after(original.not_valid_after_utc))
        for extension in original.extensions:
            builder = builder.add_extension(extension.value, extension.critical)
        alternative = builder.sign(signing_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        self.board.store.replace("owner.enroll", 0, der)
        with self.assertRaises((BackendError, ssl.SSLError)):
            self.owner((alternative, key))

    def test_competing_processes_commit_exactly_one_claim(self):
        context = multiprocessing.get_context("spawn")
        start, results = context.Event(), context.Queue()
        workers = [context.Process(target=claim_competitor,
                   args=(str(self.board.state_directory), credential[0], start, results))
                   for credential in (self.first, self.second)]
        try:
            for worker in workers:
                worker.start()
            start.set()
            outcomes = [results.get(timeout=20) for _ in workers]
            for worker in workers:
                worker.join(20)
                self.assertEqual(worker.exitcode, 0)
            self.assertEqual(sorted(item[0] for item in outcomes), ["committed", "rejected"])
            epoch, leaf = self.board.store.current()
            self.assertEqual(epoch, 1)
            self.assertIn(leaf, (self.first[0], self.second[0]))
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join()
            results.close()

    def test_stale_recovery_same_leaf_and_epoch_exhaustion_have_no_effects(self):
        self.board.store.replace("owner.enroll", 0, self.first[0])
        for operation, epoch, leaf in (("owner.enroll", 1, self.second[0]),
                                       ("owner.recover", 0, self.second[0]),
                                       ("owner.recover", 1, self.first[0])):
            with self.assertRaises(BackendError):
                self.board.store.replace(operation, epoch, leaf)
            self.assertEqual(self.board.store.current(), (1, self.first[0]))
        path = self.board.state_directory / "ownership.json"
        record = json.loads(path.read_bytes())
        record["epoch"] = MAX_EPOCH
        path.write_text(json.dumps(record))
        with self.assertRaises(BackendError):
            self.board.store.replace("owner.recover", MAX_EPOCH, self.second[0])
        self.assertEqual(self.board.store.current(), (MAX_EPOCH, self.first[0]))

    def test_bad_permissions_symlink_partial_prepare_and_corruption_fail_closed(self):
        with self.assertRaises(BackendError):
            prepare_state(self.board.state_directory, self.board.directory / "bootstrap.json", "prepare-owner-state")
        partial = self.board.directory / "partial"
        partial.mkdir(mode=0o700)
        with self.assertRaises(BackendError):
            prepare_state(partial, self.board.directory / "bootstrap.json", "prepare-owner-state")
        with self.assertRaises(BackendError):
            OwnerStore(partial, BOARD)
        path = self.board.state_directory / "ownership.json"
        path.chmod(0o644)
        with self.assertRaises(BackendError):
            OwnerStore(self.board.state_directory, BOARD)
        path.chmod(0o600)
        saved = path.read_bytes()
        path.unlink()
        target = self.board.directory / "redirected.json"
        target.write_bytes(saved)
        target.chmod(0o600)
        path.symlink_to(target)
        with self.assertRaises(BackendError):
            OwnerStore(self.board.state_directory, BOARD)
        path.unlink()
        path.write_bytes(b'{"epoch":0}')
        path.chmod(0o600)
        with self.assertRaises(BackendError):
            self.board.store.current()
        with self.assertRaises(BackendError):
            self.board.session()

    def test_directory_fsync_failure_poison_fences_all_sessions_and_reload_recovers(self):
        one, two = self.bootstrap(), self.bootstrap()
        request = one.send(proof_request(self.first, one.session.challenge, 0))
        real_fsync = os.fsync
        def fail_directory(fd):
            import stat
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("injected directory durability failure")
            real_fsync(fd)
        with patch("cooldeckd.ownership.os.fsync", side_effect=fail_directory):
            with self.assertRaises(BackendError):
                one.session.bind_owner(request)
        with self.assertRaises(BackendError):
            two.status(2)
        with self.assertRaises(BackendError):
            self.board.session()
        self.board.store = OwnerStore(self.board.state_directory, BOARD)
        self.assertEqual(self.owner(self.first).status()["ownership"]["epoch"], 1)

    def test_file_fsync_failure_does_not_claim_or_continue_service(self):
        with patch("cooldeckd.ownership.os.fsync", side_effect=OSError("injected file failure")):
            with self.assertRaises(BackendError):
                self.board.store.replace("owner.enroll", 0, self.first[0])
        with self.assertRaises(BackendError):
            self.board.store.status(b64(bytes(32)))
        self.assertEqual(OwnerStore(self.board.state_directory, BOARD).current(), (0, None))

    def test_pipelined_binding_has_no_effects(self):
        peer = self.bootstrap()
        request = proof_request(self.first, peer.session.challenge, 0)
        peer.client.write(json.dumps(request).encode() + b'\n{"version":1,"id":3,"operation":"status"}\n')
        peer.transfer()
        with self.assertRaises(BackendError):
            peer.session.bind_owner(peer.session.request())
        self.assertEqual(self.board.store.current(), (0, None))


class IndicationTests(unittest.IsolatedAsyncioTestCase):
    async def test_commit_closes_only_after_final_confirmation(self):
        from types import SimpleNamespace
        from dbus_next import DBusError
        from cooldeckd.ble import Peripheral
        with TemporaryBoard() as board:
            credential = generate_identity("confirm-fixture", "owner")
            peer = MemoryPeer(board.session(), client_context())
            peer.status()
            request = peer.send(proof_request(credential, peer.session.challenge, 0))
            session = peer.session
            session.respond(session.bind_owner(request))
            app = Peripheral(SimpleNamespace(bus=SimpleNamespace(connected=False)), BOARD, KEY, "/adapter", board.store)
            app.session = session
            app.flush()
            with self.assertRaises(DBusError):
                app.rx.WriteValue(b"x", {})
            self.assertIs(app.session, session)
            while session.outgoing.pending:
                self.assertIs(app.session, session)
                app.tx.Confirm()
            # BIO empty is not delivery: final chunk is still awaiting Confirm.
            self.assertIs(app.session, session)
            self.assertIsNotNone(app.pending_since)
            app.tx.Confirm()
            self.assertIsNone(app.session)
            with self.assertRaises(BackendError):
                session.request()

    async def test_storage_fault_in_dispatch_terminates_service_without_success(self):
        from types import SimpleNamespace
        from cooldeckd.ble import Peripheral
        with TemporaryBoard() as board:
            credential = generate_identity("fault-fixture", "owner")
            peer = MemoryPeer(board.session(), client_context())
            peer.status()
            request = proof_request(credential, peer.session.challenge, 0)
            peer.client.write(json.dumps(request).encode() + b"\n")
            peer.transfer()
            app = Peripheral(SimpleNamespace(bus=SimpleNamespace(connected=False)), BOARD, KEY, "/adapter", board.store)
            app.session = peer.session
            with patch("cooldeckd.ownership.os.fsync", side_effect=OSError("injected persistence failure")):
                await app.respond(peer.session)
            self.assertTrue(app.done.is_set())
            self.assertIsNone(app.session)
            self.assertEqual(peer.session.outgoing.pending, 0)
            with self.assertRaises(BackendError):
                board.session()


if __name__ == "__main__":
    unittest.main()
