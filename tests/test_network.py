import json
import socket
import ssl
import threading
import unittest

from helpers import PASSWORDS, SystemTest
import security
import sql_injection_lab as lab
from client import Connection
from server import ResultServer


class Tap:
    """A relay that records the bytes sent over the network."""

    def __init__(self, target_port):
        self.seen = bytearray()
        self.target = target_port
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        near, _ = self.listener.accept()
        far = socket.create_connection(("127.0.0.1", self.target))
        for source, sink in ((near, far), (far, near)):
            threading.Thread(target=self._copy, args=(source, sink), daemon=True).start()

    def _copy(self, source, sink):
        try:
            while data := source.recv(4096):
                self.seen += data
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            source.close()


class NetworkTest(SystemTest):
    def start(self):
        tls = security.server_tls_context(self.data / "keys")
        server = ResultServer(self.service, "127.0.0.1", 0, tls)
        server.start()
        self.addCleanup(server.stop)
        self.cert = self.data / "keys" / security.TLS_CERT
        return server.port

    def connect(self, port):
        connection = Connection("127.0.0.1", port, self.cert)
        self.addCleanup(connection.close)
        return connection

    def test_traffic_is_unreadable(self):
        tap = Tap(self.start())
        self.addCleanup(tap.listener.close)
        connection = self.connect(tap.port)
        self.assertTrue(connection.request(
            "login", username="s.ahmed", password=PASSWORDS["s.ahmed"])["ok"])
        self.assertEqual(connection.request("view_results")["results"][0]["total"], 83)
        self.assertGreater(len(tap.seen), 1000)
        for secret in (PASSWORDS["s.ahmed"].encode(), b"s.ahmed", b"midterm", b"STU-"):
            self.assertNotIn(secret, bytes(tap.seen))

    def test_plain_client_and_foreign_certificate_are_refused(self):
        port = self.start()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(b'{"action": "login"}\n')
            try:
                answer = conn.recv(1000)
            except ConnectionError:
                answer = b""
            self.assertNotIn(b"{", answer)
        other = self.data / "other"
        other.mkdir()
        security._generate_tls_certificate(other, ())
        with self.assertRaises(ssl.SSLCertVerificationError):
            Connection("127.0.0.1", port, other / security.TLS_CERT)

    def test_bad_input_does_not_break_the_server(self):
        port = self.start()
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        with security.client_tls_context(self.cert).wrap_socket(
                raw, server_hostname="127.0.0.1") as conn:
            reader = conn.makefile("rb")
            for junk in (b"\xff\xfe", b"[]", b"5", b'{"action": 1}', b'{"action": "nope"}',
                         b'{"action": "login", "username": "a", "password": "\\ud800"}',
                         b'{"action": "\\ud800"}', b'{"action": "login", "username": "\\ud800"}',
                         b"[" * 9000):
                conn.sendall(junk + b"\n")
                self.assertFalse(json.loads(reader.readline())["ok"], junk[:60])
            conn.sendall(b"x" * 20000 + b"\n")
            self.assertIn("too large", json.loads(reader.readline())["error"])
        self.assertTrue(self.connect(port).request(
            "login", username="s.noor", password=PASSWORDS["s.noor"])["ok"])

    def test_weak_v1_is_not_reachable_on_the_server(self):
        connection = self.connect(self.start())
        for action in ("v1_search", "v1_login"):
            self.assertFalse(connection.request(action, student=lab.PAYLOAD)["ok"])

    def test_v1_leaks_and_v2_does_not(self):
        conn = lab.lab_database()
        self.addCleanup(conn.close)
        self.assertEqual(len(lab.v1_vulnerable_search(conn, lab.PAYLOAD)), 4)
        self.assertEqual(lab.v2_secure_search(conn, lab.PAYLOAD), [])
        self.assertEqual(len(lab.v2_secure_search(conn, "s.ahmed")), 2)
        self.assertIsNotNone(lab.v1_vulnerable_login(conn, "admin", lab.PAYLOAD))
        self.assertIsNone(lab.v2_secure_login(conn, "admin", lab.PAYLOAD))
        self.assertIsNotNone(lab.v2_secure_login(conn, "admin", "plain-admin-pw"))


if __name__ == "__main__":
    unittest.main()
