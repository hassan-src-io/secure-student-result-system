import json
import socket
import ssl
import threading
import unittest
from unittest import mock

from helpers import PASSWORDS, SystemTest
import security
import server
import sql_injection_lab as lab
from client import Connection


class Tap:
    """A relay that records the bytes on the wire, as Wireshark would."""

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
    def start(self, lab_v1=False):
        with mock.patch.object(server, "UNNEEDED_PORTS", {0: b"SRS debug console\n"}):
            servers = server.build_servers(self.service, self.data, "127.0.0.1", 0, lab_v1)
        for item in servers:
            item.start()
            self.addCleanup(item.stop)
        self.cert = self.data / "keys" / security.TLS_CERT
        return servers

    def connect(self, port, cert=None):
        connection = Connection("127.0.0.1", port, cert)
        self.addCleanup(connection.close)
        return connection

    def capture(self, lab_v1):
        port = self.start(lab_v1)[0].port
        tap = Tap(port)
        self.addCleanup(tap.listener.close)
        connection = Connection("127.0.0.1", tap.port, None if lab_v1 else self.cert)
        self.assertTrue(connection.request(
            "login", username="s.ahmed", password=PASSWORDS["s.ahmed"])["ok"])
        self.assertEqual(connection.request("view_results")["results"][0]["total"], 83)
        connection.close()
        return bytes(tap.seen)

    def test_plain_capture_shows_password_and_marks(self):
        seen = self.capture(lab_v1=True)
        self.assertIn(PASSWORDS["s.ahmed"].encode(), seen)
        self.assertIn(b'"midterm": 25', seen)

    def test_tls_capture_shows_neither(self):
        seen = self.capture(lab_v1=False)
        self.assertGreater(len(seen), 1000)
        for secret in (PASSWORDS["s.ahmed"].encode(), b"s.ahmed", b"midterm", b"STU-"):
            self.assertNotIn(secret, seen)

    def test_hardened_server_has_one_port_and_lab_has_more(self):
        self.assertEqual(len(self.start(lab_v1=False)), 1)
        ports = self.start(lab_v1=True)
        self.assertEqual(len(ports), 2)
        with socket.create_connection(("127.0.0.1", ports[1].port), timeout=5) as conn:
            self.assertIn(b"debug", conn.recv(100))

    def test_plain_client_and_foreign_certificate_are_refused(self):
        port = self.start()[0].port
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
        port = self.start(lab_v1=True)[0].port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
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

    def test_v1_actions_exist_only_in_lab_mode(self):
        plain = self.connect(self.start(lab_v1=True)[0].port)
        self.assertEqual(len(plain.request("v1_search", student=lab.PAYLOAD)["rows"]), 4)
        self.assertEqual(
            plain.request("v1_login", username="admin", password=lab.PAYLOAD)["user"]["role"], "admin")
        self.assertIn("error", plain.request("v1_search", student="'"))
        port = self.start()[0].port
        secure = self.connect(port, self.cert)
        self.assertFalse(secure.request("v1_search", student=lab.PAYLOAD)["ok"])

    def test_v1_leaks_and_v2_does_not(self):
        conn = lab.lab_database()
        self.addCleanup(conn.close)
        self.assertEqual(len(lab.v1_vulnerable_search(conn, lab.PAYLOAD)), 4)
        self.assertEqual(lab.v2_secure_search(conn, lab.PAYLOAD), [])
        self.assertEqual(len(lab.v2_secure_search(conn, "s.ahmed")), 2)
        self.assertIsNotNone(lab.v1_vulnerable_login(conn, "admin", lab.PAYLOAD))
        self.assertIsNone(lab.v2_secure_login(conn, "admin", lab.PAYLOAD))
        self.assertIsNotNone(lab.v2_secure_login(conn, "admin", "plain-admin-pw"))

    def test_lab_mode_only_on_private_addresses(self):
        for host in ("127.0.0.1", "localhost", "192.168.56.10"):
            self.assertTrue(server.is_lab_address(host))
        for host in ("0.0.0.0", "8.8.8.8", "example.com"):
            self.assertFalse(server.is_lab_address(host))


if __name__ == "__main__":
    unittest.main()
