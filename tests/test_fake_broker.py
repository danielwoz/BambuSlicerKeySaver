"""Loopback-only TLS/MQTT regression tests; no vendor plugin or keys required."""
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest


DRIVER = sys.argv.pop(1)


def packet(kind, body):
    size = len(body)
    header = bytearray([kind])
    while True:
        digit = size % 128
        size //= 128
        header.append(digit | (128 if size else 0))
        if not size:
            return bytes(header) + body


def string(value):
    value = value.encode()
    return len(value).to_bytes(2, "big") + value


def read_packet(sock):
    def exact(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise EOFError("peer closed")
            data += chunk
        return data
    kind = exact(1)[0]
    size, scale = 0, 1
    while True:
        digit = exact(1)[0]
        size += (digit & 127) * scale
        if not digit & 128:
            break
        scale *= 128
    return kind, exact(size)


class FakeBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.cert = Path(self.temp.name) / "test-peer.pem"
        self.proc = subprocess.Popen([DRIVER, str(self.cert)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.port = int(self.proc.stdout.readline())

    def tearDown(self):
        self.proc.communicate("stop\n", timeout=5)
        self.assertEqual(self.proc.returncode, 0)
        self.temp.cleanup()

    def connect(self, trusted=True, hostname="TESTSERIAL"):
        ctx = ssl.create_default_context(cafile=str(self.cert) if trusted else None)
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        try:
            return ctx.wrap_socket(raw, server_hostname=hostname)
        except Exception:
            raw.close()
            raise

    def test_untrusted_peer_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.connect(trusted=False)

    def test_wrong_identity_is_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.connect(hostname="another-printer")

    def test_modern_provisioning_and_qos1_reply(self):
        with self.connect() as sock:
            sock.sendall(packet(0x10, string("MQTT") + b"\x04\x02\x00\x3c" + string("test")))
            self.assertEqual(read_packet(sock), (0x20, b"\x00\x00"))
            sock.sendall(packet(0x82, b"\x00\x01" + string("device/TESTSERIAL/report") + b"\x00"))
            self.assertEqual(read_packet(sock), (0x90, b"\x00\x01\x00"))
            kind, body = read_packet(sock)
            self.assertEqual(kind, 0x30)
            offset = 2 + int.from_bytes(body[:2], "big")
            self.assertEqual(json.loads(body[offset:])["print"]["sec_link"], 1)
            request = {"security": {"command": "app_cert_install", "sequence_id": "42"}}
            sock.sendall(packet(0x32, string("device/TESTSERIAL/request") + b"\x00\x02" + json.dumps(request).encode()))
            kind, body = read_packet(sock)
            self.assertEqual(kind, 0x30)
            offset = 2 + int.from_bytes(body[:2], "big")
            reply = json.loads(body[offset:])["security"]
            self.assertEqual(reply["sequence_id"], "42")
            self.assertEqual(reply["result"], "SUCCESS")
            self.assertEqual(reply["printer_cert"], self.cert.read_text())
            self.assertEqual(read_packet(sock), (0x40, b"\x00\x02"))
            sock.sendall(packet(0xE0, b""))


if __name__ == "__main__":
    unittest.main()
