
# NetRecon - Automated Integration Tests
# Author: Jennifer Kinsey

import unittest
import ipaddress
import threading
import socket

from http.server import BaseHTTPRequestHandler, HTTPServer

from netrecon import (
    scan_port,
    identify_service,
    detect_service,
    assess_risk
)


class TestHTTPHandler(BaseHTTPRequestHandler):

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class TestNetReconIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.target = ipaddress.ip_address("127.0.0.1")

        cls.server = HTTPServer(
            ("127.0.0.1", 12345),
            TestHTTPHandler
        )

        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            daemon=True
        )

        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join()

    def test_live_open_port(self):
        status = scan_port(self.target, 12345)

        self.assertEqual(status, "OPEN")

    def test_live_closed_port(self):
        with socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        ) as reserved_socket:

            reserved_socket.bind(("127.0.0.1", 0))
            port = reserved_socket.getsockname()[1]

            status = scan_port(self.target, port)

            self.assertEqual(status, "CLOSED")

    def test_live_http_detection(self):
        status = scan_port(self.target, 12345)

        detection = detect_service(
            self.target, 12345, status
        )

        self.assertEqual(
            detection["observed_service"], "HTTP"
        )

        self.assertEqual(
            detection["http_status"], 200
        )

        self.assertIsNotNone(
            detection["server_header"]
        )

    def test_nonstandard_http_port(self):
        service = identify_service(12345)
        status = scan_port(self.target, 12345)

        detection = detect_service(
            self.target, 12345, status
        )

        self.assertEqual(service, "Unknown")

        self.assertEqual(
            detection["observed_service"], "HTTP"
        )

    def test_live_security_assessment(self):
        status = scan_port(self.target, 12345)

        detection = detect_service(
            self.target, 12345, status
        )

        assessment = assess_risk(
            12345, status, detection
        )

        self.assertEqual(
            assessment["risk"], "MEDIUM"
        )

        self.assertEqual(
            assessment["basis"],
            "Observed HTTP response"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
