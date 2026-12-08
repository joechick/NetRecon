
# NetRecon - Automated Unit Tests
# Author: Jennifer Kinsey

import unittest
import ipaddress
import tempfile
import json
import csv

from pathlib import Path
from unittest.mock import patch

from netrecon import (
    identify_service,
    assess_risk,
    scan_port,
    detect_service,
    get_target,
    get_ports,
    export_csv,
    export_json
)


class TestNetRecon(unittest.TestCase):

    def setUp(self):
        self.target = ipaddress.ip_address("127.0.0.1")

        self.no_detection = {
            "observed_service": "Not detected",
            "http_status": None,
            "server_header": None,
            "detection_method": None
        }

        self.http_detection = {
            "observed_service": "HTTP",
            "http_status": 200,
            "server_header": "TestServer",
            "detection_method": "HTTP HEAD response"
        }

    def test_identify_http(self):
        self.assertEqual(identify_service(80), "HTTP")

    def test_identify_https(self):
        self.assertEqual(identify_service(443), "HTTPS")

    def test_identify_ssh(self):
        self.assertEqual(identify_service(22), "SSH")

    def test_unknown_service(self):
        self.assertEqual(identify_service(12345), "Unknown")

    def test_closed_port_assessment(self):
        result = assess_risk(
            80, "CLOSED", self.no_detection
        )
        self.assertIsNone(result)

    def test_ftp_review_priority(self):
        result = assess_risk(
            21, "OPEN", self.no_detection
        )
        self.assertEqual(result["risk"], "HIGH")

    def test_ssh_review_priority(self):
        result = assess_risk(
            22, "OPEN", self.no_detection
        )
        self.assertEqual(result["risk"], "LOW")

    def test_unknown_port_assessment(self):
        result = assess_risk(
            12345, "OPEN", self.no_detection
        )
        self.assertEqual(result["risk"], "INFO")

    def test_observed_http_assessment(self):
        result = assess_risk(
            12345, "OPEN", self.http_detection
        )
        self.assertEqual(result["risk"], "MEDIUM")
        self.assertEqual(
            result["basis"], "Observed HTTP response"
        )

    def test_closed_port_service_detection(self):
        result = detect_service(
            self.target, 8080, "CLOSED"
        )
        self.assertEqual(
            result["observed_service"], "Not detected"
        )

    def test_non_loopback_blocked(self):
        target = ipaddress.ip_address("192.0.2.1")
        self.assertEqual(
            scan_port(target, 80), "BLOCKED"
        )

    @patch("builtins.input", return_value="127.0.0.1")
    def test_valid_target(self, mock_input):
        result = get_target()
        self.assertEqual(result, self.target)

    @patch(
        "builtins.input",
        side_effect=["invalid", "127.0.0.1"]
    )
    def test_invalid_target(self, mock_input):
        result = get_target()
        self.assertEqual(result, self.target)

    @patch(
        "builtins.input",
        side_effect=["2", "443,80,80,22"]
    )
    def test_custom_port_sorting(self, mock_input):
        result = get_ports()
        self.assertEqual(result, [22, 80, 443])

    @patch(
        "builtins.input",
        side_effect=["2", "70000", "2", "8080"]
    )
    def test_invalid_port_number(self, mock_input):
        result = get_ports()
        self.assertEqual(result, [8080])

    @patch("builtins.input", return_value="1")
    def test_common_ports(self, mock_input):
        result = get_ports()
        self.assertIn(80, result)
        self.assertIn(443, result)
        self.assertIn(22, result)

    def test_json_export(self):
        report = {
            "tool": "NetRecon",
            "version": "0.7.0",
            "target": "127.0.0.1"
        }

        with tempfile.TemporaryDirectory() as folder:
            filepath = Path(folder) / "test_report.json"

            export_json(report, filepath)

            self.assertTrue(filepath.exists())

            with open(filepath, encoding="utf-8") as file:
                saved_report = json.load(file)

            self.assertEqual(saved_report, report)

    def test_csv_export(self):
        report = {
            "timestamp": "2026-12-08T00:00:00+00:00",
            "target": "127.0.0.1",
            "results": [
                {
                    "port": 8080,
                    "status": "OPEN",
                    "service": "Alternate HTTP",
                    "detection": self.http_detection,
                    "assessment": assess_risk(
                        8080, "OPEN", self.http_detection
                    )
                }
            ]
        }

        with tempfile.TemporaryDirectory() as folder:
            filepath = Path(folder) / "test_report.csv"

            export_csv(report, filepath)

            self.assertTrue(filepath.exists())

            with open(
                filepath, newline="", encoding="utf-8"
            ) as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["port"], "8080")
            self.assertEqual(rows[0]["status"], "OPEN")
            self.assertEqual(
                rows[0]["observed_service"], "HTTP"
            )
            self.assertEqual(
                rows[0]["review_priority"], "MEDIUM"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
