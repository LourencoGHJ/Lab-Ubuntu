import sys
import unittest

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pcap_analyzer import (
    analyze,
    detect_suspicious_activity,
    sha256_file,
)


PCAP = Path(__file__).resolve().parents[1] / "evidence" / "docker-http-traffic.pcap"


class TestPCAPAnalyzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.report = analyze(PCAP)

    def test_pcap_exists(self):
        self.assertTrue(PCAP.is_file())

    def test_packet_count(self):
        self.assertEqual(self.report["summary"]["total_packets"], 12)

    def test_total_bytes(self):
        self.assertEqual(self.report["summary"]["total_bytes"], 2004)

    def test_http_request(self):
        requests = self.report["http"]["requests"]
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["method"], "GET")
        self.assertEqual(requests[0]["uri"], "/")

    def test_http_response(self):
        responses = self.report["http"]["responses"]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["status_code"], "200")

    def test_source_ips(self):
        self.assertIn("172.18.0.3", self.report["source_ips"])
        self.assertIn("172.18.0.2", self.report["source_ips"])

    def test_destination_ips(self):
        self.assertIn("172.18.0.2", self.report["destination_ips"])
        self.assertIn("172.18.0.3", self.report["destination_ips"])

    def test_tcp_flows(self):
        self.assertEqual(len(self.report["flows"]), 2)

    def test_sha256(self):
        digest = sha256_file(PCAP)
        self.assertEqual(len(digest), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))

    def test_baseline_detection(self):
        detections = self.report["detections"]
        self.assertEqual(
            detections["statistics"]["initial_syn_attempts"], 1
        )
        self.assertEqual(detections["statistics"]["reset_packets"], 0)
        self.assertEqual(detections["alert_count"], 0)

    def test_repeated_syn_detection(self):
        rows = [
            {
                "ip.src": "10.0.0.10",
                "ip.dst": "10.0.0.20",
                "tcp.srcport": "40000",
                "tcp.dstport": "22",
                "tcp.flags.syn": "True",
                "tcp.flags.ack": "False",
                "tcp.flags.reset": "False",
            }
            for _ in range(10)
        ]

        result = detect_suspicious_activity(rows)
        self.assertEqual(result["alert_count"], 1)
        self.assertEqual(
            result["alerts"][0]["type"], "repeated_syn_attempts"
        )

    def test_multiple_ports_detection(self):
        rows = [
            {
                "ip.src": "10.0.0.10",
                "ip.dst": "10.0.0.20",
                "tcp.srcport": str(40000 + port),
                "tcp.dstport": str(port),
                "tcp.flags.syn": "True",
                "tcp.flags.ack": "False",
                "tcp.flags.reset": "False",
            }
            for port in range(1, 11)
        ]

        result = detect_suspicious_activity(rows)
        self.assertTrue(
            any(
                alert["type"] == "multiple_destination_ports"
                for alert in result["alerts"]
            )
        )

    def test_syn_ack_not_counted_as_initial_attempt(self):
        rows = [
            {
                "ip.src": "10.0.0.20",
                "ip.dst": "10.0.0.10",
                "tcp.srcport": "22",
                "tcp.dstport": "40000",
                "tcp.flags.syn": "True",
                "tcp.flags.ack": "True",
                "tcp.flags.reset": "False",
            }
        ]

        result = detect_suspicious_activity(rows)
        self.assertEqual(
            result["statistics"]["initial_syn_attempts"], 0
        )

    def test_reset_statistics(self):
        rows = [
            {
                "ip.src": "10.0.0.20",
                "ip.dst": "10.0.0.10",
                "tcp.srcport": "22",
                "tcp.dstport": "40000",
                "tcp.flags.syn": "False",
                "tcp.flags.ack": "False",
                "tcp.flags.reset": "True",
            }
        ]

        result = detect_suspicious_activity(rows)
        self.assertEqual(result["statistics"]["reset_packets"], 1)


if __name__ == "__main__":
    unittest.main()
