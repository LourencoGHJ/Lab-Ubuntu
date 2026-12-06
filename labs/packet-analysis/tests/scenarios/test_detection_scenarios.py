#!/usr/bin/env python3

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from pcap_analyzer import detect_suspicious_activity


def make_tcp_packet(
    src,
    dst,
    src_port,
    dst_port,
    syn=False,
    ack=False,
    reset=False,
):
    return {
        "ip.src": src,
        "ip.dst": dst,
        "tcp.srcport": str(src_port),
        "tcp.dstport": str(dst_port),
        "tcp.flags.syn": str(syn),
        "tcp.flags.ack": str(ack),
        "tcp.flags.reset": str(reset),
    }


class TestDetectionScenarios(unittest.TestCase):

    def test_scenario_a_normal_traffic(self):
        packets = [
            make_tcp_packet(
                "172.18.0.3", "172.18.0.2",
                39056, 80, syn=True
            ),
            make_tcp_packet(
                "172.18.0.2", "172.18.0.3",
                80, 39056, syn=True, ack=True
            ),
            make_tcp_packet(
                "172.18.0.3", "172.18.0.2",
                39056, 80, ack=True
            ),
        ]

        result = detect_suspicious_activity(packets)

        self.assertEqual(result["statistics"]["initial_syn_attempts"], 1)
        self.assertEqual(result["alert_count"], 0)

    def test_scenario_b_repeated_syn(self):
        packets = [
            make_tcp_packet(
                "10.0.0.10", "10.0.0.20",
                40000 + i, 22, syn=True
            )
            for i in range(10)
        ]

        result = detect_suspicious_activity(packets)

        self.assertEqual(result["statistics"]["initial_syn_attempts"], 10)
        self.assertEqual(result["alert_count"], 1)
        self.assertEqual(
            result["alerts"][0]["type"],
            "repeated_syn_attempts"
        )

    def test_scenario_c_multiple_ports(self):
        packets = [
            make_tcp_packet(
                "10.0.0.10", "10.0.0.20",
                40000 + port, port, syn=True
            )
            for port in range(1, 11)
        ]

        result = detect_suspicious_activity(packets)

        self.assertEqual(result["statistics"]["initial_syn_attempts"], 10)
        self.assertTrue(
            any(
                alert["type"] == "multiple_destination_ports"
                for alert in result["alerts"]
            )
        )

    def test_scenario_d_multiple_destinations(self):
        packets = [
            make_tcp_packet(
                "10.0.0.10", f"10.0.1.{i}",
                40000 + i, 443, syn=True
            )
            for i in range(1, 11)
        ]

        result = detect_suspicious_activity(packets)

        self.assertTrue(
            any(
                alert["type"] == "multiple_destination_ips"
                for alert in result["alerts"]
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
