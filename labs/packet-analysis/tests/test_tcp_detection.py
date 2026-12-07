import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tcp_detection import analyze_tcp_behavior


def packet(
    time, src, dst, sport, dport,
    syn=0, ack=0, rst=0, fin=0,
    seq=1000, ack_num=0, payload_len=0,
):
    return {
        "frame.time_epoch": str(time),
        "frame.number": str(int(time * 10) + 1),
        "ip.src": src,
        "ip.dst": dst,
        "tcp.srcport": str(sport),
        "tcp.dstport": str(dport),
        "tcp.seq_raw": str(seq),
        "tcp.ack_raw": str(ack_num),
        "tcp.len": str(payload_len),
        "tcp.flags.syn": str(syn),
        "tcp.flags.ack": str(ack),
        "tcp.flags.reset": str(rst),
        "tcp.flags.fin": str(fin),
    }


class TestTCPDetection(unittest.TestCase):
    def test_normal_three_way_handshake(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
        ]
        result = analyze_tcp_behavior(rows)
        stats = result["statistics"]
        self.assertEqual(stats["initial_syn_packets"], 1)
        self.assertEqual(stats["syn_ack_packets"], 1)
        self.assertEqual(stats["handshakes_completed"], 1)
        self.assertEqual(stats["handshakes_syn_only"], 0)

    def test_invalid_syn_ack_number_does_not_complete_handshake(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=999,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
        ]

        result = analyze_tcp_behavior(rows)
        self.assertEqual(result["statistics"]["handshakes_completed"], 0)

    def test_invalid_final_ack_does_not_complete_handshake(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=999,
            ),
        ]

        result = analyze_tcp_behavior(rows)
        self.assertEqual(result["statistics"]["handshakes_completed"], 0)

    def test_same_syn_sequence_is_counted_as_retransmission(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.5, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
        ]

        result = analyze_tcp_behavior(rows)
        stats = result["statistics"]

        self.assertEqual(stats["syn_retransmissions"], 1)
        self.assertEqual(stats["handshakes_syn_only"], 1)

    def test_complete_tcp_fin_shutdown_is_closed(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
            packet(
                2, "10.0.0.2", "10.0.0.1", 80, 50000,
                fin=1, ack=1, seq=501, ack_num=101,
            ),
            packet(
                2.1, "10.0.0.1", "10.0.0.2", 50000, 80,
                fin=1, ack=1, seq=101, ack_num=502,
            ),
            packet(
                2.2, "10.0.0.2", "10.0.0.1", 80, 50000,
                ack=1, seq=502, ack_num=102,
            ),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["connections_closed"], 1)
        self.assertEqual(result["connections"][0]["state"], "CLOSED")

    def test_single_fin_does_not_close_connection(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
            packet(
                2, "10.0.0.1", "10.0.0.2", 50000, 80,
                fin=1, ack=1, seq=101, ack_num=501,
            ),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["connections_closed"], 0)
        self.assertEqual(result["connections"][0]["state"], "FIN_WAIT")

    def test_rst_marks_connection_as_reset(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
            packet(
                2, "10.0.0.2", "10.0.0.1", 80, 50000,
                rst=1, seq=501, ack_num=101,
            ),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["connections_reset"], 1)
        self.assertEqual(result["connections"][0]["state"], "RESET")

    def test_syn_without_reply_is_incomplete_not_attack_proof(self):
        rows = [
            packet(1, "10.0.0.1", "10.0.0.2", 50000, 80, syn=1),
        ]
        result = analyze_tcp_behavior(rows)
        self.assertEqual(result["statistics"]["handshakes_syn_only"], 1)
        self.assertEqual(result["alert_count"], 0)
        self.assertIn("not proof", result["interpretation"])

    def test_syn_ack_without_observed_syn_is_not_completed(self):
        rows = [
            packet(1, "10.0.0.2", "10.0.0.1", 80, 50000, syn=1, ack=1),
        ]
        result = analyze_tcp_behavior(rows)
        self.assertEqual(result["statistics"]["syn_ack_packets"], 1)
        self.assertEqual(result["statistics"]["handshakes_completed"], 0)

    def test_repeated_syn_within_window(self):
        rows = [
            packet(i / 10, "10.0.0.1", "10.0.0.2", 40000 + i, 80, syn=1)
            for i in range(1, 11)
        ]
        result = analyze_tcp_behavior(rows)
        kinds = {alert["type"] for alert in result["alerts"]}
        self.assertIn("repeated_syn_burst", kinds)

    def test_repeated_syn_outside_window_does_not_trigger(self):
        rows = [
            packet(i * 2, "10.0.0.1", "10.0.0.2", 40000 + i, 80, syn=1)
            for i in range(10)
        ]
        result = analyze_tcp_behavior(rows, window_seconds=5)
        self.assertNotIn(
            "repeated_syn_burst",
            {alert["type"] for alert in result["alerts"]},
        )

    def test_multiple_ports_within_window(self):
        rows = [
            packet(i / 10, "10.0.0.1", "10.0.0.2", 40000 + i,
                   1000 + i, syn=1)
            for i in range(1, 11)
        ]
        result = analyze_tcp_behavior(rows)
        self.assertIn(
            "tcp_port_scan_pattern",
            {alert["type"] for alert in result["alerts"]},
        )

    def test_multiple_destinations_within_window(self):
        rows = [
            packet(i / 10, "10.0.0.1", f"10.0.1.{i}",
                   40000 + i, 80, syn=1)
            for i in range(1, 11)
        ]
        result = analyze_tcp_behavior(rows)
        self.assertIn(
            "tcp_destination_sweep_pattern",
            {alert["type"] for alert in result["alerts"]},
        )

    def test_rst_and_fin_counters(self):
        rows = [
            packet(1, "10.0.0.1", "10.0.0.2", 50000, 80, rst=1),
            packet(2, "10.0.0.1", "10.0.0.2", 50001, 80, fin=1),
        ]
        stats = analyze_tcp_behavior(rows)["statistics"]
        self.assertEqual(stats["rst_packets"], 1)
        self.assertEqual(stats["fin_packets"], 1)

    def test_invalid_window_rejected(self):
        with self.assertRaises(ValueError):
            analyze_tcp_behavior([], window_seconds=0)


    def test_same_four_tuple_creates_separate_generations(self):
        rows = [
            packet(1.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=100),
            packet(1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=500, ack_num=101),
            packet(1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=101, ack_num=501),

            packet(5.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=900),
            packet(5.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=1200, ack_num=901),
            packet(5.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=901, ack_num=1201),
        ]

        result = analyze_tcp_behavior(rows)
        stats = result["statistics"]

        self.assertEqual(stats["initial_syn_packets"], 2)
        self.assertEqual(stats["handshakes_completed"], 2)
        self.assertEqual(len(result["connections"]), 2)
        self.assertEqual(
            [item["generation"] for item in result["connections"]],
            [1, 2],
        )
        self.assertEqual(
            [item["state"] for item in result["connections"]],
            ["ESTABLISHED", "ESTABLISHED"],
        )

    def test_retransmitted_syn_does_not_create_new_generation(self):
        rows = [
            packet(1.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=100),
            packet(1.5, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=100),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["initial_syn_packets"], 1)
        self.assertEqual(result["statistics"]["syn_retransmissions"], 1)
        self.assertEqual(len(result["connections"]), 1)

    def test_new_syn_after_closed_connection_creates_generation(self):
        rows = [
            packet(1.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=100),
            packet(1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=500, ack_num=101),
            packet(1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=101, ack_num=501),
            packet(2.0, "10.0.0.2", "10.0.0.1", 80, 50000,
                   fin=1, ack=1, seq=501, ack_num=101),
            packet(2.1, "10.0.0.1", "10.0.0.2", 50000, 80,
                   fin=1, ack=1, seq=101, ack_num=502),
            packet(2.2, "10.0.0.2", "10.0.0.1", 80, 50000,
                   ack=1, seq=502, ack_num=102),

            packet(5.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=900),
            packet(5.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=1200, ack_num=901),
            packet(5.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=901, ack_num=1201),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["handshakes_completed"], 2)
        self.assertEqual(result["statistics"]["connections_closed"], 1)
        self.assertEqual(len(result["connections"]), 2)
        self.assertEqual(result["connections"][0]["state"], "CLOSED")
        self.assertEqual(result["connections"][1]["state"], "ESTABLISHED")

    def test_syn_without_sequence_is_not_counted_as_retransmission(self):
        rows = [
            packet(1.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=-1),
            packet(1.5, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=-1),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(result["statistics"]["syn_retransmissions"], 0)
        self.assertEqual(result["statistics"]["initial_syn_packets"], 2)
        self.assertEqual(len(result["connections"]), 2)


    def test_stale_rst_does_not_reset_reused_connection(self):
        rows = [
            # Generation 1: complete handshake.
            packet(1.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=100),
            packet(1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=500, ack_num=101),
            packet(1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=101, ack_num=501),

            # Generation 1: orderly shutdown.
            packet(2.0, "10.0.0.2", "10.0.0.1", 80, 50000,
                   fin=1, ack=1, seq=501, ack_num=101),
            packet(2.1, "10.0.0.1", "10.0.0.2", 50000, 80,
                   fin=1, ack=1, seq=101, ack_num=502),
            packet(2.2, "10.0.0.2", "10.0.0.1", 80, 50000,
                   ack=1, seq=502, ack_num=102),

            # Generation 2: same four-tuple, different sequence numbers.
            packet(5.0, "10.0.0.1", "10.0.0.2", 50000, 80,
                   syn=1, seq=900),
            packet(5.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                   syn=1, ack=1, seq=1200, ack_num=901),
            packet(5.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                   ack=1, seq=901, ack_num=1201),

            # Delayed RST belonging to generation 1.
            packet(6.0, "10.0.0.2", "10.0.0.1", 80, 50000,
                   rst=1, ack=1, seq=502, ack_num=102),
        ]

        result = analyze_tcp_behavior(rows)

        self.assertEqual(len(result["connections"]), 2)
        self.assertEqual(result["connections"][0]["state"], "CLOSED")
        self.assertEqual(
            result["connections"][1]["state"],
            "ESTABLISHED",
            "A stale RST from generation 1 must not reset generation 2",
        )
        self.assertEqual(result["statistics"]["connections_reset"], 0)


class TestRSTValidation(unittest.TestCase):
    """Validação adicional da associação de pacotes RST a ligações TCP."""

    def established_connection(self, client_isn=100, server_isn=500):
        return [
            packet(
                1.0, "10.0.0.10", "10.0.0.20", 45000, 80,
                syn=1, seq=client_isn,
            ),
            packet(
                1.1, "10.0.0.20", "10.0.0.10", 80, 45000,
                syn=1, ack=1, seq=server_isn,
                ack_num=(client_isn + 1) & 0xFFFFFFFF,
            ),
            packet(
                1.2, "10.0.0.10", "10.0.0.20", 45000, 80,
                ack=1,
                seq=(client_isn + 1) & 0xFFFFFFFF,
                ack_num=(server_isn + 1) & 0xFFFFFFFF,
            ),
        ]

    def test_rst_with_incompatible_sequence_is_ignored(self):
        rows = self.established_connection()

        rows.append(
            packet(
                1.3, "10.0.0.20", "10.0.0.10", 80, 45000,
                rst=1, ack=1, seq=10, ack_num=101,
            )
        )

        result = analyze_tcp_behavior(rows)

        assert result["statistics"]["connections_reset"] == 0
        assert result["connections"][0]["state"] == "ESTABLISHED"

    def test_rst_with_incompatible_acknowledgment_is_ignored(self):
        rows = self.established_connection()

        rows.append(
            packet(
                1.3, "10.0.0.20", "10.0.0.10", 80, 45000,
                rst=1, ack=1, seq=501, ack_num=10,
            )
        )

        result = analyze_tcp_behavior(rows)

        assert result["statistics"]["connections_reset"] == 0
        assert result["connections"][0]["state"] == "ESTABLISHED"

    def test_rst_without_ack_uses_sequence_validation(self):
        rows = self.established_connection()

        rows.append(
            packet(
                1.3, "10.0.0.20", "10.0.0.10", 80, 45000,
                rst=1, ack=0, seq=501,
            )
        )

        result = analyze_tcp_behavior(rows)

        assert result["statistics"]["connections_reset"] == 1
        assert result["connections"][0]["state"] == "RESET"

    def test_rst_sequence_numbers_wrap_around_32_bits(self):
        client_isn = 0xFFFFFFFE
        server_isn = 0xFFFFFFFF

        rows = self.established_connection(
            client_isn=client_isn,
            server_isn=server_isn,
        )

        rows.append(
            packet(
                1.3, "10.0.0.20", "10.0.0.10", 80, 45000,
                rst=1, ack=1,
                seq=0,
                ack_num=0xFFFFFFFF,
            )
        )

        result = analyze_tcp_behavior(rows)

        assert result["statistics"]["handshakes_completed"] == 1
        assert result["statistics"]["connections_reset"] == 1
        assert result["connections"][0]["state"] == "RESET"

if __name__ == "__main__":
    unittest.main()


class TestTCPPayloadTracking(unittest.TestCase):
    def established_handshake(self):
        return [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
        ]

    def test_client_to_server_payload(self):
        rows = self.established_handshake()
        rows.append(
            packet(
                1.3, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501, payload_len=120,
            )
        )

        connection = analyze_tcp_behavior(rows)["connections"][0]

        self.assertEqual(connection["client_payload_bytes"], 120)
        self.assertEqual(connection["client_payload_segments"], 1)
        self.assertEqual(connection["server_payload_bytes"], 0)
        self.assertEqual(connection["server_payload_segments"], 0)

    def test_server_to_client_payload(self):
        rows = self.established_handshake()
        rows.append(
            packet(
                1.3, "10.0.0.2", "10.0.0.1", 80, 50000,
                ack=1, seq=501, ack_num=101, payload_len=250,
            )
        )

        connection = analyze_tcp_behavior(rows)["connections"][0]

        self.assertEqual(connection["server_payload_bytes"], 250)
        self.assertEqual(connection["server_payload_segments"], 1)
        self.assertEqual(connection["client_payload_bytes"], 0)
        self.assertEqual(connection["client_payload_segments"], 0)

    def test_multiple_payload_segments_are_summed(self):
        rows = self.established_handshake()
        rows.extend([
            packet(
                1.3, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501, payload_len=100,
            ),
            packet(
                1.4, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=201, ack_num=501, payload_len=200,
            ),
        ])

        connection = analyze_tcp_behavior(rows)["connections"][0]

        self.assertEqual(connection["client_payload_bytes"], 300)
        self.assertEqual(connection["client_payload_segments"], 2)

    def test_ack_without_payload_is_not_counted(self):
        rows = self.established_handshake()
        rows.append(
            packet(
                1.3, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501, payload_len=0,
            )
        )

        connection = analyze_tcp_behavior(rows)["connections"][0]

        self.assertEqual(connection["client_payload_bytes"], 0)
        self.assertEqual(connection["client_payload_segments"], 0)

    def test_payload_before_completed_handshake_is_not_counted(self):
        rows = [
            packet(
                1, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=100, payload_len=90,
            ),
            packet(
                1.1, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=500, ack_num=101,
            ),
            packet(
                1.2, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=101, ack_num=501,
            ),
        ]

        connection = analyze_tcp_behavior(rows)["connections"][0]

        self.assertEqual(connection["client_payload_bytes"], 0)
        self.assertEqual(connection["client_payload_segments"], 0)


    def test_payload_is_ignored_when_generations_are_ambiguous(self):
        rows = self.established_handshake()

        # A second connection reuses the same 4-tuple with a new ISN.
        rows.append(
            packet(
                1.3, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=900,
            )
        )

        # Payload during the pending second handshake is ambiguous.
        rows.append(
            packet(
                1.4, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=901, ack_num=501, payload_len=200,
            )
        )

        result = analyze_tcp_behavior(rows)
        connections = result["connections"]

        self.assertEqual(len(connections), 2)

        for connection in connections:
            self.assertEqual(connection["client_payload_bytes"], 0)
            self.assertEqual(connection["client_payload_segments"], 0)
            self.assertEqual(connection["server_payload_bytes"], 0)
            self.assertEqual(connection["server_payload_segments"], 0)


    def test_payload_is_attributed_to_new_generation_after_reset(self):
        rows = self.established_handshake()

        # Reset the first established connection.
        rows.append(
            packet(
                1.3, "10.0.0.1", "10.0.0.2", 50000, 80,
                rst=1, ack=1, seq=101, ack_num=501,
            )
        )

        # Reuse the same 4-tuple with a different client ISN.
        rows.extend([
            packet(
                1.4, "10.0.0.1", "10.0.0.2", 50000, 80,
                syn=1, seq=900,
            ),
            packet(
                1.5, "10.0.0.2", "10.0.0.1", 80, 50000,
                syn=1, ack=1, seq=700, ack_num=901,
            ),
            packet(
                1.6, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=901, ack_num=701,
            ),
            packet(
                1.7, "10.0.0.1", "10.0.0.2", 50000, 80,
                ack=1, seq=901, ack_num=701, payload_len=150,
            ),
        ])

        result = analyze_tcp_behavior(rows)
        connections = result["connections"]

        self.assertEqual(len(connections), 2)

        first, second = connections

        self.assertEqual(first["state"], "RESET")
        self.assertEqual(first["client_payload_bytes"], 0)

        self.assertEqual(second["handshake_state"], "completed")
        self.assertEqual(second["client_payload_bytes"], 150)
        self.assertEqual(second["client_payload_segments"], 1)


class TestScanClassification(unittest.TestCase):
    """Distingue scans verticais, horizontais e tráfego misto."""

    def test_vertical_scan_targets_multiple_ports_on_same_host(self):
        rows = [
            packet(
                i / 10,
                "10.0.0.1",
                "10.0.0.2",
                40000 + i,
                1000 + i,
                syn=1,
            )
            for i in range(1, 11)
        ]

        result = analyze_tcp_behavior(rows)
        kinds = {alert["type"] for alert in result["alerts"]}

        self.assertIn("tcp_port_scan_pattern", kinds)

    def test_horizontal_scan_same_port_across_multiple_hosts(self):
        rows = [
            packet(
                i / 10,
                "10.0.0.1",
                f"10.0.1.{i}",
                40000 + i,
                443,
                syn=1,
            )
            for i in range(1, 11)
        ]

        result = analyze_tcp_behavior(rows)
        kinds = {alert["type"] for alert in result["alerts"]}

        self.assertIn("tcp_destination_sweep_pattern", kinds)
        self.assertNotIn(
            "tcp_port_scan_pattern",
            kinds,
            "A mesma porta em vários destinos não deve ser classificada "
            "como scan vertical de portas.",
        )

    def test_mixed_destinations_and_ports_are_not_mislabeled(self):
        rows = [
            packet(
                i / 10,
                "10.0.0.1",
                f"10.0.1.{((i - 1) % 2) + 1}",
                40000 + i,
                1000 + ((i - 1) % 5),
                syn=1,
            )
            for i in range(1, 11)
        ]

        result = analyze_tcp_behavior(rows)
        kinds = {alert["type"] for alert in result["alerts"]}

        self.assertNotIn(
            "tcp_port_scan_pattern",
            kinds,
            "Dez combinações IP:porta não significam dez portas "
            "distintas no mesmo destino.",
        )
        self.assertNotIn("tcp_destination_sweep_pattern", kinds)
