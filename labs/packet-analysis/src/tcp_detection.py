"""Temporal TCP detection and multi-generation connection tracking."""

from collections import defaultdict, deque


def _flag(value):
    return str(value).strip().lower() in {"1", "true", "yes"}


def _number(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _packet(row):
    """Normalize one TShark field row."""
    return {
        "time": _number(row.get("frame.time_epoch")),
        "src": row.get("ip.src") or row.get("ipv6.src") or "",
        "dst": row.get("ip.dst") or row.get("ipv6.dst") or "",
        "sport": str(row.get("tcp.srcport") or ""),
        "dport": str(row.get("tcp.dstport") or ""),
        "seq": int(_number(row.get("tcp.seq_raw"), default=-1)),
        "ack_num": int(_number(row.get("tcp.ack_raw"), default=-1)),
        "payload_len": max(0, int(_number(row.get("tcp.len"), default=0))),
        "syn": _flag(row.get("tcp.flags.syn")),
        "ack": _flag(row.get("tcp.flags.ack")),
        "rst": _flag(row.get("tcp.flags.reset")),
        "fin": _flag(row.get("tcp.flags.fin")),
        "frame": row.get("frame.number") or "",
    }


def _alert(kind, severity, source, count, window, first, last, details):
    return {
        "type": kind,
        "severity": severity,
        "source_ip": source,
        "count": count,
        "window_seconds": window,
        "first_seen": first,
        "last_seen": last,
        "details": details,
    }


def analyze_tcp_behavior(
    rows,
    window_seconds=10.0,
    syn_threshold=10,
    port_threshold=10,
    destination_threshold=10,
):
    """
    Analyze TCP behavior and track successive generations of each four-tuple.

    Handshakes are correlated using direction, sequence and acknowledgment
    numbers. Threshold alerts are heuristic indicators, not proof of attack.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")

    packets = [_packet(row) for row in rows]
    packets.sort(key=lambda packet: packet["time"])

    initial_syns = []
    syn_ack_count = 0
    ack_count = 0
    rst_count = 0
    fin_count = 0
    syn_retransmissions = 0

    # Original-direction four-tuple -> ordered list of connection generations.
    generations = defaultdict(list)

    def seq_plus_one(value):
        return (value + 1) & 0xFFFFFFFF

    def new_generation(flow, packet):
        generation = {
            "generation": len(generations[flow]) + 1,
            "state": "syn_seen",
            "time": packet["time"],
            "client_seq": packet["seq"],
            "server_seq": None,
            "connection_state": "SYN_SENT",
            "client_fin_expected": None,
            "server_fin_expected": None,
            "client_fin_acked": False,
            "server_fin_acked": False,
            "client_payload_bytes": 0,
            "server_payload_bytes": 0,
            "client_payload_segments": 0,
            "server_payload_segments": 0,
        }
        generations[flow].append(generation)
        return generation

    def latest_matching(flow, predicate):
        for generation in reversed(generations.get(flow, [])):
            if predicate(generation):
                return generation
        return None

    def seq_at_or_after(value, reference):
        """Compare TCP sequence numbers using 32-bit serial arithmetic."""
        if value < 0 or reference < 0:
            return False
        difference = (value - reference) & 0xFFFFFFFF
        return difference < 0x80000000

    def rst_matches(generation, packet, direction):
        """
        Conservatively associate an RST with a connection generation.

        This validates lower sequence bounds, not the complete TCP receive
        window. It deliberately prefers missed detections over false matches.
        """
        if generation["connection_state"] in ("CLOSED", "RESET"):
            return False

        if direction == "client":
            own_isn = generation["client_seq"]
            peer_isn = generation["server_seq"]
        else:
            own_isn = generation["server_seq"]
            peer_isn = generation["client_seq"]

        if own_isn is None or own_isn < 0 or packet["seq"] < 0:
            return False

        if not seq_at_or_after(packet["seq"], seq_plus_one(own_isn)):
            return False

        if packet["ack"]:
            if peer_isn is None or peer_isn < 0 or packet["ack_num"] < 0:
                return False
            if not seq_at_or_after(
                packet["ack_num"], seq_plus_one(peer_isn)
            ):
                return False

        return True

    for packet in packets:
        if not packet["src"] or not packet["dst"]:
            continue
        if not packet["sport"] or not packet["dport"]:
            continue

        forward = (
            packet["src"], packet["sport"],
            packet["dst"], packet["dport"],
        )
        reverse = (
            packet["dst"], packet["dport"],
            packet["src"], packet["sport"],
        )

        if packet["rst"]:
            rst_count += 1
        if packet["fin"]:
            fin_count += 1
        if packet["ack"]:
            ack_count += 1

        # A new initial SYN either retransmits a pending generation or starts
        # a new generation. A missing sequence number is never proof of retry.
        if packet["syn"] and not packet["ack"]:
            existing = latest_matching(
                forward,
                lambda item: (
                    packet["seq"] >= 0
                    and item["client_seq"] == packet["seq"]
                    and item["state"] in ("syn_seen", "syn_ack_seen")
                    and item["connection_state"] not in ("CLOSED", "RESET")
                ),
            )

            if existing is not None:
                syn_retransmissions += 1
                continue

            initial_syns.append(packet)
            new_generation(forward, packet)
            continue

        # Match SYN-ACK to the newest pending generation whose ISN is
        # acknowledged by this SYN-ACK.
        if packet["syn"] and packet["ack"]:
            syn_ack_count += 1
            state = latest_matching(
                reverse,
                lambda item: (
                    item["state"] == "syn_seen"
                    and item["client_seq"] >= 0
                    and packet["seq"] >= 0
                    and packet["ack_num"] == seq_plus_one(item["client_seq"])
                ),
            )

            if state is not None:
                state["server_seq"] = packet["seq"]
                state["state"] = "syn_ack_seen"
            continue

        # Match the final ACK to the correct pending handshake generation.
        if packet["ack"] and not packet["syn"]:
            state = latest_matching(
                forward,
                lambda item: (
                    item["state"] == "syn_ack_seen"
                    and item["client_seq"] >= 0
                    and item["server_seq"] is not None
                    and packet["seq"] == seq_plus_one(item["client_seq"])
                    and packet["ack_num"] == seq_plus_one(item["server_seq"])
                ),
            )

            if state is not None:
                state["state"] = "completed"
                state["connection_state"] = "ESTABLISHED"

        # RST packets require independent sequence validation. Never assign
        # a reset merely because a generation is the newest non-terminal one.
        if packet["rst"]:
            rst_candidates = []

            for flow, direction in ((forward, "client"), (reverse, "server")):
                candidate = latest_matching(
                    flow,
                    lambda item: rst_matches(item, packet, direction),
                )
                if candidate is not None:
                    rst_candidates.append((candidate, direction))

            # If zero or multiple generations match, association is uncertain.
            if len(rst_candidates) == 1:
                rst_candidates[0][0]["connection_state"] = "RESET"
            continue

        # Track payload only when exactly one active generation exists.
        if packet["payload_len"] > 0:
            payload_candidates = []

            for flow, direction in ((forward, "client"), (reverse, "server")):
                for generation in generations.get(flow, []):
                    if generation["connection_state"] not in ("CLOSED", "RESET"):
                        payload_candidates.append((generation, direction))

            # Pending handshakes and overlapping generations remain ambiguous.
            if (
                len(payload_candidates) == 1
                and payload_candidates[0][0]["state"] == "completed"
            ):
                payload_state, payload_direction = payload_candidates[0]

                if payload_direction == "client":
                    payload_state["client_payload_bytes"] += packet["payload_len"]
                    payload_state["client_payload_segments"] += 1
                else:
                    payload_state["server_payload_bytes"] += packet["payload_len"]
                    payload_state["server_payload_segments"] += 1

        # Find the newest non-terminal generation for FIN lifecycle tracking.
        candidates = []
        for flow, direction in ((forward, "client"), (reverse, "server")):
            candidate = latest_matching(
                flow,
                lambda item: item["connection_state"] not in ("CLOSED", "RESET"),
            )
            if candidate is not None:
                candidates.append((candidate["time"], candidate, direction))

        if not candidates:
            continue

        _, state, direction = max(candidates, key=lambda item: item[0])

        if packet["rst"]:
            state["connection_state"] = "RESET"
            continue

        if state["state"] != "completed":
            continue

        # ACK in one direction acknowledges the peer's FIN.
        if packet["ack"] and packet["ack_num"] >= 0:
            if (
                direction == "client"
                and state["server_fin_expected"] is not None
                and packet["ack_num"] == state["server_fin_expected"]
            ):
                state["server_fin_acked"] = True
            elif (
                direction == "server"
                and state["client_fin_expected"] is not None
                and packet["ack_num"] == state["client_fin_expected"]
            ):
                state["client_fin_acked"] = True

        # FIN consumes one sequence number.
        if packet["fin"] and packet["seq"] >= 0:
            expected = seq_plus_one(packet["seq"])
            if direction == "client":
                state["client_fin_expected"] = expected
            else:
                state["server_fin_expected"] = expected

        client_fin_seen = state["client_fin_expected"] is not None
        server_fin_seen = state["server_fin_expected"] is not None

        if (
            client_fin_seen
            and server_fin_seen
            and state["client_fin_acked"]
            and state["server_fin_acked"]
        ):
            state["connection_state"] = "CLOSED"
        elif client_fin_seen and server_fin_seen:
            state["connection_state"] = "CLOSING"
        elif client_fin_seen or server_fin_seen:
            state["connection_state"] = "FIN_WAIT"

    # Flatten all generations, retaining historical connections.
    all_generations = [
        (flow, generation)
        for flow, items in generations.items()
        for generation in items
    ]

    completed = sum(
        1 for _, item in all_generations if item["state"] == "completed"
    )
    syn_only = sum(
        1 for _, item in all_generations if item["state"] == "syn_seen"
    )
    syn_ack_seen = sum(
        1 for _, item in all_generations
        if item["state"] in ("syn_ack_seen", "completed")
    )

    # Sliding-window aggregation by source IP.
    by_source = defaultdict(list)
    for packet in initial_syns:
        by_source[packet["src"]].append(packet)

    alerts = []

    for source, events in by_source.items():
        active = deque()
        endpoint_counts = defaultdict(int)

        for event in events:
            cutoff = event["time"] - window_seconds

            while active and active[0]["time"] < cutoff:
                expired = active.popleft()
                endpoint = (expired["dst"], expired["dport"])
                endpoint_counts[endpoint] -= 1

                if endpoint_counts[endpoint] <= 0:
                    del endpoint_counts[endpoint]

            active.append(event)

            endpoint = (event["dst"], event["dport"])
            endpoint_counts[endpoint] += 1

            if endpoint_counts[endpoint] == syn_threshold:
                matching = [
                    item for item in active
                    if (item["dst"], item["dport"]) == endpoint
                ]

                alerts.append(_alert(
                    "repeated_syn_burst", "medium", source,
                    endpoint_counts[endpoint], window_seconds,
                    matching[0]["time"], event["time"],
                    f"At least {syn_threshold} initial SYN packets "
                    f"to {event['dst']}:{event['dport']} "
                    f"within {window_seconds:g} seconds.",
                ))

            # Vertical scan: distinct ports on the same destination IP.
            ports_by_destination = defaultdict(set)
            events_by_destination = defaultdict(list)

            # Horizontal scan: the same destination port across IPs.
            destinations_by_port = defaultdict(set)
            events_by_port = defaultdict(list)

            for item in active:
                ports_by_destination[item["dst"]].add(item["dport"])
                events_by_destination[item["dst"]].append(item)

                destinations_by_port[item["dport"]].add(item["dst"])
                events_by_port[item["dport"]].append(item)

            destination = event["dst"]
            distinct_ports = ports_by_destination[destination]

            if len(distinct_ports) == port_threshold:
                matching = events_by_destination[destination]

                alerts.append(_alert(
                    "tcp_port_scan_pattern", "high", source,
                    len(distinct_ports), window_seconds,
                    matching[0]["time"], event["time"],
                    f"At least {port_threshold} distinct destination "
                    f"ports on {destination} within "
                    f"{window_seconds:g} seconds.",
                ))

            destination_port = event["dport"]
            distinct_destinations = destinations_by_port[destination_port]

            if len(distinct_destinations) == destination_threshold:
                matching = events_by_port[destination_port]

                alerts.append(_alert(
                    "tcp_destination_sweep_pattern", "medium", source,
                    len(distinct_destinations), window_seconds,
                    matching[0]["time"], event["time"],
                    f"At least {destination_threshold} distinct "
                    f"destination IPs on port {destination_port} "
                    f"within {window_seconds:g} seconds.",
                ))

    connections = []

    for flow, generation in all_generations:
        connections.append({
            "source_ip": flow[0],
            "source_port": flow[1],
            "destination_ip": flow[2],
            "destination_port": flow[3],
            "generation": generation["generation"],
            "handshake_state": generation["state"],
            "state": generation["connection_state"],
            "started_at": generation["time"],
            "client_payload_bytes": generation["client_payload_bytes"],
            "server_payload_bytes": generation["server_payload_bytes"],
            "client_payload_segments": generation["client_payload_segments"],
            "server_payload_segments": generation["server_payload_segments"],
        })

    connections.sort(key=lambda item: item["started_at"])

    connections_closed = sum(
        1 for item in connections if item["state"] == "CLOSED"
    )
    connections_reset = sum(
        1 for item in connections if item["state"] == "RESET"
    )

    return {
        "configuration": {
            "window_seconds": window_seconds,
            "syn_threshold": syn_threshold,
            "port_threshold": port_threshold,
            "destination_threshold": destination_threshold,
        },
        "statistics": {
            "tcp_packets": len(packets),
            "initial_syn_packets": len(initial_syns),
            "syn_retransmissions": syn_retransmissions,
            "syn_ack_packets": syn_ack_count,
            "ack_packets": ack_count,
            "rst_packets": rst_count,
            "fin_packets": fin_count,
            "handshakes_completed": completed,
            "handshakes_syn_only": syn_only,
            "handshakes_syn_ack_seen": syn_ack_seen,
            "connections_closed": connections_closed,
            "connections_reset": connections_reset,
        },
        "connections": connections,
        "alerts": alerts,
        "alert_count": len(alerts),
        "interpretation": (
            "Alerts are heuristic indicators, not proof of malicious "
            "activity. Handshake correlation validates the TCP four-tuple "
            "and sequence/acknowledgment numbers. Successive connection "
            "generations using the same four-tuple are retained separately. "
            "SYN retransmissions with the same four-tuple and initial "
            "sequence number are counted separately. Payload counters sum "
            "the tcp.len values of observed packets and count observed "
            "payload-bearing segments; they do not perform TCP stream "
            "reassembly or retransmission deduplication, so retransmitted "
            "data may inflate totals. Payload is attributed only when "
            "exactly one completed active generation can be identified. "
            "Capture loss, asymmetric visibility, or partial captures can "
            "affect results."
        ),
    }
