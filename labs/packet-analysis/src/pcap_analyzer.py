#!/usr/bin/env python3

import argparse
import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from tcp_detection import analyze_tcp_behavior


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PCAP = BASE_DIR / "evidence" / "docker-http-traffic.pcap"


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)

    return digest.hexdigest()


def run_tshark(pcap):
    tshark = shutil.which("tshark")

    if not tshark:
        raise RuntimeError("TShark não está instalado ou não está no PATH.")

    pcap = Path(pcap)

    if not pcap.is_file():
        raise FileNotFoundError(f"Ficheiro PCAP não encontrado: {pcap}")

    fields = [
        "frame.number",
        "frame.len",
        "frame.time_epoch",
        "frame.protocols",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.seq_raw",
        "tcp.ack_raw",
        "tcp.len",
        "tcp.flags",
        "tcp.flags.syn",
        "tcp.flags.ack",
        "tcp.flags.reset",
        "tcp.flags.fin",
        "udp.srcport",
        "udp.dstport",
        "http.request.method",
        "http.request.uri",
        "http.response.code",
    ]

    with tempfile.TemporaryDirectory(prefix="cce-tshark-") as temp_dir:
        temp_pcap = Path(temp_dir) / pcap.name
        shutil.copyfile(pcap, temp_pcap)
        temp_pcap.chmod(0o644)

        command = [
            tshark,
            "-r", str(temp_pcap),
            "-T", "fields",
            "-E", "header=y",
            "-E", "separator=/t",
            "-E", "quote=d",
            "-E", "occurrence=f",
        ]

        for field in fields:
            command.extend(["-e", field])

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
        except subprocess.CalledProcessError as exc:
            error = (exc.stderr or "").strip()
            raise RuntimeError(
                f"TShark failed with exit code {exc.returncode}: {error}"
            ) from exc

    reader = csv.DictReader(
        io.StringIO(result.stdout),
        delimiter="\t",
        quotechar='"',
    )

    return list(reader)


def detect_suspicious_activity(rows, syn_threshold=10, port_threshold=10):
    """
    Deteta padrões TCP potencialmente suspeitos.

    São heurísticas de investigação, não provas de atividade maliciosa.
    """

    syn_attempts = Counter()
    reset_counts = Counter()
    destination_ports = {}
    destination_ips = {}

    for row in rows:
        src = row.get("ip.src") or row.get("ipv6.src")
        dst = row.get("ip.dst") or row.get("ipv6.dst")

        src_port = row.get("tcp.srcport")
        dst_port = row.get("tcp.dstport")

        if not src or not dst or not src_port or not dst_port:
            continue

        syn = row.get("tcp.flags.syn") == "True"
        ack = row.get("tcp.flags.ack") == "True"
        reset = row.get("tcp.flags.reset") == "True"

        # SYN inicial: SYN ativo sem ACK.
        if syn and not ack:
            syn_attempts[(src, dst, dst_port)] += 1

            destination_ports.setdefault(src, set()).add(
                (dst, dst_port)
            )
            destination_ips.setdefault(src, set()).add(dst)

        if reset:
            reset_counts[(src, dst, dst_port)] += 1

    alerts = []

    for (src, dst, port), count in syn_attempts.items():
        if count >= syn_threshold:
            alerts.append({
                "type": "repeated_syn_attempts",
                "severity": "medium",
                "source": src,
                "destination": dst,
                "destination_port": port,
                "count": count,
                "threshold": syn_threshold,
                "description": (
                    f"{count} tentativas SYN de {src} "
                    f"para {dst}:{port}."
                ),
                "interpretation": (
                    "Pode indicar tentativas repetidas de ligação. "
                    "É necessário investigar o contexto."
                ),
            })

    for src, targets in destination_ports.items():
        unique_ports = len({port for _, port in targets})

        if unique_ports >= port_threshold:
            alerts.append({
                "type": "multiple_destination_ports",
                "severity": "high",
                "source": src,
                "unique_ports": unique_ports,
                "threshold": port_threshold,
                "description": (
                    f"{src} contactou {unique_ports} "
                    "portas de destino distintas."
                ),
                "interpretation": (
                    "Pode indicar reconhecimento ou exploração "
                    "de serviços. Também pode resultar de atividade "
                    "administrativa legítima."
                ),
            })

    for src, targets in destination_ips.items():
        unique_destinations = len(targets)

        if unique_destinations >= port_threshold:
            alerts.append({
                "type": "multiple_destination_ips",
                "severity": "medium",
                "source": src,
                "unique_destinations": unique_destinations,
                "threshold": port_threshold,
                "description": (
                    f"{src} contactou {unique_destinations} "
                    "endereços IP distintos através de SYN."
                ),
                "interpretation": (
                    "Pode indicar reconhecimento de rede. "
                    "É necessário analisar o contexto."
                ),
            })

    return {
        "configuration": {
            "syn_threshold": syn_threshold,
            "port_threshold": port_threshold,
        },
        "statistics": {
            "initial_syn_attempts": sum(syn_attempts.values()),
            "reset_packets": sum(reset_counts.values()),
        },
        "alerts": alerts,
        "alert_count": len(alerts),
    }


def analyze(pcap):
    if not pcap.is_file():
        raise FileNotFoundError(f"Ficheiro PCAP não encontrado: {pcap}")

    rows = run_tshark(pcap)

    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    flows = Counter()
    http_requests = []
    http_responses = []
    total_bytes = 0

    for row in rows:
        total_bytes += int(row.get("frame.len") or 0)

        protocol_stack = row.get("frame.protocols", "")
        for protocol in protocol_stack.split(":"):
            if protocol:
                protocols[protocol] += 1

        src = row.get("ip.src") or row.get("ipv6.src")
        dst = row.get("ip.dst") or row.get("ipv6.dst")

        if src:
            source_ips[src] += 1

        if dst:
            destination_ips[dst] += 1

        src_port = row.get("tcp.srcport") or row.get("udp.srcport")
        dst_port = row.get("tcp.dstport") or row.get("udp.dstport")

        if src and dst and src_port and dst_port:
            transport = "TCP" if row.get("tcp.srcport") else "UDP"
            flow = f"{src}:{src_port} -> {dst}:{dst_port} ({transport})"
            flows[flow] += 1

        if row.get("http.request.method"):
            http_requests.append({
                "packet": row.get("frame.number"),
                "source": src,
                "destination": dst,
                "method": row["http.request.method"],
                "uri": row.get("http.request.uri"),
            })

        if row.get("http.response.code"):
            http_responses.append({
                "packet": row.get("frame.number"),
                "source": src,
                "destination": dst,
                "status_code": row["http.response.code"],
            })

    detections = detect_suspicious_activity(rows)
    tcp_behavior = analyze_tcp_behavior(rows)

    return {
        "metadata": {
            "file": str(pcap),
            "sha256": sha256_file(pcap),
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "tool": "TShark",
        },
        "summary": {
            "total_packets": len(rows),
            "total_bytes": total_bytes,
        },
        "protocols": dict(protocols.most_common()),
        "source_ips": dict(source_ips.most_common()),
        "destination_ips": dict(destination_ips.most_common()),
        "flows": dict(flows.most_common()),
        "http": {
            "requests": http_requests,
            "responses": http_responses,
        },
        "detections": detections,
        "tcp_behavior": tcp_behavior,
    }


def save_reports(report):
    json_dir = BASE_DIR / "reports" / "json"
    txt_dir = BASE_DIR / "reports" / "txt"

    json_dir.mkdir(parents=True, exist_ok=True)
    txt_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    json_path = json_dir / f"analysis_{timestamp}.json"
    txt_path = txt_dir / f"analysis_{timestamp}.txt"

    json_path.write_text(
        json.dumps(report, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    lines = [
        "CYBERLAB - PCAP ANALYSIS REPORT",
        "=" * 40,
        "",
        f"Ficheiro: {report['metadata']['file']}",
        f"SHA-256: {report['metadata']['sha256']}",
        f"Data: {report['metadata']['analyzed_at']}",
        "",
        "RESUMO",
        "-" * 40,
        f"Pacotes: {report['summary']['total_packets']}",
        f"Bytes: {report['summary']['total_bytes']}",
        "",
        "PROTOCOLOS",
        "-" * 40,
    ]

    for protocol, count in report["protocols"].items():
        lines.append(f"{protocol}: {count}")

    lines.extend(["", "ENDEREÇOS IP DE ORIGEM", "-" * 40])

    for address, count in report["source_ips"].items():
        lines.append(f"{address}: {count} pacotes")

    lines.extend(["", "ENDEREÇOS IP DE DESTINO", "-" * 40])

    for address, count in report["destination_ips"].items():
        lines.append(f"{address}: {count} pacotes")

    lines.extend(["", "COMUNICAÇÕES", "-" * 40])

    for flow, count in report["flows"].items():
        lines.append(f"{flow}: {count} pacotes")

    lines.extend(["", "PEDIDOS HTTP", "-" * 40])

    for request in report["http"]["requests"]:
        lines.append(
            f"{request['method']} {request['uri']} "
            f"| {request['source']} -> {request['destination']}"
        )

    lines.extend(["", "RESPOSTAS HTTP", "-" * 40])

    for response in report["http"]["responses"]:
        lines.append(
            f"HTTP {response['status_code']} "
            f"| {response['source']} -> {response['destination']}"
        )

    detections = report["detections"]

    lines.extend([
        "",
        "DETEÇÃO DE ATIVIDADE SUSPEITA",
        "-" * 40,
        f"Tentativas SYN iniciais: "
        f"{detections['statistics']['initial_syn_attempts']}",
        f"Pacotes RST: {detections['statistics']['reset_packets']}",
        f"Alertas: {detections['alert_count']}",
    ])

    for alert in detections["alerts"]:
        lines.extend([
            "",
            f"[{alert['severity'].upper()}] {alert['type']}",
            alert["description"],
            f"Interpretação: {alert['interpretation']}",
        ])

    if not detections["alerts"]:
        lines.append("Não foram encontrados padrões acima dos limiares.")

    tcp = report["tcp_behavior"]
    stats = tcp["statistics"]
    lines.extend([
        "",
        "TCP BEHAVIOR ANALYSIS - ENGINE V2",
        "-" * 40,
        f"Pacotes TCP: {stats['tcp_packets']}",
        f"SYN iniciais: {stats['initial_syn_packets']}",
        f"SYN-ACK: {stats['syn_ack_packets']}",
        f"ACK: {stats['ack_packets']}",
        f"RST: {stats['rst_packets']}",
        f"FIN: {stats['fin_packets']}",
        f"Handshakes completos: {stats['handshakes_completed']}",
        f"Handshakes apenas com SYN: {stats['handshakes_syn_only']}",
        f"Handshakes com SYN-ACK observado: "
        f"{stats['handshakes_syn_ack_seen']}",
        f"Retransmissões SYN: {stats['syn_retransmissions']}",
        f"Ligações encerradas (CLOSED): {stats['connections_closed']}",
        f"Ligações reiniciadas (RESET): {stats['connections_reset']}",
        f"Alertas Engine V2: {len(tcp['alerts'])}",
    ])

    for alert in tcp["alerts"]:
        lines.extend([
            "",
            f"[{alert['severity'].upper()}] {alert['type']}",
            f"Origem: {alert.get('source', 'N/A')}",
            f"Ocorrências: {alert.get('count', 'N/A')}",
            f"Detalhes: {alert.get('details', {})}",
        ])

    if not tcp["alerts"]:
        lines.append("O Engine V2 não identificou padrões acima dos limiares.")

    lines.extend(["", "CONNECTION DETAILS", "-" * 40])

    if tcp["connections"]:
        for index, connection in enumerate(tcp["connections"], start=1):
            lines.extend([
                f"Ligação #{index}",
                (
                    f"  Origem: {connection['source_ip']}:"
                    f"{connection['source_port']}"
                ),
                (
                    f"  Destino: {connection['destination_ip']}:"
                    f"{connection['destination_port']}"
                ),
                f"  Handshake: {connection['handshake_state']}",
                f"  Estado: {connection['state']}",
                f"  Início: {connection['started_at']}",
                (
                    f"  Payload cliente -> servidor: "
                    f"{connection['client_payload_bytes']} bytes "
                    f"({connection['client_payload_segments']} segmentos)"
                ),
                (
                    f"  Payload servidor -> cliente: "
                    f"{connection['server_payload_bytes']} bytes "
                    f"({connection['server_payload_segments']} segmentos)"
                ),
                "",
            ])
    else:
        lines.append("Não foram identificadas ligações TCP iniciadas.")

    lines.append("")
    lines.append(
        "NOTA: Os alertas são indicadores heurísticos e "
        "não constituem prova de atividade maliciosa."
    )

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return json_path, txt_path


def main():
    parser = argparse.ArgumentParser(
        description="Analisador de capturas PCAP do CYBERLAB."
    )

    parser.add_argument(
        "pcap",
        nargs="?",
        type=Path,
        default=DEFAULT_PCAP,
        help="Caminho para o ficheiro PCAP.",
    )

    args = parser.parse_args()

    try:
        report = analyze(args.pcap)
        json_path, txt_path = save_reports(report)

        print("\n=== CYBERLAB PCAP ANALYZER ===")
        print(f"Pacotes analisados: {report['summary']['total_packets']}")
        print(f"Bytes analisados: {report['summary']['total_bytes']}")
        print(f"Tentativas SYN: {report['detections']['statistics']['initial_syn_attempts']}")
        print(f"Pacotes RST: {report['detections']['statistics']['reset_packets']}")
        print(f"Alertas originais: {report['detections']['alert_count']}")
        tcp = report["tcp_behavior"]
        stats = tcp["statistics"]
        print("\n=== TCP DETECTION ENGINE V2 ===")
        print(f"Pacotes TCP: {stats['tcp_packets']}")
        print(f"Handshakes completos: {stats['handshakes_completed']}")
        print(f"Retransmissões SYN: {stats['syn_retransmissions']}")
        print(f"Ligações encerradas (CLOSED): {stats['connections_closed']}")
        print(f"Ligações reiniciadas (RESET): {stats['connections_reset']}")
        print(f"Alertas Engine V2: {len(tcp['alerts'])}")

        print("\nEstados das ligações:")
        for connection in tcp["connections"]:
            endpoint = (
                f"{connection['source_ip']}:{connection['source_port']} "
                f"-> {connection['destination_ip']}:"
                f"{connection['destination_port']}"
            )
            print(f"  {endpoint} | {connection['state']}")
        print(f"JSON: {json_path}")
        print(f"TXT:  {txt_path}")
        print("\nAnálise concluída com sucesso.")

    except (
        FileNotFoundError,
        RuntimeError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        ValueError,
    ) as error:
        print(f"ERRO: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
