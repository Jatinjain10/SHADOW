import csv
import hashlib
import shutil
import subprocess
from pathlib import Path
from datetime import datetime, timezone

from .database import connect, rows

BASE_DIR = Path(__file__).resolve().parent.parent
CAPTURE_DIR = (BASE_DIR / "data" / "captures").resolve()

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_PACKETS = 100000
BATCH_SIZE = 1000

FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
]


def list_captures():
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

    output = []

    for path in sorted(CAPTURE_DIR.iterdir()):
        if path.is_file() and path.suffix.lower() in (".pcap", ".pcapng"):
            output.append({
                "filename": path.name,
                "size": path.stat().st_size
            })

    return output


def resolve_capture(filename):
    if not filename or Path(filename).name != filename:
        raise ValueError("Invalid capture filename.")

    path = (CAPTURE_DIR / filename).resolve()

    if path.parent != CAPTURE_DIR:
        raise ValueError("Capture must be directly inside data/captures.")

    if not path.is_file():
        raise FileNotFoundError("Capture file not found.")

    if path.suffix.lower() not in (".pcap", ".pcapng"):
        raise ValueError("Only PCAP and PCAPNG files are supported.")

    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError("Capture exceeds the 100 MB file size limit.")

    return path


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def parse_capture(path):
    tshark = shutil.which("tshark")

    if not tshark:
        raise RuntimeError("TShark is not installed or not available in PATH.")

    command = [
        tshark,
        "-n",
        "-r", str(path),
        "-c", str(MAX_PACKETS),
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    packet_batch = []
    packet_count = 0
    total_bytes = 0
    first_timestamp = None
    last_timestamp = None

    try:
        reader = csv.DictReader(process.stdout)

        for record in reader:
            packet_count += 1

            try:
                timestamp = float(record.get("frame.time_epoch") or 0)
            except (TypeError, ValueError):
                timestamp = 0.0

            try:
                length = int(record.get("frame.len") or 0)
            except (TypeError, ValueError):
                length = 0

            protocols = record.get("frame.protocols") or "unknown"

            source_ip = (
                record.get("ip.src")
                or record.get("ipv6.src")
                or None
            )

            destination_ip = (
                record.get("ip.dst")
                or record.get("ipv6.dst")
                or None
            )

            source_port = (
                record.get("tcp.srcport")
                or record.get("udp.srcport")
                or None
            )

            destination_port = (
                record.get("tcp.dstport")
                or record.get("udp.dstport")
                or None
            )

            try:
                source_port = int(source_port) if source_port else None
            except ValueError:
                source_port = None

            try:
                destination_port = (
                    int(destination_port) if destination_port else None
                )
            except ValueError:
                destination_port = None

            if timestamp:
                first_timestamp = (
                    timestamp if first_timestamp is None
                    else min(first_timestamp, timestamp)
                )
                last_timestamp = (
                    timestamp if last_timestamp is None
                    else max(last_timestamp, timestamp)
                )

            total_bytes += length

            packet_batch.append((
                int(record.get("frame.number") or packet_count),
                timestamp,
                length,
                protocols,
                source_ip,
                destination_ip,
                source_port,
                destination_port,
                record.get("dns.qry.name") or None
            ))

            if len(packet_batch) >= BATCH_SIZE:
                yield packet_batch
                packet_batch = []

        if packet_batch:
            yield packet_batch

        return_code = process.wait()
        error_output = process.stderr.read()

        if return_code != 0:
            raise RuntimeError(
                "TShark parsing failed: " + error_output[-1500:]
            )

    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def import_capture(filename):
    path = resolve_capture(filename)
    digest = sha256_file(path)

    existing = rows(
        "SELECT id, filename, packet_count, total_bytes "
        "FROM evidence WHERE sha256=?",
        (digest,)
    )

    if existing:
        return {
            "duplicate": True,
            "evidence": existing[0]
        }

    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

    with connect() as con:
        cursor = con.execute(
            """
            INSERT INTO evidence(filename,sha256,file_size)
            VALUES(?,?,?)
            """,
            (path.name, digest, path.stat().st_size)
        )
        evidence_id = cursor.lastrowid
        con.commit()

    packet_count = 0
    total_bytes = 0
    first_timestamp = None
    last_timestamp = None

    try:
        for batch in parse_capture(path):
            with connect() as con:
                con.executemany(
                    """
                    INSERT INTO packet_records(
                        evidence_id,packet_number,timestamp,packet_length,
                        protocol,source_ip,destination_ip,source_port,
                        destination_port,dns_query
                    )
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    """,
                    [
                        (evidence_id,) + packet
                        for packet in batch
                    ]
                )
                con.commit()

            packet_count += len(batch)
            total_bytes += sum(packet[2] for packet in batch)

            timestamps = [
                packet[1] for packet in batch if packet[1]
            ]

            if timestamps:
                batch_first = min(timestamps)
                batch_last = max(timestamps)

                first_timestamp = (
                    batch_first if first_timestamp is None
                    else min(first_timestamp, batch_first)
                )
                last_timestamp = (
                    batch_last if last_timestamp is None
                    else max(last_timestamp, batch_last)
                )

        def iso_time(value):
            if value is None:
                return None
            return datetime.fromtimestamp(
                value, tz=timezone.utc
            ).isoformat()

        with connect() as con:
            con.execute(
                """
                UPDATE evidence
                SET packet_count=?, total_bytes=?,
                    capture_start=?, capture_end=?
                WHERE id=?
                """,
                (
                    packet_count,
                    total_bytes,
                    iso_time(first_timestamp),
                    iso_time(last_timestamp),
                    evidence_id
                )
            )
            con.commit()

    except Exception:
        with connect() as con:
            con.execute(
                "DELETE FROM evidence WHERE id=?",
                (evidence_id,)
            )
            con.commit()
        raise

    return {
        "duplicate": False,
        "evidence": rows(
            "SELECT * FROM evidence WHERE id=?",
            (evidence_id,)
        )[0]
    }


def evidence_summary(evidence_id):
    evidence = rows(
        "SELECT * FROM evidence WHERE id=?",
        (evidence_id,)
    )

    if not evidence:
        return None

    protocols = rows(
        """
        SELECT protocol, COUNT(*) AS packets
        FROM packet_records
        WHERE evidence_id=?
        GROUP BY protocol
        ORDER BY packets DESC
        """,
        (evidence_id,)
    )

    sources = rows(
        """
        SELECT source_ip AS ip, COUNT(*) AS packets
        FROM packet_records
        WHERE evidence_id=? AND source_ip IS NOT NULL
        GROUP BY source_ip
        ORDER BY packets DESC LIMIT 20
        """,
        (evidence_id,)
    )

    destinations = rows(
        """
        SELECT destination_ip AS ip, COUNT(*) AS packets
        FROM packet_records
        WHERE evidence_id=? AND destination_ip IS NOT NULL
        GROUP BY destination_ip
        ORDER BY packets DESC LIMIT 20
        """,
        (evidence_id,)
    )

    ports = rows(
        """
        SELECT destination_port AS port, COUNT(*) AS packets
        FROM packet_records
        WHERE evidence_id=? AND destination_port IS NOT NULL
        GROUP BY destination_port
        ORDER BY packets DESC LIMIT 20
        """,
        (evidence_id,)
    )

    timeline = rows(
        """
        SELECT CAST(timestamp / 60 AS INTEGER) * 60 AS minute,
               COUNT(*) AS packets
        FROM packet_records
        WHERE evidence_id=? AND timestamp > 0
        GROUP BY minute
        ORDER BY minute
        """,
        (evidence_id,)
    )

    return {
        "evidence": evidence[0],
        "protocols": protocols,
        "top_sources": sources,
        "top_destinations": destinations,
        "destination_ports": ports,
        "timeline": timeline
    }


def list_evidence():
    return rows(
        "SELECT * FROM evidence ORDER BY imported_at DESC"
    )


def get_packets(evidence_id, limit=100, offset=0):
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))

    return rows(
        """
        SELECT packet_number,timestamp,packet_length,protocol,
               source_ip,destination_ip,source_port,
               destination_port,dns_query
        FROM packet_records
        WHERE evidence_id=?
        ORDER BY packet_number
        LIMIT ? OFFSET ?
        """,
        (evidence_id, limit, offset)
    )
