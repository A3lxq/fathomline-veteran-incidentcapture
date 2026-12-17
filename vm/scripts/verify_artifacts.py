#!/usr/bin/env python3
"""
Shared forensic-extraction core for fathomline-veteran-incidentcapture.

Runs the REAL analysis technique for each of the 10 flags against the
shipped artifacts (incident-capture.pcap + asset-inventory.txt), using
tshark for every packet-level extraction -- never trusts the generator's
own output, always re-derives from the artifact bytes on disk.

Usage:
  python3 verify_artifacts.py <pcap_path> <inventory_path>
Prints "N: <flag>" for n in 1..10 to stdout, one per line, or dies with
a nonzero exit + message on stderr if any extraction fails.
"""
import base64
import hashlib
import json
import re
import struct
import subprocess
import sys


def tshark(pcap, args):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-n"] + args,
        capture_output=True, text=True, check=True,
    )
    return out.stdout


def fields(pcap, display_filter, field_names):
    args = ["-Y", display_filter, "-T", "fields"]
    for f in field_names:
        args += ["-e", f]
    out = tshark(pcap, args)
    rows = [line.split("\t") for line in out.splitlines() if line.strip() != ""]
    return rows


def flag1(pcap):
    rows = fields(pcap, "ftp.response.code==220", ["ftp.response.arg"])
    text = rows[0][0]
    m = re.search(r"diag=([0-9a-f]+)", text)
    return bytes.fromhex(m.group(1)).decode()


def _reassemble_stream(pcap, stream_id):
    """Reassemble a TCP stream's payload bytes in true on-wire order by
    pulling each segment's raw tcp.payload (hex) field, in frame order --
    the real "Follow TCP Stream" technique, done field-by-field instead
    of via the ASCII pretty-printer (which interleaves its own byte-count
    marker lines that are not part of the actual payload)."""
    rows = fields(pcap, f"tcp.stream=={stream_id} and tcp.len>0", ["frame.number", "tcp.payload"])
    rows.sort(key=lambda r: int(r[0]))
    raw = b"".join(bytes.fromhex(h) for _, h in rows)
    return raw


def flag2(pcap):
    # tcp.stream 1 is the FTP-DATA channel (port 20/21's data leg).
    raw = _reassemble_stream(pcap, 1)
    m = re.search(rb"(HLC\{[0-9a-f]{10}\})", raw)
    return m.group(1).decode()


def flag3(pcap):
    # tcp.stream 2 is the legacy-SMB (port 445) channel.
    raw = _reassemble_stream(pcap, 2)
    m = re.search(rb"(HLC\{[0-9a-f]{10}\})", raw)
    return m.group(1).decode()


def flag4(pcap):
    rows = fields(pcap, "dns.flags.response==0", ["dns.qry.name"])
    chunks = []
    for (name,) in rows:
        m = re.match(r"(\d+)-([A-Z2-7]+)\.", name)
        if m:
            chunks.append((int(m.group(1)), m.group(2)))
    chunks.sort()
    b32 = "".join(c for _, c in chunks)
    pad = "=" * (-len(b32) % 8)
    return base64.b32decode(b32 + pad).decode()


def flag5(pcap):
    rows = fields(pcap, "http.request.method==POST", ["tcp.stream"])
    stream = int(rows[0][0])
    raw = _reassemble_stream(pcap, stream)
    m = re.search(rb"PATCHNOTE:([A-Za-z0-9+/=]+):ENDNOTE", raw)
    return base64.b64decode(m.group(1)).decode()


def flag6(pcap):
    rows = fields(pcap, "icmp.type==8", ["icmp.seq", "data.data"])
    pairs = sorted((int(seq), h) for seq, h in rows)
    ascii_hex = "".join(bytes.fromhex(h).decode() for _, h in pairs)
    return bytes.fromhex(ascii_hex).decode()


def _ssh_fingerprint(pcap):
    rows = fields(pcap, "ssh.message_code==31", ["ssh.host_key.type", "ssh.host_key.eddsa.key"])
    keytype, keyhex = rows[0]
    keybytes = bytes.fromhex(keyhex)
    blob = struct.pack(">I", len(keytype)) + keytype.encode() + struct.pack(">I", len(keybytes)) + keybytes
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def flag7(pcap, inventory_path):
    fingerprint = _ssh_fingerprint(pcap)
    with open(inventory_path) as f:
        inv = f.read()
    m = re.search(r"sealed-note.*?:\s*\n([0-9a-f]+)", inv, re.S)
    sealed = bytes.fromhex(m.group(1))
    keystream = hashlib.sha256(fingerprint.encode()).digest()
    plain = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(sealed))
    return plain.decode()


def flag8(pcap):
    rows = fields(pcap, "http.response and http.response.code==200", ["http.response.line"])
    for (line,) in rows:
        m = re.search(r"X-Diag-Trace:\s*([A-Za-z0-9+/=]+)", line)
        if m:
            return base64.b64decode(m.group(1)).decode()
    raise RuntimeError("X-Diag-Trace header not found")


def flag9(pcap):
    rows = fields(pcap, "snmp.data==2", ["snmp.value.octets"])
    octet_hex = rows[0][0]
    inner_hex = bytes.fromhex(octet_hex).decode()
    return bytes.fromhex(inner_hex).decode()


def flag10(pcap):
    rows = fields(
        pcap,
        'tcp.port==6379 and resp.array.length==3',
        ["resp.bulk_string.value"],
    )
    for (vals,) in rows:
        parts = vals.split(",")
        key = bytes.fromhex(parts[1]).decode()
        if key == "incident:summary":
            b64 = bytes.fromhex(parts[2]).decode()
            return base64.b64decode(b64).decode()
    raise RuntimeError("incident:summary SET not found")


def main():
    if len(sys.argv) != 3:
        print("usage: verify_artifacts.py <pcap> <inventory.txt>", file=sys.stderr)
        sys.exit(2)
    pcap, inventory = sys.argv[1], sys.argv[2]
    results = {
        1: flag1(pcap),
        2: flag2(pcap),
        3: flag3(pcap),
        4: flag4(pcap),
        5: flag5(pcap),
        6: flag6(pcap),
        7: flag7(pcap, inventory),
        8: flag8(pcap),
        9: flag9(pcap),
        10: flag10(pcap),
    }
    print(json.dumps(results))


if __name__ == "__main__":
    main()
