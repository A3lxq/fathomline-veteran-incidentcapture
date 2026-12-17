#!/usr/bin/env python3
"""
fathomline-veteran-incidentcapture -- forensic artifact generator.

Builds, programmatically and deterministically from CTF_SECRET (or
RELEASE_SECRET on the VM build), the two artifacts this box ships:

  incident-capture.pcap   -- a synthetic-but-protocol-correct packet
                              capture of a prior shoreside-network
                              breach, reconstructed for the insurance /
                              incident-response record. Carries flags
                              1, 2, 3, 4, 5, 6, 7 (partially), 8, 9, 10.
  asset-inventory.txt     -- the IT asset/SSH-host-key register the
                              IR team cross-checked against the
                              capture. Needed to unlock flag 7.

No live service is attacked anywhere in this box -- every flag is
recovered by analysing these two static files with real forensics
technique (tshark/Wireshark protocol decode, TCP-stream reassembly,
file carving, base32/base64/hex decoding, SSH host-key fingerprinting).

Every packet is built with Scapy as a REAL, correctly-framed TCP/UDP/
ICMP conversation (full three-way handshakes, monotonic per-direction
sequence numbers, proper FIN teardown) so that Wireshark's own
"Follow TCP Stream" and protocol dissectors work on it exactly as they
would on a live capture. A few protocols (SMB, SSH, SNMP) are
represented with simplified-but-recognisable framing rather than
byte-perfect PDUs -- documented inline below, same honest-simplification
convention this project's other boxes already use when a full protocol
stack isn't warranted for the forensics technique actually being
tested.
"""
import base64
import hashlib
import os
import struct
import sys
from datetime import datetime, timezone

from scapy.all import IP, TCP, UDP, ICMP, Raw, DNS, DNSQR, wrpcap

sys.path.insert(0, os.path.dirname(__file__))
from generate_flags import flag_for  # noqa: E402

# --- Network cast of characters -------------------------------------------
ENG_WKSTN = "10.44.6.55"       # WKSTN-ENG-07, the engineer's workstation
FILESRV = "10.44.6.21"         # SHOREOPS-FS1, FTP + legacy SMB file server
RESOLVER = "10.44.6.1"         # SHOREOPS-DNS1, internal recursive resolver
WEBSRV = "10.44.6.30"          # SHOREOPS-WEB1, firmware-staging web app
OT_RTU = "10.44.20.5"          # ENGRM-RTU-02, shipboard OT RTU (flat network)
JUMPBOX = "10.44.6.10"         # SHOREOPS-JUMP1, SSH admin jump host
CACHEHOST = "10.44.6.40"       # SHOREOPS-OPSCACHE1, Redis-backed ops dashboard
ROGUE = "203.0.113.77"         # external attacker infrastructure

BASE_TIME = datetime(2026, 10, 14, 2, 10, 0, tzinfo=timezone.utc).timestamp()


def b32(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=")


def tcp_conversation(src_ip, dst_ip, sport, dport, turns, t0, isn_c=10000, isn_s=4000000):
    """
    Build one full, correctly-sequenced TCP conversation (3WHS, data
    segments carrying the exact byte chunks given, FIN teardown).

    turns: ordered list of ("C" | "S", [chunk_bytes, ...]) -- each chunk
           becomes its OWN TCP segment (PSH+ACK) with correctly
           incrementing per-direction sequence numbers, so a value
           deliberately split across two chunks really does straddle a
           TCP-segment boundary on the wire and only reassembles via a
           real "Follow TCP Stream".
    Returns (packets, next_free_time).
    """
    pkts = []
    t = t0
    seq_c, seq_s = isn_c, isn_s

    def add(pkt, when):
        pkt.time = when
        pkts.append(pkt)

    add(IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="S", seq=seq_c), t); t += 0.004
    seq_c_n = seq_c + 1
    add(IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=seq_s, ack=seq_c_n), t); t += 0.004
    seq_s_n = seq_s + 1
    add(IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c_n, ack=seq_s_n), t); t += 0.004
    seq_c, seq_s = seq_c_n, seq_s_n

    for direction, chunks in turns:
        for chunk in chunks:
            if direction == "C":
                pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=seq_c, ack=seq_s) / Raw(load=chunk)
                seq_c += len(chunk)
            else:
                pkt = IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=seq_s, ack=seq_c) / Raw(load=chunk)
                seq_s += len(chunk)
            add(pkt, t)
            t += 0.012

    add(IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=seq_c, ack=seq_s), t); t += 0.004
    seq_c += 1
    add(IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="FA", seq=seq_s, ack=seq_c), t); t += 0.004
    seq_s += 1
    add(IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=seq_c, ack=seq_s), t); t += 0.01

    return pkts, t


def split_straddle(prefix: bytes, needle: bytes, suffix: bytes):
    """Split `needle` roughly in half so it straddles a segment boundary
    when prefix+needle[:half] is one TCP segment and needle[half:]+suffix
    is the next -- i.e. the literal needle bytes never sit contiguously
    inside a single packet's payload."""
    half = len(needle) // 2
    return [prefix + needle[:half], needle[half:] + suffix]


def build(secret: str, out_dir: str):
    flags = {n: flag_for(secret, n) for n in range(1, 11)}
    pkts = []
    t = BASE_TIME

    # ---------------------------------------------------------------
    # 1 & 2: FTP control + data channel, SHOREOPS-FS1 <- WKSTN-ENG-07
    # Flag 1: hex-encoded in the FTP server's own 220 banner line (an
    #         operator "diagnostic tag" nobody scrubbed before shipping
    #         this config to prod -- the easy warm-up flag).
    # Flag 2: plaintext inside a file (handoff-notes.txt) pulled over
    #         FTP-DATA, deliberately split across a TCP segment boundary
    #         so it only reassembles via a real "Follow TCP Stream".
    # The USER/PASS exchange itself is also genuinely plaintext here --
    # the literal credential-in-the-clear finding this ticket is about --
    # it just isn't itself the flag (same convention this project's
    # other boxes use: real leaked creds are narrative, not HLC{} text).
    # ---------------------------------------------------------------
    f1_hex = flags[1].encode().hex()
    banner = f"220 SHOREOPS-FS1 FTP server (vsFTPd 3.0.5) ready. diag={f1_hex}\r\n".encode()
    notes = (
        b"Shoreside Ops -- shift handoff notes (eng_svc mailbox)\r\n"
        b"--------------------------------------------------------\r\n"
        b"RTU patch window confirmed for Thursday 02:00 local.\r\n"
        b"Reminder: file server still has anonymous+weak creds on the\r\n"
        b"maintenance account, ticket OPS-2291 open since March.\r\n\r\n"
        b"case-ref: "
    )
    f2_bytes = flags[2].encode()
    notes_chunks = split_straddle(notes, f2_bytes, b"\r\n-- end of handoff notes --\r\n")

    control_turns = [
        ("S", [banner]),
        ("C", [b"USER eng_svc\r\n"]),
        ("S", [b"331 Please specify the password.\r\n"]),
        ("C", [b"PASS ShoreOps!2026\r\n"]),
        ("S", [b"230 Login successful.\r\n"]),
        ("C", [b"PORT 10,44,6,55,200,21\r\n"]),
        ("S", [b"200 PORT command successful.\r\n"]),
        ("C", [b"RETR handoff-notes.txt\r\n"]),
        ("S", [b"150 Opening BINARY mode data connection for handoff-notes.txt (" + str(len(notes) + len(f2_bytes) + 29).encode() + b" bytes).\r\n"]),
        ("S", [b"226 Transfer complete.\r\n"]),
        ("C", [b"QUIT\r\n"]),
        ("S", [b"221 Goodbye.\r\n"]),
    ]
    ctl_pkts, t = tcp_conversation(ENG_WKSTN, FILESRV, 51220, 21, control_turns, t)
    pkts += ctl_pkts

    data_turns = [("S", notes_chunks)]
    data_pkts, t = tcp_conversation(ENG_WKSTN, FILESRV, 51221, 20, data_turns, t + 0.02)
    pkts += data_pkts

    # ---------------------------------------------------------------
    # 3: legacy SMB share read, SHOREOPS-FS1 <- WKSTN-ENG-07.
    # Simplified framing: real SMB1 "\xffSMB" magic + command byte
    # prefixing each PDU (not a byte-perfect SMB1/SMB2 structure --
    # the forensics skill under test is TCP-stream reassembly across
    # port 445, not dissector-level PDU parsing). Flag 3 again straddles
    # a segment boundary inside the carved file content.
    # ---------------------------------------------------------------
    brief = (
        b"\xffSMB\x2e" + b"\x00" * 27 +
        b"incident-brief.txt\r\n"
        b"IR case notes -- SHOREOPS-FS1 \\\\ir-archive share\r\n"
        b"Anonymous/null-session read access confirmed open on this\r\n"
        b"share since at least the last config audit. Ref: "
    )
    f3_bytes = flags[3].encode()
    brief_chunks = split_straddle(brief, f3_bytes, b"\r\nEnd of brief.\r\n")
    smb_turns = [
        ("C", [b"\xffSMB\x72" + b"\x00" * 31 + b"NegotiateProtocol\x00"]),
        ("S", [b"\xffSMB\x72" + b"\x00" * 31 + b"NTLM0.12\x00"]),
        ("C", [b"\xffSMB\x73" + b"\x00" * 31 + b"SessionSetupAndX guest\x00"]),
        ("S", [b"\xffSMB\x73" + b"\x00" * 31 + b"OK\x00"]),
        ("C", [b"\xffSMB\x75" + b"\x00" * 31 + b"TreeConnectAndX \\\\SHOREOPS-FS1\\ir-archive\x00"]),
        ("S", [b"\xffSMB\x75" + b"\x00" * 31 + b"OK\x00"]),
        ("C", [b"\xffSMB\xa2" + b"\x00" * 31 + b"NTCreateAndX incident-brief.txt\x00"]),
        ("S", brief_chunks),
    ]
    smb_pkts, t = tcp_conversation(ENG_WKSTN, FILESRV, 51230, 445, smb_turns, t + 0.02)
    pkts += smb_pkts

    # ---------------------------------------------------------------
    # 4: DNS exfiltration, WKSTN-ENG-07 -> SHOREOPS-DNS1 (internal
    # resolver -- this is a SPAN capture of the internal LAN segment,
    # so only the client<->resolver leg is visible, same as a real
    # mirrored-port capture would show). Payload is flag 4 itself,
    # Base32-encoded and split across several query labels, each
    # prefixed with a 2-digit order tag because DNS gives no inherent
    # ordering guarantee across separate queries.
    # ---------------------------------------------------------------
    f4_b32 = b32(flags[4].encode())
    chunk_len = 12
    label_chunks = [f4_b32[i:i + chunk_len] for i in range(0, len(f4_b32), chunk_len)]
    dns_id = 0x1337
    for idx, chunk in enumerate(label_chunks):
        qname = f"{idx:02d}-{chunk}.sync.fathom-ops-cdn.test"
        qpkt = IP(src=ENG_WKSTN, dst=RESOLVER) / UDP(sport=33000 + idx, dport=53) / DNS(
            id=dns_id + idx, rd=1, qd=DNSQR(qname=qname, qtype="A")
        )
        qpkt.time = t
        pkts.append(qpkt)
        t += 0.3
        rpkt = IP(src=RESOLVER, dst=ENG_WKSTN) / UDP(sport=53, dport=33000 + idx) / DNS(
            id=dns_id + idx, qr=1, rd=1, ra=1, qd=DNSQR(qname=qname, qtype="A"),
            an=None,
        )
        rpkt[DNS].ancount = 0
        rpkt.time = t
        pkts.append(rpkt)
        t += 0.1

    # ---------------------------------------------------------------
    # 5: HTTP multipart upload, ROGUE -> SHOREOPS-WEB1 /upload.
    # Flag 5 is Base64-encoded, tagged with a PATCHNOTE: marker, inside
    # the uploaded "firmware" file content, and the request is large
    # enough to naturally span multiple TCP segments.
    # ---------------------------------------------------------------
    boundary = b"----WebKitFormBoundaryShoreOps2026"
    f5_b64 = base64.b64encode(flags[5].encode()).decode()
    payload_body = (
        b"\x7fELF-fake-firmware-blob-shoreops-rtu-patch-2026.10\x00\x00\x00\x00"
        b"BEGIN-PATCH-METADATA\n"
        b"target=ENGRM-RTU-02\nversion=4.4.1-unsigned\n" +
        f"PATCHNOTE:{f5_b64}:ENDNOTE\n".encode() +
        b"END-PATCH-METADATA\x00\x00\x00\x00\x00\x00\x00\x00"
    )
    multipart = (
        b"--" + boundary + b"\r\n"
        b'Content-Disposition: form-data; name="firmware"; filename="rtu_patch_v4.4.1.bin"\r\n'
        b"Content-Type: application/octet-stream\r\n\r\n" +
        payload_body + b"\r\n--" + boundary + b"--\r\n"
    )
    req_line = (
        b"POST /upload HTTP/1.1\r\n"
        b"Host: shoreops-web1.fathomline.local\r\n"
        b"User-Agent: curl/8.4.0\r\n"
        b"Content-Type: multipart/form-data; boundary=" + boundary + b"\r\n"
        b"Content-Length: " + str(len(multipart)).encode() + b"\r\n\r\n"
    ) + multipart
    # natural mid-stream split (no forced straddle needed -- the request
    # is already big enough that a single scapy Raw() would be unrealistic
    # as "one packet"; split into ~480-byte segments like a real MTU-bound
    # TCP sender would).
    seg = 480
    req_chunks = [req_line[i:i + seg] for i in range(0, len(req_line), seg)]
    resp_body = b"<html><body>upload accepted, pending signature check</body></html>"
    resp = (
        b"HTTP/1.1 202 Accepted\r\n"
        b"Server: ShoreOpsWebApp/2.3\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: " + str(len(resp_body)).encode() + b"\r\n\r\n" + resp_body
    )
    http_turns = [("C", req_chunks), ("S", [resp])]
    http_pkts, t = tcp_conversation(ROGUE, WEBSRV, 44122, 80, http_turns, t + 0.3)
    pkts += http_pkts

    # ---------------------------------------------------------------
    # 8: HTTP response header leak -- an unrelated internal health
    # check against the same web app, whose response carries a custom
    # debug header someone left wired to request-tracing output.
    # ---------------------------------------------------------------
    f8_b64 = base64.b64encode(flags[8].encode()).decode()
    hc_req = b"GET /healthz HTTP/1.1\r\nHost: shoreops-web1.fathomline.local\r\nUser-Agent: shoreops-monitor/1.0\r\n\r\n"
    hc_body = b"status=ok"
    hc_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: ShoreOpsWebApp/2.3\r\n"
        b"X-Diag-Trace: " + f8_b64.encode() + b"\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: " + str(len(hc_body)).encode() + b"\r\n\r\n" + hc_body
    )
    hc_turns = [("C", [hc_req]), ("S", [hc_resp])]
    hc_pkts, t = tcp_conversation(ENG_WKSTN, WEBSRV, 51240, 80, hc_turns, t + 0.3)
    pkts += hc_pkts

    # ---------------------------------------------------------------
    # 6: ICMP covert channel, WKSTN-ENG-07 (infected) -> ROGUE C2.
    # Flag 6's raw bytes are hex-encoded and split one 2-hex-char byte
    # per Echo Request payload, in icmp.seq order.
    # ---------------------------------------------------------------
    f6_hex = flags[6].encode().hex()
    byte_pairs = [f6_hex[i:i + 2] for i in range(0, len(f6_hex), 2)]
    icmp_id = 0xBEEF
    for seqn, pair in enumerate(byte_pairs, start=1):
        req = IP(src=ENG_WKSTN, dst=ROGUE) / ICMP(type=8, code=0, id=icmp_id, seq=seqn) / Raw(load=pair.encode())
        req.time = t
        pkts.append(req)
        t += 0.2
        rep = IP(src=ROGUE, dst=ENG_WKSTN) / ICMP(type=0, code=0, id=icmp_id, seq=seqn) / Raw(load=b"ok")
        rep.time = t
        pkts.append(rep)
        t += 0.05

    # ---------------------------------------------------------------
    # 7: SSH cleartext host-key exchange, ROGUE -> SHOREOPS-JUMP1's own
    # IP (a device answering as the jump host, captured mid session-
    # flap on the flat network). The host key blob itself is sent in
    # the clear as part of SSH_MSG_KEX_ECDH_REPLY (msg code 31) --
    # genuinely true of real SSH key exchange, before any encryption
    # key is derived. Its SHA256 fingerprint is cross-referenced
    # against asset-inventory.txt to unseal flag 7 (see that file).
    # ---------------------------------------------------------------
    rogue_hostkey_blob = (
        b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" +
        hashlib.sha256(b"fathomline-incidentcapture-rogue-dropbox-hostkey-v1").digest()
    )
    fp_raw = hashlib.sha256(rogue_hostkey_blob).digest()
    fingerprint = "SHA256:" + base64.b64encode(fp_raw).decode().rstrip("=")

    def ssh_pkt(payload: bytes) -> bytes:
        # Minimal real SSH Binary Packet Protocol framing: uint32 len,
        # byte padlen, payload, padding (padlen bytes of zero here --
        # a real implementation uses random padding, not required for
        # the dissector to show the cleartext msg code/body).
        padlen = 8
        body = bytes([padlen]) + payload + b"\x00" * padlen
        return struct.pack(">I", len(body)) + body

    kexinit_payload = b"\x14" + b"\x00" * 16 + b"\x00\x00\x00\x00" * 10 + b"\x00\x00\x00\x00\x00"
    kexdh_reply_payload = (
        b"\x1f" +
        struct.pack(">I", len(rogue_hostkey_blob)) + rogue_hostkey_blob +
        struct.pack(">I", 32) + hashlib.sha256(b"ephemeral-ecdh-pubkey-placeholder").digest() +
        struct.pack(">I", 64) + (b"\x00" * 64)
    )
    ssh_turns = [
        ("S", [b"SSH-2.0-RogueDropbox_0.9\r\n"]),
        ("C", [b"SSH-2.0-OpenSSH_9.6\r\n"]),
        ("S", [ssh_pkt(kexinit_payload)]),
        ("C", [ssh_pkt(kexinit_payload)]),
        ("C", [ssh_pkt(b"\x1e" + struct.pack(">I", 32) + hashlib.sha256(b"client-ecdh-pub").digest())]),
        ("S", [ssh_pkt(kexdh_reply_payload)]),
    ]
    ssh_pkts, t = tcp_conversation(ROGUE, JUMPBOX, 55122, 22, ssh_turns, t + 0.3)
    pkts += ssh_pkts

    # ---------------------------------------------------------------
    # 9: SNMP recon against the shipboard RTU, ROGUE -> ENGRM-RTU-02.
    # community "public" (SNMPv1 GetRequest/GetResponse), OID value is
    # hex-encoded flag 9.
    # ---------------------------------------------------------------
    from scapy.all import SNMP, SNMPget, SNMPvarbind, SNMPresponse, ASN1_OID, ASN1_STRING

    f9_hex = flags[9].encode().hex()
    oid = "1.3.6.1.4.1.55555.9.1"
    snmp_req = IP(src=ROGUE, dst=OT_RTU) / UDP(sport=48221, dport=161) / SNMP(
        version=0, community="public",
        PDU=SNMPget(varbindlist=[SNMPvarbind(oid=ASN1_OID(oid), value=ASN1_STRING(""))]),
    )
    snmp_req.time = t
    pkts.append(snmp_req)
    t += 0.05
    snmp_resp = IP(src=OT_RTU, dst=ROGUE) / UDP(sport=161, dport=48221) / SNMP(
        version=0, community="public",
        PDU=SNMPresponse(varbindlist=[SNMPvarbind(oid=ASN1_OID(oid), value=ASN1_STRING(f9_hex))]),
    )
    snmp_resp.time = t
    pkts.append(snmp_resp)
    t += 0.1

    # ---------------------------------------------------------------
    # 10: unauthenticated Redis (RESP), ROGUE -> SHOREOPS-OPSCACHE1.
    # A handful of decoy commands around the one that matters --
    # the attacker's own note, Base64-encoded, under key
    # "incident:summary".
    # ---------------------------------------------------------------
    def resp_array(*parts):
        out = f"*{len(parts)}\r\n".encode()
        for p in parts:
            pb = p if isinstance(p, bytes) else p.encode()
            out += f"${len(pb)}\r\n".encode() + pb + b"\r\n"
        return out

    def resp_bulk(s):
        if s is None:
            return b"$-1\r\n"
        sb = s if isinstance(s, bytes) else s.encode()
        return f"${len(sb)}\r\n".encode() + sb + b"\r\n"

    f10_b64 = base64.b64encode(flags[10].encode()).decode()
    redis_turns = [
        ("C", [resp_array("PING")]),
        ("S", [b"+PONG\r\n"]),
        ("C", [resp_array("SET", "vessel:engine:rpm", "812")]),
        ("S", [b"+OK\r\n"]),
        ("C", [resp_array("SET", "vessel:nav:heading", "047")]),
        ("S", [b"+OK\r\n"]),
        ("C", [resp_array("SET", "incident:summary", f10_b64)]),
        ("S", [b"+OK\r\n"]),
        ("C", [resp_array("GET", "incident:summary")]),
        ("S", [resp_bulk(f10_b64)]),
    ]
    redis_pkts, t = tcp_conversation(ROGUE, CACHEHOST, 55991, 6379, redis_turns, t + 0.3)
    pkts += redis_pkts

    pkts.sort(key=lambda p: p.time)

    os.makedirs(out_dir, exist_ok=True)
    pcap_path = os.path.join(out_dir, "incident-capture.pcap")
    wrpcap(pcap_path, pkts)

    # --- asset-inventory.txt: the IR team's own SSH host-key register.
    # Flag 7 is sealed behind a keystream derived from SHA256(the
    # rogue device's REAL host-key fingerprint, as it actually appears
    # in the capture) -- recompute that fingerprint from the pcap to
    # unseal it; reading this file alone never reveals flag 7.
    keystream = hashlib.sha256(fingerprint.encode()).digest()
    f7_bytes = flags[7].encode()
    sealed = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(f7_bytes))
    sealed_hex = sealed.hex()

    real_jump_fp = "SHA256:" + base64.b64encode(hashlib.sha256(b"fathomline-incidentcapture-real-jumpbox-hostkey-v1").digest()).decode().rstrip("=")

    inventory = f"""Fathomline Shoreside Ops -- SSH host-key asset register
Maintained by: shoreside IT/security (Teodor Ibarra's IR engagement, Case File 7)
Exported: 2026-10-21

Cross-check every SSH host key you recover from a capture against this
register BEFORE trusting that a session really reached the device its
source IP claims to be. On this network, "same IP" has never meant
"same device" -- see Case File 6.

asset: SHOREOPS-JUMP1 (10.44.6.10)
  role: primary SSH admin jump host, shoreside ops VLAN
  known-good fingerprint: {real_jump_fp}

asset: SHOREOPS-FS1 (10.44.6.21)
  role: FTP / legacy SMB file server
  known-good fingerprint: SHA256:{base64.b64encode(hashlib.sha256(b"fathomline-incidentcapture-fs1-hostkey-v1").digest()).decode().rstrip("=")}

asset: ENGRM-RTU-02 (10.44.20.5)
  role: shipboard OT RTU, SNMP agent exposed on the flat network
  known-good fingerprint: SHA256:{base64.b64encode(hashlib.sha256(b"fathomline-incidentcapture-rtu02-hostkey-v1").digest()).decode().rstrip("=")}

--- Incident-response addendum ---------------------------------------
IOC-7741: a session was captured presenting itself as SHOREOPS-JUMP1
(10.44.6.10) whose OWN host key, as sent in the clear during the SSH
key exchange, fingerprints to something that matches NONE of the
known-good entries above. That is the actual indicator of compromise:
whatever answered on .10 for that session was not the real jump host.

The note below is sealed with a keystream derived from
SHA256(that rogue session's own real fingerprint, exactly as it
appears in the capture) -- recover the fingerprint yourself from the
pcap; this register will not state it for you.

sealed-note (hex, XOR vs SHA256(fingerprint) keystream, repeating):
{sealed_hex}
"""
    with open(os.path.join(out_dir, "asset-inventory.txt"), "w") as f:
        f.write(inventory)

    briefing = """Case File 7: Incident Capture -- analyst briefing

This is not a live target. Shoreside IT pulled a SPAN/mirror-port
capture covering last October's incident window and handed it to
Teodor Ibarra, along with their own SSH host-key asset register, to
reconstruct -- for the insurance and incident-response record -- what
actually happened on the wire. Nothing in this directory is running;
everything you need is sitting still in these two files.

  incident-capture.pcap    the capture itself
  asset-inventory.txt      the IR team's own SSH host-key register

Open the capture in Wireshark or work it with tshark. Every flag is
HLC{xxxxxxxxxx} and is genuinely recoverable from what's in these two
files -- decoding, carving, stream reassembly, and (for one of them)
cross-referencing the register. Nothing is hidden anywhere else.
"""
    with open(os.path.join(out_dir, "case-briefing.txt"), "w") as f:
        f.write(briefing)

    return pcap_path


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    path = build(secret, out_dir)
    print(f"Wrote {path}")
