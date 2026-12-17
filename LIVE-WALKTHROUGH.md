# Fathomline — Incident Capture: live-platform walkthrough

Verified end to end: built the real box image, provisioned a real
orchestrator instance, downloaded the two real artifacts from its
download page, and recovered all 10 flags purely through forensic
analysis of `incident-capture.pcap` (plus one cross-reference against
`asset-inventory.txt`) — no live exploitation, consistent with this
box's own design (Veteran tier is forensics-only, per the game's
house convention). No box bugs found.

## Tooling note (no tshark/sudo in this sandbox)

Used `scapy` (`pip install --user --break-system-packages scapy`)
instead of `tshark`. **Gotcha**: scapy auto-splits trailing bytes of
a short Ethernet frame into a separate `Padding` layer instead of
`Raw`, so reading `pkt[Raw].load` alone silently truncates the last
several bytes of small packets — this ate the final characters of
flag 3's carved text on the first pass. Always reassemble a TCP
stream with `bytes(pkt[TCP].payload)` (the full segment payload),
not `pkt[Raw].load`.

## Full verified chain

```python
from scapy.all import rdpcap, TCP, UDP, DNS, ICMP
pkts = rdpcap("incident-capture.pcap")

# Flag 1: FTP 220 banner's hex "diag=" tag
# Flag 2: FTP USER/PASS in the clear (eng_svc / ShoreOps!2026) + FTP-DATA
#         (port 20) reassembled by seq -> handoff-notes.txt
# Flag 3: SMB (port 445) server->client stream reassembled by seq ->
#         incident-brief.txt
# Flag 4: DNS query names 00-<base32>.sync... / 01-<base32>.sync... ->
#         concatenate labels in numeric-prefix order, base32-decode
# Flag 5: HTTP multipart upload to /upload -> PATCHNOTE:<base64>:ENDNOTE
#         embedded inside the fake firmware blob
# Flag 6: ICMP echo requests (type 8), one hex nibble-pair per packet,
#         ordered by icmp.seq -> concatenate and hex-decode
# Flag 7: SSH-2.0-RogueDropbox_0.9 banner self-identifies the rogue
#         session; parse its SSH_MSG_KEX_ECDH_REPLY host-key blob
#         (ssh-ed25519 string + 32-byte key), SHA256 it, base64-encode
#         (OpenSSH fingerprint format) -> matches NONE of
#         asset-inventory.txt's known-good entries (confirms the IOC).
#         SHA256(the literal "SHA256:<fp>" string) is the repeating XOR
#         keystream for the register's sealed-note hex -> decodes to
#         flag 7 directly.
# Flag 8: HTTP /healthz response's X-Diag-Trace header, base64-decoded
# Flag 9: SNMP (port 161) GetResponse varbind, OCTET STRING hex-decoded
# Flag 10: Redis wire protocol (port 6379) SET incident:summary <base64>,
#          among ordinary (non-flag) telemetry SETs -- base64-decoded
```

All 10 values were cross-checked directly against
`hmac.new(team_secret, f"fathomline-veteran-incidentcapture:{n}", sha256).hexdigest()[:10]`
for n=1..10 and matched exactly.
