# Fathomline -- Incident Capture

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The seventh of eight tiers in
**Fathomline**, a network-protocol-exploitation game -- a separate
ladder from [The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security engagement against a regional
ferry/cargo shipping operator whose shoreside IT network and ships'
own operational-technology network were never properly segmented.

**This box is forensics only -- there is no live target.** Per this
game's own house convention, every Veteran tier is a packet-capture
forensics exercise, not a service to exploit. Players are handed two
static artifacts -- `incident-capture.pcap` (a SPAN/mirror-port
capture of a prior shoreside-network incident) and
`asset-inventory.txt` (the IR team's own SSH host-key asset register)
-- and must recover 10 flags purely by analysing them: Wireshark/tshark
protocol decode, TCP-stream reassembly, file carving,
Base32/Base64/hex decoding, ICMP covert-channel reconstruction, and
SSH host-key fingerprinting. Nothing is running anywhere in this box
except the plain file-download page that hands out the two artifacts.

> "Every operator who ever touched this network believed, at the
> time, that nobody was watching the wire." -- see
> [`STORY.md`](STORY.md) for the full case file.

## The flag chain

All 10 flags are genuinely recoverable from the two shipped artifacts
-- no decoys, nothing shaped like a flag is fake.

1. **Flag 1 -- the easy one.** The FTP server's own `220` banner
   carries a hex-encoded "diagnostic tag" nobody scrubbed before
   shipping this config.
2. **Flag 2 -- FTP-DATA carving.** A file (`handoff-notes.txt`)
   pulled over the FTP data channel, deliberately split across a TCP
   segment boundary -- only reassembles via a real "Follow TCP
   Stream". The USER/PASS exchange in the same capture is also
   genuinely plaintext, the literal finding this ticket is about.
3. **Flag 3 -- legacy-SMB carving.** An anonymous/null-session read
   of a share file over port 445, same straddle-the-segment technique.
4. **Flag 4 -- DNS exfiltration.** A resolver faithfully answering a
   sequence of queries whose subdomain labels are ordered, Base32-
   encoded chunks of the flag -- reassemble and decode.
5. **Flag 5 -- malicious upload carving.** An HTTP multipart upload
   of a disguised "firmware" file; the real payload is Base64-encoded
   inside it, recoverable via `tshark --export-objects http` (or any
   TCP-stream carve).
6. **Flag 6 -- ICMP covert channel.** A beaconing host's ICMP Echo
   Request payloads each carry one hex-encoded byte of the flag, in
   `icmp.seq` order.
7. **Flag 7 -- SSH host-key fingerprinting.** A session presenting as
   the real SSH admin jump host sends its *actual* host key in the
   clear during key exchange (true of real SSH KEX, before any
   encryption key exists). Its SHA256 fingerprint matches none of
   `asset-inventory.txt`'s known-good entries -- recompute it from the
   capture, then use it to unseal that file's own encoded IR note.
8. **Flag 8 -- HTTP header leak.** An internal health-check response
   carries a Base64-encoded value in a custom `X-Diag-Trace` header.
9. **Flag 9 -- SNMP recon.** A `community public` SNMP GetResponse
   against a shipboard RTU returns a hex-encoded flag in its varbind
   value.
10. **Flag 10 -- the open cache.** An unauthenticated Redis instance
    holds a `SET incident:summary <base64>` among ordinary (non-flag)
    telemetry writes -- the attacker's own note, left in the clear.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own
`boxes-src/fathomline-veteran-incidentcapture/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/fathomline-veteran-incidentcapture:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/fathomline-veteran-incidentcapture:latest
```

Then just download and analyse:
```bash
curl -O http://<host>:5000/artifacts/incident-capture.pcap
curl -O http://<host>:5000/artifacts/asset-inventory.txt
tshark -r incident-capture.pcap -Y ftp
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse the two artifacts.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
