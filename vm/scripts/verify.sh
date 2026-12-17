#!/usr/bin/env bash
# verify.sh — proves all 10 flags are genuinely recoverable from the
# shipped forensic artifacts via REAL tshark-based analysis technique
# (TCP-stream reassembly, DNS-label/Base32 decode, ICMP covert-channel
# reassembly, SSH host-key fingerprinting, SNMP/Redis field decode).
# Runs the actual extraction INSIDE the guest (over SSH, against the
# guest's own copy of the artifacts), via verify_artifacts.py -- never
# trusts the generator's own output, always re-derives from the files
# on disk, then compares against the expected HMAC-derived flag values.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2215
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

echo "== Confirming the artifact web app is actually serving the files =="
HTTP_PORT=8081
curl -fsS "http://127.0.0.1:${HTTP_PORT}/artifacts/incident-capture.pcap" -o /tmp/incap-verify.pcap
curl -fsS "http://127.0.0.1:${HTTP_PORT}/artifacts/asset-inventory.txt" -o /tmp/incap-verify-inventory.txt
echo "Downloaded $(wc -c < /tmp/incap-verify.pcap) bytes of pcap, $(wc -c < /tmp/incap-verify-inventory.txt) bytes of inventory."

echo "== Running the real tshark-based extraction, on the guest, against the guest's own served copy =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  /tmp/incap-verify.pcap /tmp/incap-verify-inventory.txt "$HOST:/tmp/"
RESULT_JSON=$(SSH "python3 /tmp/verify_artifacts.py /tmp/incap-verify.pcap /tmp/incap-verify-inventory.txt")
echo "Extracted: $RESULT_JSON"

echo "== Checking every extracted flag against the HMAC-derived expected value =="
python3 - "$RELEASE_SECRET" "$RESULT_JSON" <<'PYEOF'
import hmac, hashlib, json, sys

secret = sys.argv[1]
results = json.loads(sys.argv[2])

def flag_for(n):
    d = hmac.new(secret.encode(), f"fathomline-veteran-incidentcapture:{n}".encode(), hashlib.sha256).hexdigest()
    return f"HLC{{{d[:10]}}}"

ok = True
for n in range(1, 11):
    got = results[str(n)]
    want = flag_for(n)
    if got == want:
        print(f"flag {n}: OK ({got})")
    else:
        print(f"flag {n}: MISMATCH got={got!r} want={want!r}", file=sys.stderr)
        ok = False

if not ok:
    sys.exit(1)
print()
print("All 10 flags verified end-to-end.")
PYEOF
