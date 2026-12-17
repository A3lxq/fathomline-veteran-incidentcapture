#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

echo "[*] Generating this deployment's forensic artifacts (incident-capture.pcap, asset-inventory.txt)..."
mkdir -p /opt/app/static/artifacts
python3 /opt/app/generate_pcap.py /opt/app/static/artifacts
chmod -R a+rX /opt/app/static/artifacts

echo "[*] fathomline-veteran-incidentcapture ready -- serving artifacts on :5000."
exec python3 /opt/app/app.py
