#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: the same
# generate_pcap.py this box's Docker build uses, run directly on the
# guest with python3-scapy, serving the resulting artifacts via a
# plain nginx static site. No live target anywhere in this box --
# this is a forensics-only Veteran-tier box, not a service to attack.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other Halcyon-series / Fathomline VM.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

echo "== Installing python3-scapy (pcap generation) =="
sudo apt-get update -qq
sudo apt-get install -y -qq python3-scapy >/dev/null

echo "== Generating the forensic artifacts =="
sudo mkdir -p /srv/incident-capture
# sudo resets the environment by default -- CTF_SECRET must be passed
# through explicitly, not relied on from the parent shell's export.
sudo CTF_SECRET="$CTF_SECRET" python3 /tmp/generate_pcap.py /srv/incident-capture
sudo chmod -R a+rX /srv/incident-capture
ls -la /srv/incident-capture

echo "== Wiring up the static artifact-download site (nginx) =="
sudo mkdir -p /var/www/html/artifacts
sudo cp /srv/incident-capture/incident-capture.pcap /var/www/html/artifacts/
sudo cp /srv/incident-capture/asset-inventory.txt /var/www/html/artifacts/
sudo cp /srv/incident-capture/case-briefing.txt /var/www/html/artifacts/
sudo cp /tmp/index.html /var/www/html/index.html
sudo chmod -R a+rX /var/www/html
sudo systemctl enable nginx >/dev/null 2>&1 || true
sudo systemctl restart nginx

echo "Done."
