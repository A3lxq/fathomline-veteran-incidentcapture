"""
fathomline-veteran-incidentcapture -- artifact-download web app.

This box has NO live target to exploit. The "service" exposed on port
5000 is only a way to hand players the forensic artifacts generated at
container start by generate_pcap.py -- a packet capture plus the IR
team's own SSH host-key asset register. All 10 flags live inside those
two files; this app never computes or serves a flag value itself.
"""
import os

from flask import Flask, render_template, send_from_directory

ARTIFACT_DIR = "/opt/app/static/artifacts"

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/artifacts/<path:filename>")
def artifacts(filename):
    return send_from_directory(ARTIFACT_DIR, filename, as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
