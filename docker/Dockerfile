FROM python:3.11-slim

RUN pip install --no-cache-dir -q flask==3.0.3 scapy==2.5.0

RUN mkdir -p /opt/app/static/artifacts /opt/app/templates
COPY docker/app.py /opt/app/app.py
COPY docker/generate_pcap.py /opt/app/generate_pcap.py
COPY docker/generate_flags.py /opt/app/generate_flags.py
COPY docker/templates/ /opt/app/templates/
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
