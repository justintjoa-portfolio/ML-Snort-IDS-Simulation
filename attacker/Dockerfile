FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping iproute2 tcpdump arping \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY ./ping_app.sh /tmp/ping_app.sh
COPY sample_data/ /tmp/sample_data/
COPY replay.py /tmp/replay.py
RUN chmod +x /tmp/ping_app.sh
RUN pip install --no-cache-dir scapy
CMD ["sleep", "infinity"]
