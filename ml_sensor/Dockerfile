FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap0.8 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir scapy

WORKDIR /sensor

COPY detector.py /sensor/detector.py

COPY trained_ids.py /sensor/trained_ids.py
COPY ids_random_forest.joblib /sensor/ids_random_forest.joblib

RUN pip install --no-cache-dir joblib numpy pandas scikit-learn

CMD ["python", "/sensor/detector.py", \
     "--interface", "eth0", \
     "--output", "/results/ml_alerts.txt"]