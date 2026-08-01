FROM python:3.12-slim
RUN apt-get update && apt-get install -y iputils-ping iproute2 tcpdump arping 
COPY ./ping_app.sh /tmp/ping_app.sh
COPY sample_data/ /tmp/sample_data/
COPY replay.py /tmp/replay.py
RUN chmod +x /tmp/ping_app.sh
CMD ["sleep", "infinity"]
