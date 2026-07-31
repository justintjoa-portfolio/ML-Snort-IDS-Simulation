FROM ubuntu:24.04
RUN apt-get update && apt-get install -y iputils-ping iproute2 tcpdump arping 
COPY ./ping_app.sh /tmp/ping_app.sh
RUN chmod +x /tmp/ping_app.sh
CMD ["sleep", "infinity"]
