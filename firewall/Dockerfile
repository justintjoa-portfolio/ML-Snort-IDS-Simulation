FROM ubuntu:24.04
RUN apt-get update && apt-get install -y iptables iproute2 tcpdump
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
