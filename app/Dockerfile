FROM ubuntu:24.04
COPY ./init.sh /tmp/init.sh
RUN chmod +x /tmp/init.sh
RUN apt-get update && apt-get install -y iputils-ping iproute2 tcpdump arping 
CMD ["/tmp/init.sh"]
