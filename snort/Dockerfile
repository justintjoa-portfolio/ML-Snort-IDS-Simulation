# Source build because, as of this lab version, Snort does not publish an
# official general-purpose Docker image.
FROM ubuntu:24.04 AS build
ARG DAQ_VERSION=3.0.27
ARG SNORT_VERSION=3.12.2.0
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake build-essential ca-certificates cmake git libdumbnet-dev \
    libhwloc-dev libluajit-5.1-dev liblzma-dev libpcap-dev libpcre2-dev \
    libssl-dev libtool pkg-config wget zlib1g-dev flex bison libunwind-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN wget -q https://github.com/snort3/libdaq/archive/refs/tags/v${DAQ_VERSION}.tar.gz \
 && tar xzf v${DAQ_VERSION}.tar.gz \
 && cd libdaq-${DAQ_VERSION} \
 && ./bootstrap && ./configure --prefix=/usr/local && make -j"$(nproc)" && make install
RUN wget -q https://github.com/snort3/snort3/archive/refs/tags/${SNORT_VERSION}.tar.gz \
 && tar xzf ${SNORT_VERSION}.tar.gz \
 && cd snort3-${SNORT_VERSION} \
 && ./configure_cmake.sh --prefix=/usr/local \
 && cd build && make -j"$(nproc)" && make install

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libdumbnet1 libhwloc15 libluajit-5.1-2 liblzma5 libpcap0.8 \
    libpcre2-8-0 libssl3t64 zlib1g libunwind8 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local /usr/local
RUN ldconfig && mkdir -p /etc/snort/rules /results/snort
