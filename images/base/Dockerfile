FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping nftables tcpdump curl ca-certificates openssl procps netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
