FROM tlslab/base:latest
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends squid-openssl python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md /src/
COPY tlslab /src/tlslab
RUN python3 -m venv /opt/tlslab \
 && /opt/tlslab/bin/pip install --no-cache-dir /src \
 && ln -s /opt/tlslab/bin/tlslab /usr/local/bin/tlslab \
 && ln -s /opt/tlslab/bin/tlslab-validator /usr/local/bin/tlslab-validator
CMD ["sleep", "infinity"]
