FROM python:3.13-slim
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping curl openssl ca-certificates netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md /src/
COPY tlslab /src/tlslab
RUN pip install --no-cache-dir /src
CMD ["sleep", "infinity"]
