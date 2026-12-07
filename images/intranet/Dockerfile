FROM tlslab/base:latest
ARG DEBIAN_FRONTEND=noninteractive
ARG STEP_CLI_VERSION=0.31.0
ARG STEP_CLI_SHA256=dbea61cba1854e07625d8f064d83441c7f9232edd9440bc08a78614dcc8232fc
# step-cli's postinst writes bash completion here; the directory doesn't exist in the base image.
RUN mkdir -p /usr/share/bash-completion/completions \
 && curl -fsSLo /tmp/step-cli.deb "https://github.com/smallstep/cli/releases/download/v${STEP_CLI_VERSION}/step-cli_${STEP_CLI_VERSION}-1_amd64.deb" \
 && echo "${STEP_CLI_SHA256}  /tmp/step-cli.deb" | sha256sum -c - \
 && apt-get update && apt-get install -y --no-install-recommends nginx /tmp/step-cli.deb \
 && rm -rf /var/lib/apt/lists/* /tmp/*.deb /etc/nginx/sites-enabled/default
CMD ["sleep", "infinity"]
