#!/usr/bin/env bash
# revoke.sh <persona> [reason]   e.g. revoke.sh victim-a.ext.test keyCompromise
# Revokes in the CA database, republishes the CRL, refreshes the OCSP responder's
# copy of the database and restarts it if the lab is running.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PKI_OUT="${PKI_OUT:-$HERE/pki/out}" SAN="DNS:unused.invalid"
NAME="${1:?usage: revoke.sh <persona> [reason]}"; REASON="${2:-keyCompromise}"
openssl ca -config "$HERE/pki/openssl/ca.cnf" -name ca_pub_issuing \
  -revoke "$PKI_OUT/certs/$NAME.crt" -crl_reason "$REASON" 2>/dev/null
"$HERE/scripts/publish_crl.sh" >/dev/null
if [[ -d "$HERE/build/pki/web-ext/ocsp" ]]; then
  cp "$PKI_OUT/pub-issuing/index.txt" "$HERE/build/pki/web-ext/ocsp/index.txt"
fi
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx clab-tlslab-web-ext; then
  docker exec clab-tlslab-web-ext /lab/node/restart-ocsp.sh
fi
echo "revoked $NAME ($REASON)"
